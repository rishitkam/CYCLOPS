"""
End-to-end passive pipeline: packets -> half-flows -> detectors -> scored,
evidence-anchored alerts. Deterministic and replayable for forensic use.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple
import hashlib
import math

from .types import Packet, UniFlow, Alert
from .domains import is_local_name, registrable_domain, registrable_label
from .halfflow import HalfFlowReconstructor
from .home import HomeNet
from .detectors.beaconing import SpectralBeaconDetector
from .detectors.dga import DGAClassifier
from .detectors.dns_tunnel import DNSTunnelDetector
from .detectors.encrypted import EncryptedSessionDetector
from .detectors.floods import FloodSlowlorisDetector
from .detectors.recon import ReconExfilDetector
from .evidence.ledger import EvidenceLedger, EvidenceBundle

MODEL_ID = "halfsight-ensemble"
MODEL_VERSION = "0.5.0"

# Services that are periodic by design: recursive DNS (covered by the DGA/tunnel
# path) and NTP/chrony. A production build swaps this for a 2LD/ASN reputation
# prior; here it is a cheap, honest allowlist.
BENIGN_PERIODIC_PORTS = frozenset((53, 123, 323))

# Mail, chat, remote desktop, push and MQTT: holding a line open is what these are for.
KEEP_A_LINE = frozenset((22, 143, 993, 1863, 1883, 3389, 5050, 5190, 5222, 5223, 5228, 5269, 5938, 8883, 12350))
FLOOD_NAMES = {"syn_flood": "SYN flood", "udp_flood": "UDP flood", "icmp_flood": "Ping flood",
               "reflection_amplification": "Reflected flood", "slowloris": "Slowloris"}
WEB_PORTS = frozenset((80, 443, 8080, 8443))
POPULAR = 3                 # this many of our machines on a clock with one server: it is a service
MAX_CLOCKS = 4              # periodic servers per machine before we stop listing them singly
MAX_EVIDENCE_HASHES = 256   # packet hashes sealed per alert


def by_luck(hits: int, tries: int, rate: float) -> float:
    """Chance of at least `hits` out of `tries` when each happens at `rate`."""
    def log_p(k: int) -> float:
        return (math.lgamma(tries + 1) - math.lgamma(k + 1) - math.lgamma(tries - k + 1)
                + k * math.log(rate) + (tries - k) * math.log1p(-rate))
    return min(1.0, sum(math.exp(log_p(k)) for k in range(hits, min(tries, hits + 200) + 1)))


def severity_for(conf: float) -> str:
    if conf >= 0.85:
        return "critical"
    if conf >= 0.7:
        return "high"
    if conf >= 0.5:
        return "medium"
    if conf >= 0.3:
        return "low"
    return "info"


class FlowTable:
    """Assembles observed packets into one-directional 5-tuple flows."""

    def __init__(self):
        self.flows: Dict[Tuple, UniFlow] = {}

    def ingest(self, p: Packet) -> UniFlow:
        k = (p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.proto)
        f = self.flows.get(k)
        if f is None:
            f = UniFlow(p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.proto)
            self.flows[k] = f
        f.update(p)
        return f

    def merge(self, f: UniFlow) -> None:
        """Add an exported flow record; long connections arrive as several of them."""
        k = (f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.proto)
        old = self.flows.get(k)
        if old is None:
            self.flows[k] = f
            return
        old.start_ts, old.last_ts = min(old.start_ts, f.start_ts), max(old.last_ts, f.last_ts)
        for name in ("packets", "bytes", "data_packets", "keep_alives", "syn", "synack", "fin", "rst", "ack", "psh"):
            setattr(old, name, getattr(old, name) + getattr(f, name))
        old.arrival_ts += f.arrival_ts
        old.payload_sizes += f.payload_sizes

    def snapshot(self) -> List[UniFlow]:
        return list(self.flows.values())


class Pipeline:
    def __init__(self, sensor_id: str = "enclave-sensor-01",
                 ledger: Optional[EvidenceLedger] = None,
                 watchlist: Optional[Dict[str, str]] = None,
                 home: Optional[HomeNet] = None):
        """`home`: the addresses we protect (default: CYCLOPS_HOME, see home.py).
        `ledger`: pass a persistent one to keep evidence across runs. The default is
        in-memory with a throwaway key, which is right for tests and one-off CLI runs."""
        self.home = home or HomeNet()
        self.hf = HalfFlowReconstructor()
        self.beacon = SpectralBeaconDetector()
        self.dga = DGAClassifier()
        self.tunnel = DNSTunnelDetector()
        self.floods = FloodSlowlorisDetector()
        self.recon = ReconExfilDetector(home=self.home)
        self.encrypted = EncryptedSessionDetector(lambda q: self.dga.score(q).prob_dga, watchlist,
                                                  home=self.home)
        self.ledger = ledger or EvidenceLedger(sensor_id)
        self._clocks: Dict[str, set] = {}       # caller -> servers it contacts on a clock
        self._callers: Dict[str, set] = {}      # server -> our machines that call it on a clock
        self.wanted: Optional[Callable[[Alert], bool]] = None   # veto for repeats

    # ---- helpers -----------------------------------------------------------
    @staticmethod
    def _registrable(qname: str) -> str:
        return registrable_domain(qname)

    @staticmethod
    def _packet_hashes(flows: List[UniFlow]) -> Tuple[List[str], str]:
        """Hashes of the packets behind an alert, and what they were computed over.

        "raw-capture": sha256 of each captured IP packet (link header and padding
        stripped), so anyone holding the pcap can recompute them. "observed-fields": no raw bytes were available (flow export,
        synthetic traffic), so we hash what the sensor recorded and say so.
        """
        raw: List[str] = []
        for f in flows:
            raw.extend(f.pkt_digests[:MAX_EVIDENCE_HASHES - len(raw)])
            if len(raw) >= MAX_EVIDENCE_HASHES:
                break
        if raw:
            return raw, "raw-capture"
        seen: List[str] = []
        for f in flows:
            for ts, size in zip(f.arrival_ts, f.payload_sizes):
                if len(seen) >= MAX_EVIDENCE_HASHES:
                    return seen, "observed-fields"
                seen.append(hashlib.sha256(f"{f.key}|{ts:.6f}|{size}".encode()).hexdigest())
        return seen, "observed-fields"

    def _emit(self, alert: Alert, flow: UniFlow, features: dict, now: float,
              flows: Optional[List[UniFlow]] = None) -> Alert:
        """Seal an alert. `flows` = every flow behind it, when it is more than one.
        A repeat that `wanted` turns down comes back without a bundle."""
        if self.wanted is not None and not self.wanted(alert):
            return alert
        pkt_hashes, hash_source = self._packet_hashes(flows or [flow])
        bundle = EvidenceBundle(
            alert=alert.to_record(), flow_record={
                "key": flow.key, "packets": flow.packets, "bytes": flow.bytes,
                "duration": round(flow.duration, 3),
                "flows": len(flows) if flows else 1, "hash_source": hash_source},
            packet_hashes=pkt_hashes, feature_vector=features,
            model_id=MODEL_ID, model_version=MODEL_VERSION)
        alert.bundle = bundle
        self.ledger.add(bundle, now)
        return alert

    def _is_answering(self, flows: List[UniFlow]) -> bool:
        """True when this side mostly answers calls rather than making them."""
        return sum(self.hf.infer_role(f) == "server" for f in flows) > len(flows) / 2

    def beacon_alert(self, src: str, dst: str, flows: List[UniFlow], events: List[float],
                     sizes: List[int], now: float, line: bool = False) -> Optional[Alert]:
        """Run SPECTER on one src->dst channel; seal and return an alert if it beacons.

        Shared by the per-window pass and the cross-window pass in streaming ingest,
        so both apply the same allowlist and both leave evidence in the ledger.
        `line`: the events are bursts of data inside one long connection, not new calls.
        """
        periodic_ok = sum(1 for f in flows if f.dst_port in BENIGN_PERIODIC_PORTS
                          or f.src_port in BENIGN_PERIODIC_PORTS)
        if len(events) < self.beacon.min_events or periodic_ok / len(flows) > 0.5:
            return None
        answering = self._is_answering(flows)       # only the server's half crosses this tap
        caller, server = (dst, src) if answering else (src, dst)
        if not self.home.leaves(caller, server):
            return None
        br = self.beacon.analyze(events, sizes)
        if not br.is_beacon:
            return None
        conf, points = self._beacon_confidence(br.confidence, flows, answering)
        if len(points) == 1:                        # nothing but timing
            port = flows[0].src_port if answering else flows[0].dst_port
            if line and (port in KEEP_A_LINE or port in WEB_PORTS):
                return None
            if self._is_popular(caller, server):
                return None
        ev = {**br.evidence, "period_s": br.period_s, "jitter_pct": br.jitter_pct,
              "timing_score": br.confidence,
              "seen_from": "server side" if answering else "client side"}
        if self._too_many_clocks(caller, server) and len(points) == 1:
            return self._folded(caller, flows, ev, now)
        if conf >= 0.7:
            title = f"C2 beacon {caller} -> {server} every ~{br.period_s}s (jitter {br.jitter_pct}%)"
        else:                                       # a clock proves software, not malware
            title = f"{caller} calls {server} on a clock, every ~{br.period_s}s (jitter {br.jitter_pct}%)"
        if line:
            f = flows[0]
            hours = (f.last_ts - f.start_ts) / 3600
            port = f.src_port if answering else f.dst_port
            ev["line_open_hours"] = round(hours, 2)
            title = f"{caller} has kept one line open to {server}:{port} for {hours:.1f} h and taps it every ~{br.period_s}s"
        a = Alert(now, "beaconing", "c2_beaconing", severity_for(conf), conf, f"{caller}->{server}", title,
                  evidence=ev, contributions=points)
        return self._emit(a, flows[0], ev, now, flows)

    def _is_popular(self, caller: str, server: str) -> bool:
        """Do several of our machines call this server on a clock? Needs a known home network."""
        if not self.home.configured:
            return False
        callers = self._callers.pop(server, None) or set()
        if len(self._callers) >= 50_000:
            self._callers.pop(next(iter(self._callers)))
        self._callers[server] = callers
        if len(callers) < POPULAR:
            callers.add(caller)
        return len(callers) >= POPULAR

    def _too_many_clocks(self, caller: str, server: str) -> bool:
        """An implant calls one or a few servers. A machine with clocks to many is a chat
        program, a peer-to-peer client or a gateway: that is one finding, not thirty."""
        seen = self._clocks.pop(caller, None) or set()
        if len(self._clocks) >= 50_000:
            self._clocks.pop(next(iter(self._clocks)))
        self._clocks[caller] = seen
        if server not in seen and len(seen) < 1000:
            seen.add(server)
        return len(seen) > MAX_CLOCKS

    def _folded(self, caller: str, flows: List[UniFlow], ev: dict, now: float) -> Alert:
        servers = sorted(self._clocks[caller])
        ev = {**ev, "servers_on_a_clock": len(servers), "examples": servers[:10]}
        a = Alert(now, "beaconing", "many_clocks", "low", 0.3, f"{caller}->*",
                  f"{caller} contacts more than {MAX_CLOCKS} servers on a clock: chat, "
                  "peer-to-peer or a gateway rather than one implant",
                  evidence=ev, contributions={"timing": 0.3})
        return self._emit(a, flows[0], ev, now, flows)

    @staticmethod
    def _beacon_confidence(timing: float, flows: List[UniFlow], answering: bool) -> Tuple[float, dict]:
        """A clock proves software, not malware: web pages, players and monitors poll too.

        On real campus traffic nearly every perfect clock was one of those, so timing
        alone stops at "low" and only other evidence takes it further.
        An unusual port is not such evidence: there, it mostly meant peer-to-peer."""
        points = {"timing": round(0.48 * timing, 3)}
        if not answering and all(f.proto == "TCP" and f.syn and not f.ack for f in flows):
            points["nobody ever answers"] = 0.1
        hello = next((f.hello for f in flows if f.hello is not None), None)
        if hello is not None and hello.sni is None:
            points["encrypted, but names no server"] = 0.2
        return round(min(1.0, sum(points.values())), 4), points

    # ---- main --------------------------------------------------------------
    def run_window(self, flows: List[UniFlow], now: float, window_s: float = 30.0,
                   urgent: bool = False) -> List[Alert]:
        """`urgent`: only the checks that cannot wait for the window to close."""
        alerts: List[Alert] = []

        recon = self.recon.analyze_window(flows)
        scanners = {r.src_ip for r in recon if r.threat == "port_scan"}

        # 1) volumetric + slow-exhaustion (aggregated per destination)
        for r in self.floods.analyze_window(flows):
            victim_flows = [f for f in flows if f.dst_ip == r.dst_ip]
            if r.threat == "syn_flood" and scanners:
                # a fast scan is also a burst of half-open SYNs; if scanners sent most
                # of them, the port_scan alert already tells the right story
                scan_syn = sum(f.syn for f in victim_flows if f.src_ip in scanners)
                if scan_syn > 0.5 * sum(f.syn for f in victim_flows):
                    continue
            fl = victim_flows[0] if victim_flows else flows[0]
            a = Alert(now, "floods", r.threat, severity_for(r.confidence), r.confidence,
                      f"*->{r.dst_ip}", f"{FLOOD_NAMES[r.threat]} against {r.dst_ip}",
                      evidence=r.evidence)
            alerts.append(self._emit(a, fl, r.evidence, now, victim_flows or None))

        # 1b) reconnaissance + exfiltration. Exfil leans on GHOSTFLOW: the ACKs we
        # can see are receipts for the return bytes we can't.
        by_pair: Dict[Tuple[str, str], List[UniFlow]] = {}
        for f in flows:
            by_pair.setdefault((f.src_ip, f.dst_ip), []).append(f)
        for r in recon:
            a = Alert(now, "recon" if r.threat == "port_scan" else "ghostflow", r.threat,
                      severity_for(r.confidence), r.confidence, r.flow_key, r.title,
                      evidence=r.evidence)
            alerts.append(self._emit(a, r.flow, r.evidence, now,
                                     by_pair.get((r.src_ip, r.dst_ip))))

        if urgent:
            return alerts

        # 2) beaconing (per src->dst channel; event = flow start time)
        for (src, dst), fl in by_pair.items():
            if (dst, src) in by_pair and self._is_answering(fl):
                continue            # we see both halves: report the caller, not the echo
            a = self.beacon_alert(src, dst, fl, [f.start_ts for f in fl],
                                  [f.bytes for f in fl], now)
            if a:
                alerts.append(a)

        # 2b) encrypted sessions: fingerprint + sizes + timing, nothing decrypted
        for e in self.encrypted.analyze_window(flows):
            a = Alert(now, "veil", "encrypted_c2", severity_for(e.confidence), e.confidence,
                      f"{e.src_ip}->{e.dst_ip}", e.title, evidence=e.evidence,
                      contributions=e.points)
            alerts.append(self._emit(a, e.flows[0], e.evidence, now, e.flows))

        # 3) DNS tunnelling FIRST — its 2LDs are then excluded from DGA scoring
        # (a tunnel's many high-entropy subdomains would otherwise each look DGA-ish).
        # Aggregate qnames/qtypes PER 2LD directly (never per (flow x qname), which
        # would be O(n^2) on a real tunnel capturing tens of thousands of queries).
        by_2ld: Dict[str, dict] = {}
        for f in flows:
            for q, qt in zip(f.dns_qnames, f.dns_qtypes):
                d = self._registrable(q)
                e = by_2ld.get(d)
                if e is None:
                    e = by_2ld[d] = {"qn": [], "qt": [], "uniq": set(), "flow": f}
                e["qn"].append(q); e["qt"].append(qt); e["uniq"].add(q)

        tunnel_domains = set()
        for domain, e in by_2ld.items():
            tr = self.tunnel.analyze(domain, e["qn"], e["qt"], window_s)
            if tr.is_tunnel:
                tunnel_domains.add(domain)
                a = Alert(now, "dns_tunnel", "dns_tunnelling", severity_for(tr.confidence),
                          tr.confidence, f"*->{domain}",
                          f"DNS tunnel over {domain}: ~{tr.uplink_bytes_est} B uplink encoded",
                          evidence=tr.features)
                alerts.append(self._emit(a, e["flow"], tr.features, now))

        # 4) DGA (trained model via BABEL). A DGA rendezvous domain is a DISTINCT
        # 2LD queried ~once; a tunnel is ONE 2LD with many subdomains. So skip DGA
        # scoring on any subdomain-heavy 2LD (detected tunnels + near-threshold
        # tunnel-like domains) — that traffic is the tunnel detector's job.
        skip_dga = set(tunnel_domains) | {d for d, e in by_2ld.items() if len(e["uniq"]) >= 12}

        # One verdict per domain, one alert per host: an infected machine tries hundreds
        # of names, and hundreds of alerts would bury the one line that matters.
        by_host: Dict[str, dict] = {}
        verdicts: Dict[str, object] = {}
        asked: Dict[str, set] = {}
        for f in flows:
            for q in f.dns_qnames:
                if is_local_name(q) or self._registrable(q) in skip_dga:
                    continue
                lbl = registrable_label(q) or q
                d = verdicts.get(lbl)
                if d is None:
                    d = verdicts[lbl] = self.dga.score(q)
                asked.setdefault(f.src_ip, set()).add(lbl)
                if d.is_dga:
                    h = by_host.setdefault(f.src_ip, {"names": {}, "flows": []})
                    if lbl not in h["names"]:
                        h["names"][lbl] = d
                    h["flows"].append(f)
        for src, h in by_host.items():
            found = sorted(h["names"].values(), key=lambda d: -d.prob_dga)
            top, n, names = found[0], len(found), len(asked[src])
            # The model misreads one real name in a hundred, so whoever visits enough sites
            # collects a few. What counts is more, or odder, names than luck hands out. A campus
            # rolls these dice thousands of times an hour, hence the small numbers.
            odd = sorted(d.rarity for d in found)
            luck = min(1.0, n * min(by_luck(k, names, r) for k, r in enumerate(odd, 1)))
            if luck > 1e-2:
                continue
            conf = round(top.prob_dga * (1.0 if luck < 1e-6 else 0.6 if luck < 1e-4 else 0.4), 4)
            ev = {"domains_flagged": n, "names_looked_up": names, "chance_by_luck": float(f"{luck:.2g}"),
                  "examples": [d.label for d in found[:10]], "family_hint": top.family_hint, **top.features}
            a = Alert(now, "dga", "dga_domain", severity_for(conf), conf, f"{src}->DNS",
                      f"{src} looked up {n} machine-made domain{'s' * (n > 1)} among {names}, e.g. {top.label}",
                      evidence=ev, contributions=top.contributions)
            alerts.append(self._emit(a, h["flows"][0], ev, now, h["flows"]))

        return alerts

    def seal(self, now: float):
        """Close the open evidence batch into a signed block."""
        return self.ledger.seal(now)
