"""
End-to-end passive pipeline: packets -> half-flows -> detectors -> scored,
evidence-anchored alerts. Deterministic and replayable for forensic use.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import hashlib

from .types import Packet, UniFlow, Alert
from .domains import registrable_domain, registrable_label
from .halfflow import HalfFlowReconstructor
from .detectors.beaconing import SpectralBeaconDetector
from .detectors.dga import DGAClassifier
from .detectors.dns_tunnel import DNSTunnelDetector
from .detectors.floods import FloodSlowlorisDetector
from .detectors.recon import ReconExfilDetector
from .evidence.ledger import EvidenceLedger, EvidenceBundle

MODEL_ID = "halfsight-ensemble"
MODEL_VERSION = "0.4.0"

# Services that are periodic by design: recursive DNS (covered by the DGA/tunnel
# path) and NTP/chrony. A production build swaps this for a 2LD/ASN reputation
# prior; here it is a cheap, honest allowlist.
BENIGN_PERIODIC_PORTS = frozenset((53, 123, 323))

MAX_EVIDENCE_HASHES = 256   # packet hashes sealed per alert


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

    def snapshot(self) -> List[UniFlow]:
        return list(self.flows.values())


class Pipeline:
    def __init__(self, sensor_id: str = "enclave-sensor-01",
                 ledger: Optional[EvidenceLedger] = None):
        """`ledger`: pass a persistent one to keep evidence across runs. The default is
        in-memory with a throwaway key, which is right for tests and one-off CLI runs."""
        self.hf = HalfFlowReconstructor()
        self.beacon = SpectralBeaconDetector()
        self.dga = DGAClassifier()
        self.tunnel = DNSTunnelDetector()
        self.floods = FloodSlowlorisDetector()
        self.recon = ReconExfilDetector()
        self.ledger = ledger or EvidenceLedger(sensor_id)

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
        """Seal an alert. `flows` = every flow behind it, when it is more than one."""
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

    def beacon_alert(self, src: str, dst: str, flows: List[UniFlow], events: List[float],
                     sizes: List[int], now: float) -> Optional[Alert]:
        """Run SPECTER on one src->dst channel; seal and return an alert if it beacons.

        Shared by the per-window pass and the cross-window pass in streaming ingest,
        so both apply the same allowlist and both leave evidence in the ledger.
        """
        periodic_ok = sum(1 for f in flows if f.dst_port in BENIGN_PERIODIC_PORTS)
        if len(events) < self.beacon.min_events or periodic_ok / len(flows) > 0.5:
            return None
        br = self.beacon.analyze(sorted(events), sizes)
        if not br.is_beacon:
            return None
        ev = {**br.evidence, "period_s": br.period_s, "jitter_pct": br.jitter_pct}
        a = Alert(now, "beaconing", "c2_beaconing", severity_for(br.confidence),
                  br.confidence, f"{src}->{dst}",
                  f"C2 beacon {src} -> {dst} every ~{br.period_s}s (jitter {br.jitter_pct}%)",
                  evidence=ev)
        return self._emit(a, flows[0], ev, now, flows)

    # ---- main --------------------------------------------------------------
    def run_window(self, flows: List[UniFlow], now: float, window_s: float = 30.0) -> List[Alert]:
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
                      f"*->{r.dst_ip}", f"{r.threat.replace('_',' ').title()} against {r.dst_ip}",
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

        # 2) beaconing (per src->dst channel; event = flow start time)
        for (src, dst), fl in by_pair.items():
            a = self.beacon_alert(src, dst, fl, [f.start_ts for f in fl],
                                  [f.bytes for f in fl], now)
            if a:
                alerts.append(a)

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

        seen_dga = set()
        for f in flows:
            for q in f.dns_qnames:
                if self._registrable(q) in skip_dga:
                    continue
                lbl = registrable_label(q) or q     # one verdict per domain, not per query
                if lbl in seen_dga:
                    continue
                seen_dga.add(lbl)
                d = self.dga.score(q)
                if d.is_dga:
                    a = Alert(now, "dga", "dga_domain", severity_for(d.prob_dga), d.prob_dga,
                              f.key, f"DGA domain observed: {q} ({d.family_hint})",
                              evidence=d.features, contributions=d.contributions)
                    alerts.append(self._emit(a, f, d.features, now))

        return alerts

    def seal(self, now: float):
        """Close the open evidence batch into a signed block."""
        return self.ledger.seal(now)
