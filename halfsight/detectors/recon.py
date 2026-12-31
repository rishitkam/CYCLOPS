"""
Reconnaissance and data-exfiltration detection from one-directional flow.

  * Port scan — we see only the scanner's half, so "connection refused" is
    invisible. What remains is breadth: one source sending PROBE-LIKE flows (a
    few empty packets) to many ports on a host (vertical), the same port on many
    hosts (horizontal), or both (block). Breadth is a distinct count, not a rate,
    so slow scans count for as long as their flows stay in the window.
  * Data exfiltration — powered by GHOSTFLOW. We see only the outbound half, but
    its cumulative ACKs are receipts for what the peer sent back, so the
    outbound:return ratio is measured, not guessed. No ACK evidence, no alert.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from ..home import HomeNet
from ..types import UniFlow
from ..halfflow import HalfFlowReconstructor, WELLKNOWN_MAX
from .floods import _AMPLIFIER_PORTS

_TRACEROUTE_PORTS = range(33434, 33535)   # classic UDP traceroute walks these


SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "mail", 80: "web", 139: "Windows sharing", 443: "web",
            445: "Windows sharing", 1433: "SQL Server", 3306: "MySQL", 3389: "remote desktop", 5900: "VNC",
            6379: "Redis"}


def _spell(s: float) -> str:
    return f"{s:.0f} s" if s < 120 else f"{s / 60:.0f} min" if s < 7200 else f"{s / 3600:.1f} h"


@dataclass
class ReconResult:
    threat: str                 # 'port_scan' | 'data_exfiltration'
    src_ip: str
    dst_ip: str                 # '*' when the scan spans many hosts
    flow_key: str
    title: str
    score: float
    confidence: float
    evidence: dict = field(default_factory=dict)
    flow: Optional[UniFlow] = None


class ReconExfilDetector:
    def __init__(self, min_ports: int = 15, min_hosts: int = 20,
                 min_probe_ratio: float = 0.6, exfil_min_bytes: int = 5_000_000,
                 exfil_min_ratio: float = 10.0, home: Optional[HomeNet] = None,
                 not_dns_bytes: int = 100_000):
        self.home = home or HomeNet()
        self.min_ports = min_ports
        self.min_hosts = min_hosts
        self.min_probe_ratio = min_probe_ratio
        self.exfil_min_bytes = exfil_min_bytes
        self.exfil_min_ratio = exfil_min_ratio
        self.not_dns_bytes = not_dns_bytes
        self.hf = HalfFlowReconstructor()

    def analyze_window(self, flows: List[UniFlow]) -> List[ReconResult]:
        return self._scans(flows) + self._exfil(flows) + self._not_dns(flows)

    # ---- port scan ---------------------------------------------------------
    @staticmethod
    def _is_probe(f: UniFlow) -> bool:
        biggest = max(f.payload_sizes, default=0)
        # a reply leaves a service port for an ephemeral one: that is a server or
        # reflector answering, not a scanner asking.
        reply_shaped = f.src_port <= WELLKNOWN_MAX < f.dst_port
        if f.proto == "TCP":
            if f.packets > 3 or biggest > 80 or f.synack:
                return False
            if f.syn:
                return f.psh == 0          # SYN, SYN+RST, or connect() then close
            # FIN / NULL / XMAS: legal stacks always set ACK after the handshake.
            # A bare RST is backscatter, never a probe.
            return f.ack == 0 and f.rst == 0 and not reply_shaped
        if f.proto == "UDP":
            return (f.packets == 1 and biggest <= 100 and not reply_shaped
                    and f.src_port not in _AMPLIFIER_PORTS
                    and f.dst_port not in _TRACEROUTE_PORTS)
        return False

    @staticmethod
    def _one_service_answering(fl: List[UniFlow]) -> bool:
        """UDP from one fixed port to nothing but ephemeral ports: a server replying to
        many clients behind one address. A scan that skips every port below 1024 would
        look the same, but nobody scans like that."""
        return (fl[0].proto == "UDP" and len({f.src_port for f in fl}) == 1
                and min(f.dst_port for f in fl) > WELLKNOWN_MAX)

    def _scans(self, flows: List[UniFlow]) -> List[ReconResult]:
        # proto stays in the key so TCP and UDP breadth never add up to one scan
        vert: Dict[Tuple[str, str], Dict[str, List[UniFlow]]] = defaultdict(lambda: defaultdict(list))
        horiz: Dict[Tuple[str, str], Dict[int, List[UniFlow]]] = defaultdict(lambda: defaultdict(list))
        pair_total: Dict[tuple, int] = defaultdict(int)
        port_total: Dict[tuple, int] = defaultdict(int)
        for f in flows:
            pair_total[(f.src_ip, f.proto, f.dst_ip)] += 1
            port_total[(f.src_ip, f.proto, f.dst_port)] += 1
            if self._is_probe(f):
                vert[(f.src_ip, f.proto)][f.dst_ip].append(f)
                if f.proto == "TCP":     # one tiny UDP datagram to many hosts is just DNS/NTP
                    horiz[(f.src_ip, f.proto)][f.dst_port].append(f)

        out = []
        for (src, proto), by_dst in vert.items():
            v = {d: fl for d, fl in by_dst.items()
                 if len({f.dst_port for f in fl}) >= self.min_ports
                 and not self._one_service_answering(fl)
                 and len(fl) / pair_total[(src, proto, d)] >= self.min_probe_ratio}
            h = {p: fl for p, fl in horiz.get((src, proto), {}).items()
                 if len({f.dst_ip for f in fl}) >= self.min_hosts
                 and len(fl) / port_total[(src, proto, p)] >= self.min_probe_ratio}
            if len(v) > 1 and h:
                # ports x hosts is ONE scan; do not page the analyst per row and column
                fl = [f for x in v.values() for f in x]
                total = sum(pair_total[(src, proto, d)] for d in v)
                out.append(self._scan_result("block", src, "*", proto, fl, total))
                continue
            for d, fl in v.items():
                out.append(self._scan_result("vertical", src, d, proto, fl,
                                             pair_total[(src, proto, d)]))
            if h:
                fl = [f for x in h.values() for f in x]
                total = sum(port_total[(src, proto, p)] for p in h)
                out.append(self._scan_result("horizontal", src, "*", proto, fl, total))
        return out

    def _scan_result(self, kind: str, src: str, dst: str, proto: str,
                     fl: List[UniFlow], total: int) -> ReconResult:
        ports: Set[int] = {f.dst_port for f in fl}
        hosts = {f.dst_ip for f in fl}
        ratio = len(fl) / max(1, total)
        dur = max(f.last_ts for f in fl) - min(f.start_ts for f in fl)
        breadth = max(len(ports) / self.min_ports, len(hosts) / self.min_hosts)
        score = min(1.0, 0.6 + 0.1 * breadth) * ratio
        some = ", ".join(f"{p} ({SERVICES[p]})" if p in SERVICES else str(p) for p in sorted(ports)[:5])
        what = {"vertical": f"{len(ports)} {proto} ports on {dst}",
                "horizontal": f"{len(hosts)} machines on {proto} port{'s' * (len(ports) > 1)} {some}",
                "block": f"{len(ports)} {proto} ports across {len(hosts)} machines"}[kind]
        note = "empty probe-like flows only; replies are not visible on a one-way tap"
        if kind == "horizontal" and ports == {25}:
            note += ". Knocking on many mail servers is what a machine does when it sends spam"
        return ReconResult(
            "port_scan", src, dst, f"{src}->{dst}", f"{src} tried {what} in {_spell(dur)}",
            round(score, 4), round(score * 0.95, 4),
            {"scan_type": kind, "proto": proto, "distinct_ports": len(ports),
             "distinct_hosts": len(hosts), "probe_flows": len(fl),
             "probe_ratio": round(ratio, 3), "sample_ports": sorted(ports)[:10],
             "duration_s": round(dur, 2), "rate": round(len(fl) / max(1.0, dur), 2),
             "note": note},
            fl[0])

    # ---- something else on the DNS port --------------------------------------
    def _not_dns(self, flows: List[UniFlow]) -> List[ReconResult]:
        """DNS over TCP asks short questions. A machine that SENDS a lot over it is using
        the one port every firewall leaves open for something else."""
        pairs: Dict[Tuple[str, str], List[UniFlow]] = defaultdict(list)
        for f in flows:
            if f.proto == "TCP" and f.dst_port == 53 and self.home.inside(f.src_ip) and self.home.outside(f.dst_ip):
                pairs[(f.src_ip, f.dst_ip)].append(f)
        out = []
        for (src, dst), fl in pairs.items():
            sent = sum(f.bytes for f in fl)
            if sent < self.not_dns_bytes:
                continue
            score = min(0.84, 0.7 + 0.1 * math.log10(sent / self.not_dns_bytes))
            out.append(ReconResult(
                "dns_tunnelling", src, dst, f"{src}->{dst}",
                f"{src} sent {sent / 1e3:.0f} kB to {dst} over TCP port 53, which DNS never does",
                round(score, 4), round(score, 4),
                {"outbound_bytes": int(sent), "connections": len(fl),
                 "note": "a proxy, tunnel or VPN hiding on the DNS port"}, max(fl, key=lambda f: f.bytes)))
        return out

    # ---- data exfiltration -------------------------------------------------
    def _return_bytes(self, f: UniFlow) -> Optional[Tuple[float, str, float]]:
        """Measured return volume, or None when the ACKs give no evidence."""
        if f.proto != "TCP" or f.ack_samples < 3:
            return None
        est, method, unc = self.hf.reconstruct_reverse_bytes(f)
        if method == "ack-derivative" and est is not None:
            return est, method, unc
        # ACKs present but frozen: the peer sent nothing. A measured zero.
        return 0.0, "ack-frozen", max(0.02, f.ack_samples ** -0.5)

    def _exfil(self, flows: List[UniFlow]) -> List[ReconResult]:
        pairs: Dict[Tuple[str, str], list] = defaultdict(list)
        for f in flows:
            # flows without ACK evidence are left out of BOTH sides of the ratio
            m = self._return_bytes(f)
            if m is not None and self.hf.infer_role(f) == "client":
                pairs[(f.src_ip, f.dst_ip)].append((f, m))
        out = []
        for (src, dst), items in pairs.items():
            sent = sum(f.bytes for f, _ in items)
            if sent < self.exfil_min_bytes or not self.home.inside(src) or not self.home.outside(dst):
                continue
            back = sum(m[0] for _, m in items)
            ratio = sent / max(1.0, back)
            if ratio < self.exfil_min_ratio:
                continue
            unc = sum(f.bytes * m[2] for f, m in items) / sent
            # An upload proves an upload. 30 MB is somebody's holiday photos and stays a note;
            # it takes about 160 MB to one place in one window to interrupt anyone.
            score = min(1.0, 0.45 + 0.1 * math.log10(sent / self.exfil_min_bytes)
                        + 0.1 * min(1.0, ratio / (10 * self.exfil_min_ratio)))
            dur = max(f.last_ts for f, _ in items) - min(f.start_ts for f, _ in items)
            out.append(ReconResult(
                "data_exfiltration", src, dst, f"{src}->{dst}",
                f"{src} sent {sent / 1e6:.1f} MB to {dst} and got only {back / 1e3:.1f} kB back",
                round(score, 4), round(min(0.84, score * (1.0 - 0.25 * unc)), 4),
                {"outbound_bytes": int(sent), "reconstructed_return_bytes": int(back),
                 "out_in_ratio": round(ratio, 1),
                 "recon_method": "+".join(sorted({m[1] for _, m in items})),
                 "recon_rel_unc": round(unc, 4), "flows": len(items),
                 "duration_s": round(dur, 2),
                 "note": "return volume measured from ACKs; a legitimate cloud backup looks "
                         "identical, so check destination reputation"},
                max(items, key=lambda x: x[0].bytes)[0]))
        return out
