"""
Volumetric-DoS and slow-exhaustion detection from one-directional flow.

Covers five related threats a diode can see without the return path:

  * SYN flood — a storm of SYNs to a victim that never complete. Because we
    never see the SYN-ACK, we lean on half-open ratio, source-IP spread
    (spoofing entropy) and the half-flow *liveness* score (spoofed sources have
    no coherent TCP-timestamp clock).
  * UDP flood — high packet/byte rate to a victim from many sources with
    near-uniform tiny payloads.
  * Reflection/amplification — the observed side is the *reflected* traffic:
    large UDP responses from classic amplifiers (DNS/NTP/memcached/SSDP source
    ports) converging on one victim.
  * ICMP flood — more pings per second at one host than anyone has a use for.
  * Slowloris / slow-HTTP — the opposite of volumetric: a few dozen long-lived,
    low-byte-rate, partial-header connections holding a web server's pool open.

Detection aggregates per destination inside a sliding window. Source-IP entropy
is the spoofing tell; the half-flow liveness signal is what lets us separate a
real flash crowd (live hosts, coherent clocks) from a spoofed flood.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Dict
from collections import Counter
import math

import numpy as np

from ..types import UniFlow
from ..halfflow import HalfFlowReconstructor

_AMPLIFIER_PORTS = {
    53: "DNS", 123: "NTP", 11211: "memcached", 1900: "SSDP", 389: "CLDAP",
    500: "ISAKMP", 4500: "IPsec-NAT-T", 19: "chargen", 17: "QOTD", 520: "RIP", 161: "SNMP",
    111: "Portmap", 3702: "WS-Discovery", 5683: "CoAP", 137: "NetBIOS",
    27015: "SrcDS", 69: "TFTP", 5060: "SIP", 37810: "DVR/IoT", 10001: "Ubiquiti",
}


MIN_FLOOD_SYNS = 100        # one page load can open 50 connections in a second


@dataclass
class FloodResult:
    dst_ip: str
    threat: str                 # 'syn_flood'|'udp_flood'|'icmp_flood'|'reflection_amplification'|'slowloris'|'benign'
    score: float
    confidence: float
    evidence: dict = field(default_factory=dict)


def _ip_entropy(ips: List[str]) -> float:
    """Normalized Shannon entropy of the source-IP distribution, [0,1]."""
    if not ips:
        return 0.0
    counts: Dict[str, int] = {}
    for ip in ips:
        counts[ip] = counts.get(ip, 0) + 1
    n = len(ips)
    h = -sum((c / n) * math.log2(c / n) for c in counts.values())
    u = len(counts)
    return h / math.log2(u) if u > 1 else 0.0


def _packet_series(flows: List[UniFlow]):
    """Per-packet (timestamps, sizes, flow index); flow records without a packet
    series collapse onto start_ts."""
    ts, size, idx = [], [], []
    for i, f in enumerate(flows):
        if f.arrival_ts and len(f.arrival_ts) == len(f.payload_sizes):
            ts.extend(f.arrival_ts); size.extend(f.payload_sizes)
            idx.extend([i] * len(f.arrival_ts))
        elif f.packets:
            ts.extend([f.start_ts] * f.packets)
            size.extend([f.bytes / f.packets] * f.packets)
            idx.extend([i] * f.packets)
    return np.array(ts, float), np.array(size, float), np.array(idx, int)


def _peak_window(ts, weight, window_s: float):
    """Boolean mask of the events inside the heaviest window_s-long window."""
    order = np.argsort(ts, kind="stable")
    t = ts[order]
    cum = np.concatenate([[0.0], np.cumsum(weight[order])])
    hi = np.searchsorted(t, t + window_s, side="right")
    i = int(np.argmax(cum[hi] - cum[:-1]))
    mask = np.zeros(len(ts), bool)
    mask[order[i:hi[i]]] = True
    return mask


def _peak_overlap(flows: List[UniFlow]) -> int:
    """Most flows open at the same moment."""
    edges = sorted([(f.start_ts, 1) for f in flows] + [(f.last_ts, -1) for f in flows])
    peak = now = 0
    for _, step in edges:
        now += step
        peak = max(peak, now)
    return peak


class FloodSlowlorisDetector:
    def __init__(self, window_s: float = 10.0,
                 syn_rate_thr: float = 40.0, udp_pps_thr: float = 500.0,
                 slowloris_min_conns: int = 20, icmp_pps_thr: float = 200.0):
        self.window_s = window_s
        self.syn_rate_thr = syn_rate_thr
        self.udp_pps_thr = udp_pps_thr
        self.slowloris_min_conns = slowloris_min_conns
        self.icmp_pps_thr = icmp_pps_thr
        self.hf = HalfFlowReconstructor()

    @staticmethod
    def _dribbles(f: UniFlow) -> bool:
        """At least three small helpings of something new."""
        helpings, said = f.data_packets - f.keep_alives, f.bytes - f.keep_alives
        if f.from_record and said < 2 * helpings:       # a record cannot show repeats, but one byte at a time is one
            return False
        return helpings >= 3 and said / helpings < 100

    def analyze_window(self, flows: List[UniFlow]) -> List[FloodResult]:
        by_dst: Dict[str, List[UniFlow]] = {}
        for f in flows:
            by_dst.setdefault(f.dst_ip, []).append(f)

        results = []
        for dst, fl in by_dst.items():
            results.extend(self._score_dst(dst, fl))
        return [r for r in results if r.threat != "benign"]

    def _peak_flag_flows(self, flows, attr: str, span: float, w: float):
        """(rate, participating flows) for a TCP flag counter. Beyond one window we
        use the peak window, so hours of normal traffic cannot dilute a burst."""
        hit = [f for f in flows if f.proto == "TCP" and getattr(f, attr) > 0]
        n = np.array([getattr(f, attr) for f in hit], float)
        if not hit or span <= self.window_s:
            return float(n.sum()) / w, hit
        # SYNs open the flow, so start_ts stands in for each SYN's own timestamp
        m = _peak_window(np.array([f.start_ts for f in hit], float), n, self.window_s)
        return float(n[m].sum()) / self.window_s, [f for f, k in zip(hit, m) if k]

    def _score_dst(self, dst: str, flows: List[UniFlow]) -> List[FloodResult]:
        out = []
        # Captures shorter than window_s are rated over their ACTUAL span (real ones
        # are often sub-second bursts; the floor avoids divide-by-tiny). Longer ones
        # are rated over their busiest window_s, see _peak_window.
        starts = [f.start_ts for f in flows]; lasts = [f.last_ts for f in flows]
        span = (max(lasts) - min(starts)) if starts else 0.0
        w = max(0.5, span)
        long_span = span > self.window_s
        peak_s = round(self.window_s if long_span else w, 3)
        srcs = [f.src_ip for f in flows]

        # ---- SYN flood -----------------------------------------------------
        syn_rate, syn_flows = self._peak_flag_flows(flows, "syn", span, w)
        if sum(f.syn for f in syn_flows) >= MIN_FLOOD_SYNS and syn_rate >= self.syn_rate_thr:
            syn_srcs = [f.src_ip for f in syn_flows]
            syn_entropy = _ip_entropy(syn_srcs)
            liveness = [self.hf.estimate(f).liveness_score for f in syn_flows]
            mean_live = sum(liveness) / len(liveness) if liveness else 0.5
            half_open = sum(self.hf.half_open_ratio(f) for f in syn_flows) / len(syn_flows)
            drive = (min(1.0, syn_rate / self.syn_rate_thr) * 0.4
                     + half_open * 0.25 + syn_entropy * 0.2 + (1.0 - mean_live) * 0.15)
            if half_open > 0.6:
                out.append(FloodResult(dst, "syn_flood", round(min(1.0, drive), 4),
                    round(min(1.0, drive) * (0.7 + 0.3 * (1 - mean_live)), 4),
                    {"syn_rate_hz": round(syn_rate, 1), "unique_sources": len(set(syn_srcs)),
                     "peak_window_s": peak_s,
                     "src_ip_entropy": round(syn_entropy, 3), "half_open_ratio": round(half_open, 3),
                     "mean_liveness": round(mean_live, 3),
                     "note": "low liveness + high src entropy => spoofed sources"}))

        # ---- TCP SYN-ACK reflection (reflectors answer a spoofed victim's SYNs) --
        synack_rate, sa_flows = self._peak_flag_flows(flows, "synack", span, w)
        if sa_flows:
            total_synack = sum(f.synack for f in sa_flows)
            lo = min(f.start_ts for f in sa_flows); hi = max(f.start_ts for f in sa_flows)
            total_syn_all = sum(f.syn for f in flows if f.proto == "TCP"
                                and (not long_span or lo <= f.start_ts <= hi))
            sa_srcs = [f.src_ip for f in sa_flows]
            sa_entropy, n_sa = _ip_entropy(sa_srcs), len(set(sa_srcs))
            # a victim's ingress full of SYN-ACKs from many sources it never SYNed
            # to is reflected backscatter — the TCP analogue of UDP amplification.
            if synack_rate >= self.syn_rate_thr and n_sa >= 20 and total_synack > total_syn_all:
                drive = min(1.0, synack_rate / (self.syn_rate_thr * 4)) * 0.5 + sa_entropy * 0.5
                out.append(FloodResult(dst, "reflection_amplification",
                    round(min(1.0, max(0.6, drive)), 4), round(min(1.0, max(0.55, drive * 0.9)), 4),
                    {"amplifier": "TCP SYN-ACK", "synack_rate_hz": round(synack_rate, 1),
                     "reflector_sources": n_sa, "src_ip_entropy": round(sa_entropy, 3),
                     "peak_window_s": peak_s,
                     "note": "reflected SYN-ACK backscatter from spoofed SYNs"}))

        # ---- UDP flood / reflection ---------------------------------------
        udp_flows = [f for f in flows if f.proto == "UDP"]
        if udp_flows:
            pkts = sum(f.packets for f in udp_flows)
            pps = pkts / w
            byte_rate = sum(f.bytes for f in udp_flows) / w
            # reflection: a MAJORITY of packets arrive FROM amplifier service ports
            # with a large average response — aggregate over the port, not per-flow
            # (a real DNS-ANY flood is many 1-packet reflector flows).
            amp_flows = [f for f in udp_flows if f.src_port in _AMPLIFIER_PORTS]
            amp_pkts = sum(f.packets for f in amp_flows)
            amp_bytes = sum(f.bytes for f in amp_flows)
            amp_share = amp_pkts / max(1, pkts)
            n_reflectors = len(set(f.src_ip for f in amp_flows))
            flood_srcs, flood_s = srcs, round(w, 3)
            if long_span:
                ts, size, idx = _packet_series(udp_flows)
                is_amp = np.array([f.src_port in _AMPLIFIER_PORTS for f in udp_flows])[idx]
                if is_amp.any():
                    # centre on the amplifier traffic so a big download elsewhere in
                    # the capture cannot steal the window
                    m = _peak_window(ts, size * is_amp, self.window_s)
                    byte_rate = float(size[m].sum()) / self.window_s
                    amp_share = float(is_amp[m].mean())
                    amp_pkts = int((m & is_amp).sum())
                    amp_bytes = float(size[m & is_amp].sum())
                    amp_flows = [udp_flows[i] for i in np.unique(idx[m & is_amp])]
                    n_reflectors = len(set(f.src_ip for f in amp_flows))
                m = _peak_window(ts, np.ones(len(ts)), self.window_s)
                per_src = Counter()
                for i, c in zip(*np.unique(idx[m], return_counts=True)):
                    per_src[udp_flows[i].src_ip] += int(c)
                n_pk = int(m.sum())
                # One QUIC/video download can burst past the threshold, so the peak
                # rule needs many sources and no single one carrying the traffic.
                if (pps < self.udp_pps_thr and len(per_src) >= 10
                        and max(per_src.values()) <= 0.5 * n_pk):
                    pps = n_pk / self.window_s
                    flood_srcs = [udp_flows[i].src_ip for i in np.unique(idx[m])]
                    flood_s = self.window_s
            amp_avg = amp_bytes / max(1, amp_pkts)
            # true reflection = a MAJORITY of packets from amplifier ports, large
            # average response, HIGH rate, and MANY distinct reflectors. Without the
            # rate + reflector-count guards a normal client<->resolver DNS chat (or a
            # low-rate DNS tunnel) would false-fire as amplification.
            if (amp_share > 0.5 and amp_avg > 180
                    and byte_rate >= 100_000 and n_reflectors >= 10):
                svc_port = Counter(f.src_port for f in amp_flows).most_common(1)[0][0]
                svc = _AMPLIFIER_PORTS.get(svc_port, "UDP")
                drive = min(1.0, byte_rate / (self.udp_pps_thr * 300))
                out.append(FloodResult(dst, "reflection_amplification",
                    round(max(0.6, drive), 4), round(max(0.55, drive * 0.9), 4),
                    {"amplifier": svc, "byte_rate_bps": int(byte_rate),
                     "reflector_sources": n_reflectors, "peak_window_s": peak_s,
                     "mean_response_size": round(amp_avg, 1)}))
            elif pps >= self.udp_pps_thr:
                src_entropy = _ip_entropy(flood_srcs)
                drive = min(1.0, pps / self.udp_pps_thr / 2) * 0.6 + src_entropy * 0.4
                out.append(FloodResult(dst, "udp_flood", round(min(1.0, drive), 4),
                    round(min(1.0, drive) * 0.85, 4),
                    {"pps": round(pps, 1), "unique_sources": len(set(flood_srcs)),
                     "peak_window_s": flood_s,
                     "src_ip_entropy": round(src_entropy, 3)}))

        # ---- ICMP flood ----------------------------------------------------
        # Nothing legitimate pings one host hundreds of times a second, so unlike UDP
        # this needs no minimum number of sources.
        icmp = [f for f in flows if f.proto == "ICMP"]
        if sum(f.packets for f in icmp) >= self.icmp_pps_thr:
            ts, _, idx = _packet_series(icmp)
            m = _peak_window(ts, np.ones(len(ts)), self.window_s)
            pps = float(m.sum()) / (self.window_s if long_span else w)
            if pps >= self.icmp_pps_thr:
                who = [icmp[i].src_ip for i in np.unique(idx[m])]
                drive = 0.6 + 0.4 * min(1.0, pps / (10 * self.icmp_pps_thr))
                out.append(FloodResult(dst, "icmp_flood", round(drive, 4), round(drive * 0.95, 4),
                    {"pps": round(pps, 1), "unique_sources": len(set(who)), "peak_window_s": peak_s}))

        # ---- Slowloris -----------------------------------------------------
        web = [f for f in flows if f.dst_port in (80, 443, 8080, 8443) and f.proto == "TCP"]
        # Slowloris feeds each connection a few header bytes at a time. An idle keep-alive
        # connection is just as slow but sent whole requests, or only repeats its last byte;
        # a client retrying a dead server never carries a byte.
        slow = [f for f in web if f.duration > 8.0 and 0 < f.byte_rate < 40.0 and self._dribbles(f)]
        if _peak_overlap(slow) >= self.slowloris_min_conns:
            mean_dur = sum(f.duration for f in slow) / len(slow)
            drive = min(1.0, len(slow) / (self.slowloris_min_conns * 2)) * 0.6 + min(1.0, mean_dur / 60) * 0.4
            out.append(FloodResult(dst, "slowloris", round(min(1.0, drive), 4),
                round(min(1.0, drive) * 0.9, 4),
                {"concurrent_slow_conns": _peak_overlap(slow), "mean_duration_s": round(mean_dur, 1),
                 "mean_byte_rate_bps": round(sum(f.byte_rate for f in slow) / len(slow), 1),
                 "partial_http_flows": sum(1 for f in slow if f.http_partial_count > 0)}))
        return out
