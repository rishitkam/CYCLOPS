"""VEIL: malware inside encrypted sessions, without decrypting any.

A TLS session still shows, in the clear, how the client introduced itself (tls.py) and
how much it sent and when. The replies are on the side we cannot see, but our ACK
numbers give their sizes away too. An implant polling its server looks like this on a
real Cobalt Strike capture, from the client's half alone:

    638 bytes out, 317 bytes back, every 60.6 s, no server name. Nineteen times.

A fingerprint alone proves nothing: on that same capture Cobalt Strike shares its TLS
stack with Windows itself. So an alert needs evidence of BOTH kinds, who is speaking
and how they behave. The score is a sum of stated points, not a trained model.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional

from ..home import HomeNet
from ..types import UniFlow

USUAL_PORTS = frozenset((443, 465, 563, 587, 636, 853, 989, 990, 993, 995, 5061, 5223, 8443))
MIN_SESSIONS = 5


@dataclass
class EncryptedResult:
    src_ip: str
    dst_ip: str
    dst_port: int
    score: float
    confidence: float
    title: str
    flows: List[UniFlow]
    evidence: dict = field(default_factory=dict)
    points: Dict[str, float] = field(default_factory=dict)


def _top_share(values: List[float]) -> float:
    return Counter(values).most_common(1)[0][1] / len(values) if values else 0.0


class EncryptedSessionDetector:
    def __init__(self, name_score: Optional[Callable[[str], float]] = None,
                 watchlist: Optional[Mapping[str, str]] = None, threshold: float = 4.0,
                 home: Optional[HomeNet] = None):
        """`name_score`: probability that a server name is machine-made (BABEL).
        `watchlist`: JA3 or JA4 -> label, supplied by the operator."""
        self.name_score = name_score
        self.watchlist = dict(watchlist or {})
        self.threshold = threshold
        self.home = home or HomeNet()

    def analyze_window(self, flows: List[UniFlow]) -> List[EncryptedResult]:
        sessions = [f for f in flows if f.hello is not None and f.hello.side == "client"]
        channels: Dict[tuple, List[UniFlow]] = defaultdict(list)
        servers_of: Dict[str, set] = defaultdict(set)       # fingerprint -> servers it calls
        for f in sessions:
            channels[(f.src_ip, f.dst_ip, f.dst_port)].append(f)
            servers_of[f.hello.ja4].add(f.dst_ip)
        out = []
        for (src, dst, port), fl in channels.items():
            r = self._judge(src, dst, port, fl, servers_of, len(sessions) - len(fl))
            if r is not None:
                out.append(r)
        return out

    def _judge(self, src, dst, port, fl, servers_of, others) -> Optional[EncryptedResult]:
        if len(fl) < MIN_SESSIONS or not self.home.outside(dst) or not self.home.leaves(src, dst):
            return None
        fl = sorted(fl, key=lambda f: f.start_ts)
        hello = fl[0].hello
        who: Dict[str, float] = {}
        name = next((f.hello.sni for f in fl if f.hello.sni), None)
        if name is None:
            who["no server name"] = 1.5
        elif self.name_score and self.name_score(name) >= 0.9:
            who["machine-made server name"] = 2.0
        listed = self.watchlist.get(hello.ja4) or self.watchlist.get(hello.ja3)
        if listed:
            who[f"fingerprint on watchlist: {listed}"] = 2.0
        if port not in USUAL_PORTS:
            who[f"TLS on port {port}"] = 1.0
        if others >= 10 and servers_of[hello.ja4] == {dst}:
            who["software seen talking to this server only"] = 1.0

        how: Dict[str, float] = {}
        sent = [f.bytes for f in fl]
        got = [f.ack_progress for f in fl if f.ack_samples >= 2]
        if _top_share(sent) >= 0.6:
            how["identical request sizes"] = 1.5
        if len(got) >= MIN_SESSIONS and _top_share(got) >= 0.6:
            how["identical reply sizes (rebuilt from ACKs)"] = 1.0
        gaps = [b.start_ts - a.start_ts for a, b in zip(fl, fl[1:])]
        mean = sum(gaps) / len(gaps)
        mid = sorted(gaps)[len(gaps) // 2]
        steady = sum(1 for g in gaps if mid and abs(g - mid) <= 0.4 * mid) / len(gaps)
        if mid >= 1.0 and steady >= 0.75:
            how["clockwork timing"] = 1.5
        score = sum(who.values()) + sum(how.values())
        if not who or not how or score < self.threshold:
            return None
        return EncryptedResult(
            src, dst, port, round(score, 2), round(1 / (1 + math.exp(-(score - 3.0))), 4),
            f"Encrypted C2 pattern {src} -> {name or dst}:{port}, {len(fl)} sessions", fl,
            {"sessions": len(fl), "server_name": name, "ja4": hello.ja4, "ja3": hello.ja3,
             "typical_request_bytes": Counter(sent).most_common(1)[0][0],
             "typical_reply_bytes": Counter(got).most_common(1)[0][0] if got else None,
             "median_gap_s": round(mid, 1), "mean_gap_s": round(mean, 1),
             "who": list(who), "how": list(how)}, {**who, **how})
