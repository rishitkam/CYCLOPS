"""The blind-spot meter: how much of this traffic could we not judge, and why?

A sensor that reports "no threats" without saying what it could not see is lying by
omission. For each question an analyst cares about, every relevant half-flow either lets
us answer it or gives one reason why not. Shares are by bytes on the wire we can see and
by flow count, because one download should not hide a thousand unreadable lookups.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Tuple

from .pipeline import BENIGN_PERIODIC_PORTS
from .types import UniFlow

QUESTIONS = {
    "reply": "How much came back?",
    "lookup": "Which names were looked up?",
    "site": "Which site is the encrypted session for?",
    "software": "What software is talking?",
    "rhythm": "Is it calling home on a clock?",
}

# Public resolvers that offer DNS over HTTPS. A session to one of these on 443 is most
# likely a lookup we cannot read. Not exhaustive: a private DoH server looks like any site.
DOH_RESOLVERS = frozenset((
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "208.67.222.222",
    "208.67.220.220", "94.140.14.14", "94.140.15.15", "2606:4700:4700::1111",
    "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"))
_TLS = frozenset((443, 465, 853, 993, 995, 8443))


def _reply(f: UniFlow) -> Optional[str]:
    if f.proto == "ICMP":
        return "skip"
    if f.from_record:
        return "flow record: no ACK numbers in it"
    if f.proto == "UDP":
        if 443 in (f.src_port, f.dst_port):
            return "QUIC encrypts its ACK numbers"
        return "UDP has no ACK numbers"
    if f.ack == 0:
        return None                     # nobody answered: that is an answer
    return None if f.ack_samples >= 2 else "too few ACKs seen"


def _lookup(f: UniFlow) -> Optional[str]:
    if 853 in (f.src_port, f.dst_port):
        return "encrypted DNS (port 853)"
    if f.dst_port == 443 and f.dst_ip in DOH_RESOLVERS or f.src_port == 443 and f.src_ip in DOH_RESOLVERS:
        return "encrypted DNS (over HTTPS)"
    if 53 not in (f.src_port, f.dst_port):
        return "skip"
    if f.dns_qnames:
        return None
    return "flow record: no names in it" if f.from_record else "DNS we could not parse"


def _tls_side(f: UniFlow) -> Optional[str]:
    """'client' or 'server' when this is an encrypted session, else None."""
    if f.data_packets == 0:
        return None
    return "client" if f.dst_port in _TLS else "server" if f.src_port in _TLS else None


def _site(f: UniFlow) -> Optional[str]:
    side = _tls_side(f)
    if side is None:
        return "skip"
    if f.from_record:
        return "flow record: no names in it"
    if f.proto == "UDP":
        return "QUIC wraps the greeting"
    if side == "server":
        return "only the server's half is visible"
    if f.hello is None:
        return "joined after the greeting" if not f.syn else "no TLS greeting found"
    return None if f.hello.sni else "client sent no name"


def _software(f: UniFlow) -> Optional[str]:
    side = _tls_side(f)
    if side is None:
        return "skip"
    if f.from_record:
        return "flow record: no greeting in it"
    if f.proto == "UDP":
        return "QUIC wraps the greeting"
    if f.hello is None:
        return "joined after the greeting" if not (f.syn or f.synack) else "no TLS greeting found"
    return None


def _count(calls: int, need: int) -> Optional[str]:
    return None if calls >= need else f"fewer than {need} calls so far"


_PER_FLOW = {"reply": _reply, "lookup": _lookup, "site": _site, "software": _software}


class Coverage:
    """Running totals; feed it every window's flows."""

    def __init__(self, min_events: int = 8):
        self.min_events = min_events
        self.seen: Dict[str, List[int]] = {q: [0, 0] for q in QUESTIONS}        # flows, bytes
        self.known: Dict[str, List[int]] = {q: [0, 0] for q in QUESTIONS}
        self.why: Dict[str, Dict[str, List[int]]] = {q: defaultdict(lambda: [0, 0]) for q in QUESTIONS}
        self.sampled = 0

    def _add(self, q: str, reason: Optional[str], flows: int, size: int) -> None:
        for box in (self.seen[q], self.known[q] if reason is None else self.why[q][reason]):
            box[0] += flows
            box[1] += size

    def add(self, flows: Iterable[UniFlow]) -> None:
        pairs: Dict[Tuple[str, str], List[int]] = defaultdict(lambda: [0, 0])
        for f in flows:
            self.sampled += f.sampling > 1
            for q, ask in _PER_FLOW.items():
                reason = ask(f)
                if reason != "skip":
                    self._add(q, reason, 1, f.bytes)
            if f.dst_port not in BENIGN_PERIODIC_PORTS and f.src_port not in BENIGN_PERIODIC_PORTS:
                box = pairs[(f.src_ip, f.dst_ip)]
                box[0] += 1
                box[1] += f.bytes
        for n, size in pairs.values():
            self._add("rhythm", _count(n, self.min_events), n, size)

    def report(self) -> List[dict]:
        out = []
        for q, text in QUESTIONS.items():
            n, size = self.seen[q]
            row = {"id": q, "question": text, "flows": n, "bytes": size,
                   "answered_flows": self.known[q][0], "answered_bytes": self.known[q][1],
                   "answered_share": round(self.known[q][0] / n, 4) if n else None,
                   "why_not": [{"reason": r, "flows": c, "bytes": b, "share": round(c / n, 4)}
                               for r, (c, b) in sorted(self.why[q].items(), key=lambda kv: -kv[1][0])]}
            out.append(row)
        return out
