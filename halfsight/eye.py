"""Cover One Eye: hide half of a real conversation, rebuild it, then compare.

Most claims about one-way analysis cannot be checked, because the other half was never
recorded. With a normal two-way capture they can. `cover` splits it into the half a
one-way tap would see and the half it would not. `rebuild` gets only the first.
`grade` brings the second back, after the answer has been written down.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .caliber import reply_range
from .coverage import _reply
from .halfflow import HalfFlowReconstructor
from .pipeline import FlowTable
from .types import Packet, UniFlow

Key = Tuple[str, str, int, int, str]


def _key(f) -> Key:
    return (f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.proto)


def _other(k: Key) -> Key:
    return (k[1], k[0], k[3], k[2], k[4])


@dataclass
class Halves:
    visible: FlowTable = field(default_factory=FlowTable)
    hidden: FlowTable = field(default_factory=FlowTable)
    packets: List[int] = field(default_factory=lambda: [0, 0])     # visible, hidden
    clock: float = 0.0


def cover(packets: Iterable[Packet], keep: str = "caller") -> Halves:
    """`keep`: "caller" keeps the side that spoke first, "server" the side that answered."""
    if keep not in ("caller", "server"):
        raise ValueError("keep must be 'caller' or 'server'")
    h, caller = Halves(), {}
    for p in packets:
        k = _key(p)
        if k not in caller:
            # a capture can start mid-conversation or show the SYN-ACK first
            answer = p.proto == "TCP" and p.tcp_flags & 0x12 == 0x12
            caller[k], caller[_other(k)] = not answer, answer
        seen = caller[k] == (keep == "caller")
        (h.visible if seen else h.hidden).ingest(p)
        h.packets[not seen] += 1
        h.clock = max(h.clock, p.ts)
    return h


def rebuild(visible: Iterable[UniFlow]) -> List[dict]:
    """What the unseen side sent, per connection, from the seen side alone."""
    hf, out = HalfFlowReconstructor(), []
    for f in visible:
        reason = _reply(f)
        if reason == "skip":
            continue
        guess: Optional[int] = None
        if reason is None:
            guess = _unseen_bytes(f, hf)
        out.append({"src": f.src_ip, "sport": f.src_port, "dst": f.dst_ip, "dport": f.dst_port,
                    "proto": f.proto, "sent": f.bytes, "name": f.sni_names[0] if f.sni_names else None,
                    "rebuilt": guess, "why_not": reason,
                    "range": None if guess is None else reply_range(guess),
                    "rtt_ms": round(f.handshake_rtt * 1000, 2) if f.handshake_rtt is not None
                    and f.handshake_rtt <= 3.0 else None})
    out.sort(key=lambda r: -(r["rebuilt"] if r["rebuilt"] is not None else -1))
    return out


def _unseen_bytes(f: UniFlow, hf: HalfFlowReconstructor) -> int:
    est, method, _ = hf.reconstruct_reverse_bytes(f)
    return int(est) if method == "ack-derivative" and est else 0


def grade(rebuilt: List[dict], hidden: FlowTable, visible: FlowTable) -> dict:
    """Add the truth to each row and sum up. Rows we declined to answer stay declined."""
    rows, real, guess, errors, exact, inside = [], 0, 0, [], 0, 0
    for r in rebuilt:
        k = (r["dst"], r["src"], r["dport"], r["sport"], r["proto"])
        f = hidden.flows.get(k)
        true = f.bytes if f else 0
        row = {**r, "real": true, "real_rtt_ms": None, "error": None}
        if r["rebuilt"] is not None:
            real, guess = real + true, guess + r["rebuilt"]
            exact += abs(r["rebuilt"] - true) <= 1          # a closing FIN counts as one byte
            row["inside"] = r["range"][0] - 1 <= true <= r["range"][1]
            inside += row["inside"]
            if true:
                row["error"] = round((r["rebuilt"] - true) / true, 6)
                errors.append(abs(row["error"]))
        mine = visible.flows.get(_other(k))
        if f and mine and f.synack and mine.syn:
            row["real_rtt_ms"] = round((f.start_ts - mine.start_ts) * 1000, 2)
        rows.append(row)
    errors.sort()
    judged = sum(r["rebuilt"] is not None for r in rows)
    return {"connections": rows, "judged": judged, "declined": len(rows) - judged,
            "real_bytes": real, "rebuilt_bytes": guess, "exact": exact, "inside_range": inside,
            "total_error": round((guess - real) / real, 6) if real else None,
            "median_error": errors[len(errors) // 2] if errors else None,
            "within_1pct": round(sum(e <= 0.01 for e in errors) / len(errors), 4) if errors else None}
