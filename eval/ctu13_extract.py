"""Turn CTU-13 captures into one-sided host features, and grade GHOSTFLOW on the way.

    python3 datasets/fetch_ctu13.py
    python3 -m eval.ctu13_extract            # every scenario on disk, one process each

The captures hold both directions, so for every connection we hide the reply, rebuild
it from the half we kept, and compare with what was really sent.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import re
import time
from pathlib import Path

import numpy as np

from halfsight.fastpath import flows_from_packets, read_windows
from halfsight.hostfeatures import GHOST, PLAIN, TRUTH, host_features, matrix
from halfsight.records import HalfFlows

DATA = Path(__file__).resolve().parents[1] / "datasets" / "ctu13"
WINDOW_S = 300.0

FAMILY = {1: "Neris", 2: "Neris", 3: "Rbot", 4: "Rbot", 5: "Virut", 6: "Donbot", 7: "Sogou",
          8: "Murlo", 9: "Neris", 10: "Rbot", 11: "Rbot", 12: "NSIS.ay", 13: "Virut"}


def _ip(last: str) -> int:
    a, b, c, d = map(int, last.split("."))
    return a << 24 | b << 16 | c << 8 | d


_TEN = [_ip(f"147.32.84.{x}") for x in (165, 191, 192, 193, 204, 205, 206, 207, 208, 209)]
INFECTED = {s: _TEN[:1] for s in FAMILY} | {9: _TEN, 10: _TEN, 11: _TEN[:3], 12: _TEN[:3]}
NORMAL = {s: [_ip(f"147.32.84.{x}") for x in (170, 134, 164)] for s in FAMILY}

ERR_BINS = np.r_[0, np.logspace(-6, 1, 141), np.inf]
SIZES = {"any": 1, "1kB+": 1_000, "10kB+": 10_000, "100kB+": 100_000}
RTT_BINS = np.r_[0, np.logspace(-6, 1, 141), np.inf]
REBUILT = [1, 1e3, 1e4, 1e5, 1e6, np.inf]               # what the ranges are sorted by: all we know live


def is_home(ip: np.ndarray) -> np.ndarray:
    return ip >> 16 == (147 << 8 | 32)


def one_machine(ip: np.ndarray) -> np.ndarray:
    """Not multicast, not broadcast: talking to everyone is not calling someone."""
    return (ip >> 28 != 14) & (ip != 0xFFFFFFFF)


def flip(h: HalfFlows) -> HalfFlows:
    """The same traffic seen from the receiving end."""
    return HalfFlows(h.cols | {"src": h.dst, "dst": h.src, "sport": h.dport, "dport": h.sport})


def match_reverse(h: HalfFlows) -> np.ndarray:
    """Index of each flow's other direction, or -1."""
    a = np.empty(len(h), dtype=[("h", "u8"), ("p", "u8")])
    b = np.empty_like(a)
    p = h.proto.astype(np.uint64) << np.uint64(32)
    s, d, sp, dp = (x.astype(np.uint64) for x in (h.src, h.dst, h.sport, h.dport))
    k32, k16 = np.uint64(32), np.uint64(16)
    a["h"], a["p"] = s << k32 | d, p | sp << k16 | dp
    b["h"], b["p"] = d << k32 | s, p | dp << k16 | sp
    order = np.argsort(a)
    pos = np.minimum(np.searchsorted(a[order], b), len(h) - 1)
    hit = order[pos]
    return np.where(a[hit] == b, hit, -1)


def with_holes(p: dict) -> HalfFlows:
    """Half-flows, plus how many distinct bytes were recorded and how many are missing between them."""
    h = flows_from_packets(p)
    n = len(p["ts"])
    if not n:
        return HalfFlows(h.cols | {"held": np.empty(0), "hole": np.empty(0)})
    hosts, rest = (p["src"] << 32) | p["dst"], (p["proto"] << 32) | (p["sport"] << 16) | p["dport"]
    order = np.lexsort((np.arange(n), rest, hosts))
    k1, k2 = hosts[order], rest[order]
    start = np.flatnonzero(np.r_[True, (k1[1:] != k1[:-1]) | (k2[1:] != k2[:-1])])
    owner = np.repeat(np.arange(len(start)), np.diff(np.r_[start, n]))
    seq, size = p["seq"][order], p["size"][order]
    data = np.flatnonzero((size > 0) & (p["proto"][order] == 6))
    held, hole = np.zeros(len(start)), np.zeros(len(start))
    if len(data):
        o, s, z = owner[data], seq[data], size[data]
        first = np.flatnonzero(np.r_[True, o[1:] != o[:-1]])
        base = np.repeat(s[first], np.diff(np.r_[first, len(o)]))
        rel = (s - base + 0x80000000 & 0xFFFFFFFF) - 0x80000000
        by = np.lexsort((rel, o))
        o, rel, end = o[by], rel[by], (rel + z)[by]
        # running furthest byte per flow: lift every flow above the last one, then accumulate
        lift = o.astype(np.float64) * 2.0 ** 33
        far = np.maximum.accumulate(end + lift) - lift
        first = np.r_[True, o[1:] != o[:-1]]
        before = np.where(first, rel, np.r_[0, far[:-1]])
        held += np.bincount(o, np.maximum(0, end - np.maximum(rel, before)), len(start))
        hole += np.bincount(o, np.where(first, 0, np.maximum(0, rel - before)), len(start))
    return HalfFlows(h.cols | {"held": held, "hole": hole})


class Grade:
    """Error histograms: rebuilt vs real, over millions of connections."""

    def __init__(self):
        self.err = {k: np.zeros(len(ERR_BINS) - 1, np.int64) for k in SIZES}
        self.miss = np.zeros((len(REBUILT) - 1, 2, len(ERR_BINS) - 1), np.int64)   # size, real is less/more, by how much
        self.rtt = np.zeros(len(RTT_BINS) - 1, np.int64)
        self.sums = np.zeros(6)  # tcp halves, measurable, real, rebuilt, timed, timed within 10%/5ms

    def add(self, h: HalfFlows, rev: np.ndarray) -> None:
        two = np.flatnonzero((rev >= 0) & (h.proto == 6))
        real, ghost = h.bytes[rev[two]].astype(float), h.ghost[two]
        ok = np.isfinite(ghost)
        self.sums[:4] += len(two), ok.sum(), real[ok].sum(), ghost[ok].sum()
        whole = ok & (h.hole[rev[two]] == 0)            # recordings that lost packets cannot grade us
        for k in range(len(REBUILT) - 1):
            mine = whole & (ghost >= REBUILT[k]) & (ghost < REBUILT[k + 1])
            off = (real[mine] - ghost[mine]) / ghost[mine]
            self.miss[k, 0] += np.histogram(-off[off < 0], ERR_BINS)[0]
            self.miss[k, 1] += np.histogram(off[off >= 0], ERR_BINS)[0]
        ok &= real > 0
        rel = np.abs(ghost[ok] - real[ok]) / real[ok]
        for name, least in SIZES.items():
            self.err[name] += np.histogram(rel[real[ok] >= least], ERR_BINS)[0]
        # truth for the round trip: our SYN to their SYN-ACK, which our half cannot see
        r = rev[two]
        t = ((h.syn[two] == 1) & (h.synack[r] == 1) & np.isfinite(h.rtt[two])
             & (h.t0[r] > h.t0[two]) & (h.rtt[two] <= 3.0))
        true, est = h.t0[r][t] - h.t0[two][t], h.rtt[two][t]
        off = np.abs(est - true)
        self.rtt += np.histogram(off, RTT_BINS)[0]
        self.sums[4:] += len(off), (off <= np.maximum(0.1 * true, 0.005)).sum()


def extract(s: int, path: str) -> dict:
    began, grade = time.time(), Grade()
    out = {"out": [], "in": []}
    packets = flows = windows = 0
    first = last = None
    for t0, h, n in read_windows(path, WINDOW_S, with_holes):
        packets, flows, windows = packets + n, flows + len(h), windows + 1
        first, last = t0 if first is None else first, t0 + WINDOW_S
        rev = match_reverse(h)
        grade.add(h, rev)
        real = np.where(rev >= 0, h.bytes[rev], 0)
        seen = (rev >= 0) & (h.pkts[rev] > h.rst[rev])          # a bare RST is not an answer
        for view, flowset, truth in (("out", h, {"bytes": real, "seen": seen}), ("in", flip(h), None)):
            home = is_home(flowset.src) & ~is_home(flowset.dst) & one_machine(flowset.dst)
            ids, f = host_features(flowset, WINDOW_S, home, truth)
            if len(ids):
                names = PLAIN + GHOST + (TRUTH if truth else [])
                out[view].append((np.full(len(ids), t0), ids, matrix(f, names).astype(np.float32)))
    save = {"scenario": s, "names": PLAIN + GHOST + TRUTH, "err": np.stack(list(grade.err.values())),
            "miss": grade.miss, "rtt": grade.rtt, "sums": grade.sums}
    for view, parts in out.items():
        t, ids, x = (np.concatenate(c) for c in zip(*parts))
        save |= {f"{view}_t": t, f"{view}_host": ids, f"{view}_x": x,
                 f"{view}_y": np.isin(ids, INFECTED[s]).astype(np.int8) - np.isin(ids, NORMAL[s])}
    (DATA / "features").mkdir(exist_ok=True)
    np.savez_compressed(DATA / "features" / f"S{s}.npz", **save)
    info = {"scenario": s, "family": FAMILY[s], "packets": packets, "half_flows": flows,
            "hours": round((last - first) / 3600, 2), "windows": windows,
            "host_windows": len(save["out_y"]), "infected_windows": int((save["out_y"] == 1).sum()),
            "seconds": round(time.time() - began)}
    (DATA / "features" / f"S{s}.json").write_text(json.dumps(info))
    return info


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenarios", nargs="*", type=int)
    ap.add_argument("--jobs", type=int, default=5)
    ap.add_argument("--redo", action="store_true")
    a = ap.parse_args()
    found = {int(re.match(r"S(\d+)\.", p.name)[1]): p for p in DATA.glob("S*.pcap.bz2")}
    todo = [s for s in sorted(a.scenarios or found, key=lambda s: -found[s].stat().st_size)
            if a.redo or not (DATA / "features" / f"S{s}.npz").exists()]
    with cf.ProcessPoolExecutor(a.jobs) as pool:
        for f in cf.as_completed([pool.submit(extract, s, str(found[s])) for s in todo]):
            print(f.result(), flush=True)


if __name__ == "__main__":
    main()
