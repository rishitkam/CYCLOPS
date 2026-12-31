"""How far off can a rebuilt reply be? Measured on CTU-13, then tested on days it never saw.

    python3 -m eval.ctu13_extract && python3 -m eval.ghost_ranges

For every connection we know what we rebuilt and what was really sent. Sort them by
the rebuilt size (all we have in production), and keep the band that holds 90% of the
real answers. Then the test that matters: build the bands without one capture and
count how often that capture's real answers fall inside.

What the results file calls a connection is one hidden side of one TCP conversation in one
five-minute window. Every conversation is graded twice, with each side hidden in turn, and a
long one again in every window. So the byte totals are both directions added together.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from eval.ctu13_extract import DATA, ERR_BINS, REBUILT, RTT_BINS, SIZES

ROOT = Path(__file__).resolve().parents[1]
LEVEL = 0.90
NAMES = ["under 1 kB", "1 to 10 kB", "10 to 100 kB", "100 kB to 1 MB", "over 1 MB"]


def band(miss: np.ndarray, level: float = LEVEL) -> list:
    """[how much less, how much more] the real answer may be, as shares of the rebuilt one."""
    n, out = miss.sum(), []
    for side in miss:
        allowed = max(0, int(np.floor((n + 1) * (1 - level) / 2)) - 1)   # conformal: one spare point
        beyond = side.sum() - np.cumsum(side)
        k = int(np.argmax(beyond <= allowed))
        out.append(float(ERR_BINS[min(k + 1, len(ERR_BINS) - 1)]))
    return out


def inside(miss: np.ndarray, b: list) -> float:
    ok = sum(side[ERR_BINS[1:] <= limit].sum() for side, limit in zip(miss, b))
    return ok / max(1, miss.sum())


def grade_all(sets: dict) -> dict:
    """Error of the rebuilt bytes over every scenario together."""
    err, sums = sum(d["err"] for d in sets.values()), sum(d["sums"] for d in sets.values())
    mid = lambda h, q: float(ERR_BINS[1:][np.searchsorted(np.cumsum(h), q * h.sum())])
    return {
        "tcp_halves": int(sums[0]), "rebuilt": int(sums[1]), "real_bytes": int(sums[2]), "rebuilt_bytes": int(sums[3]),
        "total_error": round(float(sums[3] / sums[2] - 1), 5),
        "by_real_size": {k: {"connections": int(h.sum()), "median_error": mid(h, 0.5),
                             "within_1pct": round(float(h[ERR_BINS[1:] <= 0.0101].sum() / h.sum()), 4),
                             "within_10pct": round(float(h[ERR_BINS[1:] <= 0.101].sum() / h.sum()), 4)}
                         for k, h in zip(SIZES, err)},
        "round_trips": int(sums[4]), "round_trips_within_10pct_or_5ms": round(float(sums[5] / sums[4]), 4),
    }


def main() -> None:
    sets = {}
    for p in sorted((DATA / "features").glob("S*.npz"), key=lambda p: int(p.stem[1:])):
        d = np.load(p, allow_pickle=False)
        sets[int(d["scenario"])] = {k: d[k] for k in ("miss", "err", "sums", "rtt")}
    every = sum(d["miss"] for d in sets.values())
    shipped = [band(m) for m in every]
    tested = {}
    for s, d in sets.items():
        rest = every - d["miss"]
        hits = [inside(d["miss"][k], band(rest[k])) * d["miss"][k].sum() for k in range(len(NAMES))]
        tested[s] = {"all": round(sum(hits) / d["miss"].sum(), 4),
                     **{n: round(h / d["miss"][k].sum(), 4) for k, (n, h) in enumerate(zip(NAMES, hits)) if d["miss"][k].sum() >= 100}}
    graded = grade_all(sets)
    out = {"level": LEVEL, "scenarios": list(sets), "connections": int(every.sum()),
           "bands": {n: {"less": round(b[0], 6), "more": round(b[1], 6), "connections": int(every[k].sum())}
                     for k, (n, b) in enumerate(zip(NAMES, shipped))},
           "held_out_coverage": tested, "rebuilding": graded}
    (ROOT / "eval" / "results" / "ghost_ranges.json").write_text(json.dumps(out, indent=2) + "\n")
    (ROOT / "halfsight" / "ghost_ranges.json").write_text(json.dumps(
        {"level": LEVEL, "from": [0] + REBUILT[1:-1], "less": [b[0] for b in shipped], "more": [b[1] for b in shipped]}) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
