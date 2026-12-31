"""When a rebuilt reply disagrees with the recording, who is right?

    python3 -m eval.tap_loss            # CTU-13 scenarios on disk

Every rebuilt number is graded against the recorded reply. But a recorder can drop
packets, and then the "truth" is short. TCP numbers its bytes, so a hole in the
recorded reply is visible. Here we count the holes and grade again.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import sys
from pathlib import Path

import numpy as np

from eval.ctu13_extract import DATA, match_reverse, with_holes
from halfsight.fastpath import read_windows

ROOT = Path(__file__).resolve().parents[1]
def look(path: str) -> dict:
    tot = np.zeros(5)
    big = []
    for _t0, h, _n in read_windows(path, build=with_holes):
        rev = match_reverse(h)
        two = np.flatnonzero((rev >= 0) & (h.proto == 6) & np.isfinite(h.ghost))
        g, r = h.ghost[two], h.cols["bytes"][rev[two]].astype(float)
        held, hole = h.cols["held"][rev[two]], h.cols["hole"][rev[two]]
        tot += len(two), r.sum(), held.sum(), g.sum(), (hole > 0).sum()
        m = g >= 1e6
        big.append(np.column_stack([g[m], r[m], held[m], hole[m]]))
    g, r, held, hole = np.concatenate(big).T
    over = g > held * 1.01                              # we say more arrived than was recorded
    near = lambda a, b: np.abs(a - b) <= 0.01 * g
    return {"connections": int(tot[0]), "recorded_bytes": int(tot[1]),
            "rebuilt_bytes": int(tot[3]), "connections_with_holes": int(tot[4]),
            "over_1mb": len(g), "we_said_more": int(over.sum()),
            "explained_by_holes": int((over & near(g, held + hole)).sum()),
            "within_1pct_of_recording": round(float(near(g, held).mean()), 4),
            "within_1pct_once_holes_are_counted": round(float((near(g, held) | near(g, held + hole)).mean()), 4)}


def main() -> None:
    found = {int(p.name[1:].split(".")[0]): p for p in DATA.glob("S*.pcap.bz2")}
    want = [int(a) for a in sys.argv[1:]] or sorted(found)
    out = {}
    with cf.ProcessPoolExecutor(5) as pool:
        jobs = {s: pool.submit(look, str(found[s])) for s in want}
        for s, j in jobs.items():
            out[s] = j.result()
            print(s, json.dumps(out[s]), flush=True)
    if len(sys.argv) == 1:
        (ROOT / "eval" / "results" / "tap_loss.json").write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
