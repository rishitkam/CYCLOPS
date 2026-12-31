#!/usr/bin/env python3
"""Fetch the CTU-13 header-only captures (real university traffic + real botnets).

    python3 datasets/fetch_ctu13.py                 # all 13 scenarios, ~10 GB
    python3 datasets/fetch_ctu13.py 5 7 11 12       # just these scenarios

Resumable: rerun it after a dropped connection and it carries on.

What this downloads, and what it deliberately does not:
  * *.truncated.pcap.bz2: every packet on the university link, BOTH directions,
    cut to its headers (TCP 54 bytes, UDP 42). No payloads, no user content.
  * It never touches the malware samples that sit beside them on the server.

Dataset: S. Garcia, M. Grill, J. Stiborek, A. Zunino, "An empirical comparison
of botnet detection methods", Computers & Security 45 (2014). Licence CC-BY.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import sys
import time
import urllib.request
from pathlib import Path

BASE = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-{}/{}.truncated.pcap.bz2"
SCENARIOS = {
    1: (42, "capture20110810"), 2: (43, "capture20110811"), 3: (44, "capture20110812"),
    4: (45, "capture20110815"), 5: (46, "capture20110815-2"), 6: (47, "capture20110816"),
    7: (48, "capture20110816-2"), 8: (49, "capture20110816-3"), 9: (50, "capture20110817"),
    10: (51, "capture20110818"), 11: (52, "capture20110818-2"), 12: (53, "capture20110819"),
    13: (54, "capture20110815-3"),
}
CHUNK = 16 * 1024 * 1024
OUT = Path(__file__).resolve().parent / "ctu13"


def _open(url: str, start: int | None = None, end: int | None = None, method: str = "GET"):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "dataset-fetch/1.0"})
    if start is not None:
        req.add_header("Range", f"bytes={start}-{end}")
    return urllib.request.urlopen(req, timeout=60)


def _chunk(url: str, part: Path, start: int, end: int) -> int:
    want = end - start + 1
    if not part.parent.is_dir():
        return want                 # another run already finished this one
    if part.exists() and part.stat().st_size == want:
        return want
    for attempt in range(12):
        try:
            with _open(url, start, end) as r:
                if r.status != 206:
                    raise OSError(f"server ignored the range request ({r.status})")
                data = r.read()
            if len(data) == want:
                tmp = part.with_suffix(".tmp")
                tmp.write_bytes(data)
                tmp.rename(part)
                return want
        except OSError:
            pass
        time.sleep(min(30, 2 ** attempt))
    raise OSError(f"gave up on {part.name}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("scenarios", nargs="*", type=int)
    ap.add_argument("--connections", type=int, default=8, help="be kind, it is a university server")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    jobs, plan = [], []
    for s in args.scenarios or sorted(SCENARIOS):
        final = OUT / f"S{s}.truncated.pcap.bz2"
        if final.exists():
            print(f"S{s}: already here")
            continue
        url = BASE.format(*SCENARIOS[s])
        with _open(url, method="HEAD") as r:
            size = int(r.headers["Content-Length"])
        plan.append((size, s, url, final))
    for size, s, url, final in sorted(plan):          # smallest first: start work early
        parts = OUT / f".S{s}.parts"
        parts.mkdir(exist_ok=True)
        chunks = [(parts / f"{i:05d}", a, min(size, a + CHUNK) - 1)
                  for i, a in enumerate(range(0, size, CHUNK))]
        jobs.append((s, size, url, final, parts, chunks))
        print(f"S{s}: {size / 1e6:.0f} MB in {len(chunks)} chunks")

    with cf.ThreadPoolExecutor(args.connections) as pool:
        waiting = [(j, [pool.submit(_chunk, j[2], *c) for c in j[5]]) for j in jobs]
        for (s, size, _url, final, parts, chunks), futures in waiting:
            for f in futures:
                f.result()
            if final.exists():
                continue
            tmp = final.with_suffix(".joining")
            with open(tmp, "wb") as out:
                for part, _, _ in chunks:
                    out.write(part.read_bytes())
            if tmp.stat().st_size != size:
                raise OSError(f"S{s}: joined size is wrong")
            tmp.rename(final)
            for part, _, _ in chunks:
                part.unlink()
            parts.rmdir()
            print(f"{time.strftime('%T')} S{s}: done", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
