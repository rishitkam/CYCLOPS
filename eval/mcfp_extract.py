"""Host features for the malware archive: one infected machine per capture.

    python3 datasets/fetch_mcfp.py && python3 -m eval.mcfp_extract

Same five-minute windows and same features as CTU-13 (eval/ctu13_extract.py). The
infected machine is the inside address that talks to the internet most; the lab's
other machines sometimes show up in the same capture and are left out.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
from pathlib import Path

import numpy as np

from eval.ctu13_extract import WINDOW_S, one_machine
from halfsight.fastpath import read_windows
from halfsight.hostfeatures import GHOST, PLAIN, host_features, matrix

HERE = Path(__file__).resolve().parents[1] / "datasets"
MOST = 300                  # windows kept per capture, spread evenly: some run for a month


def inside(ip: np.ndarray) -> np.ndarray:
    return (ip >> 24 == 10) | (ip >> 20 == (172 << 4 | 1)) | (ip >> 16 == (192 << 8 | 168)) | (ip >> 16 == (147 << 8 | 32))


def look(path: str) -> tuple:
    t, hosts, x, packets = [], [], [], 0
    for t0, h, n in read_windows(path, WINDOW_S):
        packets += n
        ids, f = host_features(h, WINDOW_S, inside(h.src) & ~inside(h.dst) & one_machine(h.dst))
        if len(ids):
            t.append(np.full(len(ids), t0))
            hosts.append(ids)
            x.append(matrix(f, PLAIN + GHOST).astype(np.float32))
    if not t:
        return packets, None
    t, hosts, x = np.concatenate(t), np.concatenate(hosts), np.concatenate(x)
    who, back = np.unique(hosts, return_inverse=True)
    mine = np.flatnonzero(back == np.argmax(np.bincount(back, weights=x[:, PLAIN.index("flows")])))
    return packets, (t[mine], hosts[mine], x[mine])


def main() -> None:
    listed = {c["dir"].replace("CTU-Malware-Capture-Botnet-", "M"): c for c in json.loads((HERE / "mcfp.json").read_text())}
    paths = {n: HERE / "mcfp" / f"{n}.pcap" for n in listed if (HERE / "mcfp" / f"{n}.pcap").exists()}
    out, packets, used = [], 0, set()
    with cf.ProcessPoolExecutor(6) as pool:
        for name, (n, got) in zip(paths, pool.map(look, map(str, paths.values()))):
            packets += n
            if got is None:
                continue
            t, host, x = got
            fam = listed[name]["family"]
            rows = np.flatnonzero(x[:, PLAIN.index("flows")] >= 5)
            if not len(rows):
                continue
            rows = rows[np.unique(np.linspace(0, len(rows) - 1, min(MOST, len(rows))).astype(int))]
            used.add(fam)
            out.append((np.full(len(rows), name), np.full(len(rows), fam), t[rows], host[rows], x[rows]))
    name, fam, t, host, x = (np.concatenate(c) for c in zip(*out))
    np.savez_compressed(HERE / "mcfp" / "features.npz", name=name, family=fam, t=t, host=host, x=x, names=PLAIN + GHOST)
    print(f"{len(paths)} captures, {packets:,} packets, {len(used)} families with enough to judge, "
          f"{(fam != 'normal').sum():,} infected and {(fam == 'normal').sum():,} clean windows")


if __name__ == "__main__":
    main()
