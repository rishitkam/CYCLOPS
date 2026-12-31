"""Download real malware traffic: 62 families, plus clean machines.

    python3 datasets/fetch_mcfp.py                # about 1.5 GB of transfer, 10 MB at most per capture

Source: Stratosphere Laboratory, Malware Capture Facility Project, Czech Technical
University in Prague (https://www.stratosphereips.org/datasets-malware). The list of
captures and the family names we gave them are in datasets/mcfp.json.

These captures can contain malware on its way to a victim, so payloads are cut off in
memory and never reach the disk. Only headers, DNS messages and TLS greetings are kept.
The folders also hold the malware itself, in zips. This script never asks for those.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import struct
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import quote

BASE = "https://mcfp.felk.cvut.cz/publicDatasets/"
HERE = Path(__file__).resolve().parent
OUT = HERE / "mcfp"


def download(url: str, most: int) -> bytes:
    for attempt in range(8):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "dataset-fetch/1.0", "Range": f"bytes=0-{most - 1}"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read(most)
        except OSError:
            time.sleep(min(30, 2 ** attempt))
    raise OSError("gave up")


def headers_only(raw: bytes) -> bytes:
    """A pcap with everything but headers, DNS and TLS greetings removed."""
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(raw[:4])
    if order is None:
        raise ValueError("not a classic pcap")
    link = struct.unpack(order + "I", raw[20:24])[0]
    start = {1: 14, 101: 0, 113: 16}.get(link)
    if start is None:
        raise ValueError(f"link type {link}")
    rec, out, at = struct.Struct(order + "IIII"), [raw[:24]], 24
    while at + 16 <= len(raw):
        sec, frac, kept, real = rec.unpack_from(raw, at)
        frame = raw[at + 16:at + 16 + kept]
        at += 16 + kept
        if len(frame) < kept:
            break                                   # the download stopped inside this packet
        cut = _needed(frame, start)
        out.append(rec.pack(sec, frac, cut, real) + frame[:cut])
    return b"".join(out)


def _needed(frame: bytes, start: int) -> int:
    ip = frame[start:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return min(len(frame), start + 60)
    head, proto = (ip[0] & 15) * 4, ip[9]
    if ip[6] & 31 or ip[7]:                         # a later fragment: no ports to read
        return min(len(frame), start + head)
    l4 = ip[head:]
    if proto == 6 and len(l4) >= 20:
        size = (l4[12] >> 4) * 4
        body = l4[size:size + 6]
        if body[:2] == b"\x16\x03" and body[5:6] in (b"\x01", b"\x02"):
            return len(frame)
        return min(len(frame), start + head + size)
    if proto == 17 and len(l4) >= 8:
        dns = b"\x00\x35" in (l4[0:2], l4[2:4])
        return len(frame) if dns else min(len(frame), start + head + 8)
    return min(len(frame), start + head + 8)


def fetch(c: dict, most: int) -> str:
    dest = OUT / f"{c['dir'].replace('CTU-Malware-Capture-Botnet-', 'M')}.pcap"
    if dest.exists():
        return "kept"
    if not c["file"].endswith(".pcap"):
        raise ValueError("captures only")
    data = headers_only(download(f"{BASE}{quote(c['dir'])}/{quote(c['file'])}", most))
    tmp = dest.with_suffix(".part")
    tmp.write_bytes(data)
    tmp.rename(dest)
    return "new"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--mb", type=int, default=10, help="most to read of one capture")
    ap.add_argument("--connections", type=int, default=6, help="be kind, it is a university server")
    a = ap.parse_args()
    OUT.mkdir(exist_ok=True)
    seen: Counter = Counter()
    todo = []
    for c in json.loads((HERE / "mcfp.json").read_text()):
        todo.append((seen[c["family"]], c))         # one of every family first
        seen[c["family"]] += 1
    todo.sort(key=lambda t: t[0])
    with cf.ThreadPoolExecutor(a.connections) as pool:
        jobs = {pool.submit(fetch, c, a.mb * 1_000_000): c for _, c in todo}
        for n, f in enumerate(cf.as_completed(jobs), 1):
            c = jobs[f]
            note = f.exception() or f.result()
            print(f"{time.strftime('%T')} {n}/{len(jobs)} {c['family']:15} {c['dir']} {note}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
