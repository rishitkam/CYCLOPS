"""A haystack with one needle: 15 real minutes of a university, one machine infected.

    python3 datasets/make_campus_sample.py        # writes pcaps/real/campus-one-infected.pcap

Taken from CTU-13 scenario 6 (Garcia et al. 2014, CC BY 4.0), only what campus machines
SENT, which is all a one-way tap would see. The shipped model never trained on this
scenario or on its malware family (Donbot), so what it says here is a real answer.

Every address is swapped for a random one, the same everywhere, and the table is thrown
away: these are people. Only headers are kept. Machines that sent more than MOST packets
are left out to keep the file small. The answer goes into a text file next to the capture.
"""
from __future__ import annotations

import bz2
import random
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from fetch_ctu13 import BASE, SCENARIOS, _open  # noqa: E402

OUT = HERE.parent / "pcaps" / "real" / "campus-one-infected.pcap"
START, LENGTH, MOST = 900.0, 900.0, 4000
CAMPUS, INFECTED = bytes([147, 32]), bytes([147, 32, 84, 165])


def records(stream):
    """(timestamp, wire length, frame) from the packet blocks of a little-endian pcapng."""
    unzip, buf = bz2.BZ2Decompressor(), b""
    while chunk := stream.read(1 << 20):
        buf, at = buf + unzip.decompress(chunk), 0
        while at + 32 <= len(buf):
            kind, size, _, high, low, kept, wire = struct.unpack_from("<7I", buf, at)
            if at + size > len(buf):
                break
            if kind == 6:
                yield (high << 32 | low) / 1e6, wire, buf[at + 28:at + 28 + kept]
            at += size
        buf = buf[at:]


def headers(frame: bytes) -> int:
    """Bytes up to the end of the TCP, UDP or ICMP header."""
    ip = 14 + (frame[14] & 15) * 4
    return ip + ((frame[ip + 12] >> 4) * 4 if frame[23] == 6 and len(frame) > ip + 12 else 8)


class Names:
    """A new address for each old one, inside stays inside."""

    def __init__(self):
        self.rng, self.table, self.taken = random.SystemRandom(), {}, set()

    def __call__(self, ip: bytes) -> bytes:
        while ip not in self.table:
            new = (bytes([10, 32, self.rng.randrange(80, 88), self.rng.randrange(1, 255)]) if ip[:2] == CAMPUS else
                   bytes([self.rng.choice((23, 45, 62, 77, 81, 93, 104, 151, 185, 199, 212)), *(self.rng.randrange(1, 255) for _ in range(3))]))
            if new not in self.taken:
                self.taken.add(new)
                self.table[ip] = new
        return self.table[ip]


def main() -> None:
    local = HERE / "ctu13" / "S6.truncated.pcap.bz2"
    stream = open(local, "rb") if local.exists() else _open(BASE.format(*SCENARIOS[6]))
    kept, begin = [], None
    with stream:
        for ts, wire, f in records(stream):
            begin = begin or ts
            if ts - begin >= START + LENGTH:
                break
            if ts - begin < START or len(f) < 34 or f[12:14] != b"\x08\x00":
                continue
            src, dst = f[26:30], f[30:34]
            if src[:2] == CAMPUS and dst[:2] != CAMPUS and dst[0] < 224:
                kept.append((ts, wire, f[:headers(f)]))
    sent = Counter(f[26:30] for _, _, f in kept)
    name, n, seen = Names(), 0, set()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, wire, f in kept:
            if sent[f[26:30]] > MOST and f[26:30] != INFECTED:
                continue
            seen.add(f[26:30])
            f = b"\2" + bytes(11) + f[12:26] + name(f[26:30]) + name(f[30:34]) + f[34:]
            out.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(f), wire) + f)
            n += 1
    answer = ".".join(map(str, name(INFECTED)))
    OUT.with_suffix(".answer.txt").write_text(f"The infected machine is {answer} (Donbot, CTU-13 scenario 6).\n")
    print(f"{OUT.name}: {n:,} packets, {len(seen)} machines, {OUT.stat().st_size / 1e6:.1f} MB. Answer in {OUT.with_suffix('.answer.txt').name}")


if __name__ == "__main__":
    main()
