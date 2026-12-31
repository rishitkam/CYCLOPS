"""Vectorised pcap reader for captures too big to touch one packet object at a time.

Reads pcap and pcapng (optionally .bz2/.gz), IPv4 over Ethernet, and yields half-flow
records per time window. It exists to train and measure on hundreds of millions of
packets. The production path stays the readable one in pcap.py; a test holds the two
to the same answers. Payloads are never looked at.
"""
from __future__ import annotations

import bz2
import gzip
import struct
from typing import BinaryIO, Dict, Iterator, List, Tuple

import numpy as np

from .pcap import DLT_EN10MB, PCAPNG_SHB, _parse_idb
from .records import COLUMNS, HalfFlows
from .types import FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN, MAX_ACK_STEP

CHUNK = 32 * 1024 * 1024
_ETH = 14
_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
          b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
Frames = Tuple[np.ndarray, np.ndarray, np.ndarray]        # data offset, timestamp, captured size


def _open(path: str) -> BinaryIO:
    if path.endswith(".bz2"):
        return bz2.open(path, "rb")
    return gzip.open(path, "rb") if path.endswith(".gz") else open(path, "rb")


def _words(buf: bytes, at: np.ndarray, count: int, endian: str) -> np.ndarray:
    """`count` 32-bit words starting at each offset, as an (n, count) array."""
    b = np.frombuffer(buf, dtype=np.uint8)
    raw = b[at[:, None] + np.arange(4 * count)]
    return np.frombuffer(raw.tobytes(), dtype=endian + "u4").reshape(-1, count)


class _Classic:
    def __init__(self, head: bytes):
        self.endian, self.tick = _MAGIC[head[:4]]
        if struct.unpack(self.endian + "I", head[20:24])[0] != DLT_EN10MB:
            raise ValueError("the fast path reads Ethernet captures only")
        self.skip = 24

    def split(self, buf: bytes) -> Tuple[Frames, int]:
        out: List[int] = []
        append, unpack = out.append, struct.Struct(self.endian + "I").unpack_from
        pos, end = 0, len(buf)
        while pos + 16 <= end:
            nxt = pos + 16 + unpack(buf, pos + 8)[0]
            if nxt > end:
                break
            append(pos)
            pos = nxt
        at = np.array(out, dtype=np.int64)
        w = _words(buf, at, 4, self.endian)
        return (at + 16, w[:, 0] + w[:, 1] * self.tick, w[:, 2].astype(np.int64)), pos


class _Pcapng:
    """Little-endian pcapng with Ethernet interfaces, which is what the tools write."""
    skip = 0

    def __init__(self, head: bytes):
        if head[8:12] != b"\x4d\x3c\x2b\x1a":
            raise ValueError("the fast path reads little-endian pcapng only")
        self.ticks: List[float] = []

    def _side_block(self, buf: bytes, pos: int, kind: int, size: int) -> None:
        if kind == 0x0A0D0D0A:
            self.ticks = []
        elif kind == 1:
            linktype, _snap, ticks = _parse_idb(buf[pos + 8:pos + size - 4], "<")
            if linktype != DLT_EN10MB:
                raise ValueError("the fast path reads Ethernet captures only")
            self.ticks.append(1.0 / ticks)

    def split(self, buf: bytes) -> Tuple[Frames, int]:
        out: List[int] = []
        append, unpack = out.append, struct.Struct("<II").unpack_from
        pos, end = 0, len(buf)
        while pos + 12 <= end:
            kind, size = unpack(buf, pos)
            if size < 12 or size % 4:
                raise ValueError("corrupt pcapng block")
            if pos + size > end:
                break
            if kind == 6:
                append(pos)
            else:
                self._side_block(buf, pos, kind, size)
            pos += size
        at = np.array(out, dtype=np.int64)
        w = _words(buf, at + 8, 4, "<")             # interface, time high, time low, captured
        tick = np.array(self.ticks or [1e-6])[w[:, 0]]
        ts = ((w[:, 1].astype(np.uint64) << np.uint64(32)) | w[:, 2]) * tick
        return (at + 28, ts, w[:, 3].astype(np.int64)), pos


def _u16(b: np.ndarray, at: np.ndarray) -> np.ndarray:
    return (b[at].astype(np.int64) << 8) | b[at + 1]


def _u32(b: np.ndarray, at: np.ndarray) -> np.ndarray:
    return (_u16(b, at) << 16) | _u16(b, at + 2)


def _packets(buf: bytes, frames: Frames) -> Dict[str, np.ndarray]:
    """Decode headers of every IPv4 TCP/UDP/ICMP packet in the buffer at once."""
    at, ts, cap = frames
    b = np.frombuffer(buf + b"\0" * 128, dtype=np.uint8)       # padding: safe to over-read
    ip = at + _ETH
    etype = _u16(b, ip - 2)
    vlan = etype == 0x8100
    etype = np.where(vlan, _u16(b, ip + 2), etype)
    ip = ip + 4 * vlan
    room = cap - _ETH - 4 * vlan
    ihl = (b[ip] & 0x0F).astype(np.int64) * 4
    proto = b[ip + 9].astype(np.int64)
    need = np.select([proto == 6, proto == 17, proto == 1], [20, 8, 8], default=1 << 30)
    frag = _u16(b, ip + 6)
    later = (frag & 0x1FFF) > 0                 # a later fragment: no L4 header of its own
    ok = ((etype == 0x0800) & (b[ip] >> 4 == 4) & (ihl >= 20)
          & (need < 1 << 30) & (room >= ihl + np.where(later, 0, need)))
    ip, ihl, proto, ts, frag, later = ip[ok], ihl[ok], proto[ok], ts[ok], frag[ok], later[ok]
    l4 = ip + ihl
    tcp, icmp = proto == 6, proto == 1
    off = np.where(tcp, np.maximum(20, (b[l4 + 12] >> 4).astype(np.int64) * 4), 8)
    total = _u16(b, ip + 2)
    total = np.where(total == 0, cap[ok] - _ETH, total)         # 0 = left to the NIC (TSO)
    p = {
        "ts": ts, "src": _u32(b, ip + 12), "dst": _u32(b, ip + 16), "proto": proto,
        "sport": np.where(icmp, 0, _u16(b, l4)), "dport": np.where(icmp, 0, _u16(b, l4 + 2)),
        "size": np.maximum(0, total - ihl - np.where(later, 0, off)),
        "flags": np.where(tcp & ~later, b[l4 + 13], 0).astype(np.int64),
        "ack": np.where(tcp, _u32(b, l4 + 8), 0),
        "seq": np.where(tcp & ~later, _u32(b, l4 + 4), 0),
    }
    return _join_fragments(p, _u16(b, ip + 4), frag, later) if later.any() else p


def _join_fragments(p: Dict[str, np.ndarray], ident: np.ndarray, frag: np.ndarray,
                    later: np.ndarray) -> Dict[str, np.ndarray]:
    """Credit later fragments to the flow of their first one; drop the orphans."""
    key = ((p["src"] * 0x9E3779B1) ^ (p["dst"] * 0x85EBCA77) ^ ((ident << 8 | p["proto"]) * 0xC2B2AE3D))
    first = np.flatnonzero(~later & (frag & 0x2000 > 0))
    first = first[np.argsort(key[first], kind="stable")]
    lost = np.flatnonzero(later)
    # the latest first fragment with this key that came before us
    rank = np.searchsorted(key[first], key[lost], side="right") - 1
    while len(first):
        ahead = (rank >= 0) & (first[rank] > lost) & (key[first[rank]] == key[lost])
        if not ahead.any():
            break
        rank = rank - ahead
    hit = (rank >= 0) & (key[first[rank]] == key[lost]) if len(first) else np.zeros(len(lost), bool)
    for port in ("sport", "dport"):
        p[port] = p[port].copy()
        p[port][lost[hit]] = p[port][first[rank[hit]]]
    keep = np.ones(len(later), bool)
    keep[lost[~hit]] = False
    return {k: v[keep] for k, v in p.items()}


def flows_from_packets(p: Dict[str, np.ndarray]) -> HalfFlows:
    """Group packets into half-flows: the array twin of FlowTable."""
    n = len(p["ts"])
    if n == 0:
        return HalfFlows({k: np.empty(0, dt) for k, dt in COLUMNS.items()})
    # 5-tuple -> two integers -> stable sort, so packets stay in capture order inside a flow
    hosts = (p["src"] << 32) | p["dst"]
    rest = (p["proto"] << 32) | (p["sport"] << 16) | p["dport"]
    order = np.lexsort((np.arange(n), rest, hosts))
    hosts, rest = hosts[order], rest[order]
    start = np.flatnonzero(np.r_[True, (hosts[1:] != hosts[:-1]) | (rest[1:] != rest[:-1])])
    owner = np.repeat(np.arange(len(start)), np.diff(np.r_[start, n]))
    ts, size, flags = p["ts"][order], p["size"][order], p["flags"][order]

    def total(x):
        return np.add.reduceat(x.astype(np.int64), start)

    syn, ack = flags & FLAG_SYN > 0, flags & FLAG_ACK > 0
    n_syn, n_ack = total(syn & ~ack), total(ack)

    # Reverse bytes: how far our ACK numbers climb, one connection at a time. A SYN or an
    # impossible jump means the ports were reused (same rule as UniFlow._track_acks).
    where = np.flatnonzero(ack)
    ghost = np.full(len(start), np.nan)
    if len(where):
        o, a, syns = owner[where], p["ack"][order][where], np.cumsum(syn)[where]
        step = np.r_[0, (np.diff(a) + 0x80000000 & 0xFFFFFFFF) - 0x80000000]
        new = np.r_[True, o[1:] != o[:-1]] | (np.diff(syns, prepend=-1) != 0) | (abs(step) >= MAX_ACK_STEP)
        step[new] = 0
        climb, epoch = np.cumsum(step), np.flatnonzero(new)
        gain = np.maximum.reduceat(climb, epoch) - climb[epoch]
        got = np.bincount(o[epoch], weights=gain, minlength=len(start))
        ghost[n_ack > 0] = got[n_ack > 0]
    ghost[n_ack < 2] = np.nan

    # RTT: our first SYN to our first plain ACK, unless we had to repeat the SYN (Karn)
    rtt = np.full(len(start), np.nan)
    knock = syn & ~ack
    knocks = np.cumsum(knock)
    knocks -= (knocks[start] - knock[start])[owner]             # counted within the flow
    reply = np.flatnonzero(ack & ~syn & (knocks == 1))
    if len(reply):
        o = owner[reply]
        first = np.flatnonzero(np.r_[True, o[1:] != o[:-1]])
        syn_at = np.full(len(start), np.nan)
        s = np.flatnonzero(knock & (knocks == 1))
        syn_at[owner[s]] = ts[s]
        rtt[o[first]] = np.maximum(0, ts[reply[first]] - syn_at[o[first]])

    f = order[start]
    return HalfFlows({k: np.asarray(v, dtype=COLUMNS[k]) for k, v in {
        "src": p["src"][f], "dst": p["dst"][f], "sport": p["sport"][f], "dport": p["dport"][f],
        "proto": p["proto"][f], "t0": np.minimum.reduceat(ts, start),
        "t1": np.maximum.reduceat(ts, start), "pkts": np.diff(np.r_[start, n]),
        "bytes": total(size), "data_pkts": total(size > 0), "syn": n_syn,
        "synack": total(syn & ack), "fin": total(flags & FLAG_FIN > 0),
        "rst": total(flags & FLAG_RST > 0), "ack": n_ack, "ghost": ghost, "rtt": rtt}.items()})


def read_windows(path: str, window_s: float = 300.0, build=flows_from_packets) -> Iterator[Tuple[float, HalfFlows, int]]:
    """Yield (window start, half-flows, packets) for each tumbling window."""
    with _open(path) as f:
        head = f.read(24)
        if head[:4] in _MAGIC:
            fmt = _Classic(head)
        elif head[:4] == PCAPNG_SHB:
            fmt = _Pcapng(head)
        else:
            raise ValueError("not a pcap or pcapng file")
        held: List[Dict[str, np.ndarray]] = []
        t0, left = None, head[fmt.skip:]
        while True:
            block = f.read(CHUNK)
            buf = left + block
            frames, pos = fmt.split(buf)
            left = buf[pos:]
            if len(frames[0]):
                p = _packets(buf, frames)
                if len(p["ts"]):
                    t0 = p["ts"][0] if t0 is None else t0
                    held.append(p)
            while held:                         # release every window that is complete
                late = held[-1]["ts"].max() >= t0 + window_s
                if block and not late:
                    break
                allp = {k: np.concatenate([h[k] for h in held]) for k in held[0]}
                now = allp["ts"] < t0 + window_s
                if now.any():
                    yield t0, build({k: v[now] for k, v in allp.items()}), int(now.sum())
                held = [] if now.all() else [{k: v[~now] for k, v in allp.items()}]
                t0 += window_s
            if not block:
                return
