"""The training path and the production path must describe traffic identically."""
import glob
import random

import numpy as np
import pytest

from halfsight import FlowTable
from halfsight.fastpath import read_windows
from halfsight.pcap import read_pcap, write_pcap
from halfsight.records import COLUMNS, from_uniflows
from halfsight.types import FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN, Packet


def _ip(n):
    return ".".join(str(n >> s & 255) for s in (24, 16, 8, 0))


def slow(path, window_s=1e9):
    ft = FlowTable()
    for p in read_pcap(path, backend="pure"):
        ft.ingest(p)
    h, names = from_uniflows(ft.snapshot())
    addr = np.array(names)
    return {(addr[h.src[i]], addr[h.dst[i]], h.sport[i], h.dport[i], h.proto[i]):
            {k: h.cols[k][i] for k in list(COLUMNS)[5:]} for i in range(len(h))}


def fast(path):
    out = {}
    for _, h, _ in read_windows(path, 1e9):
        for i in range(len(h)):
            out[(_ip(h.src[i]), _ip(h.dst[i]), h.sport[i], h.dport[i], h.proto[i])] = {
                k: h.cols[k][i] for k in list(COLUMNS)[5:]}
    return out


def assert_same(path, skip_ipv6=False):
    a, b = slow(path), fast(path)
    if skip_ipv6:
        a = {k: v for k, v in a.items() if ":" not in k[0]}
    assert a.keys() == b.keys() and a
    for key in a:
        for col in a[key]:
            x, y = float(a[key][col]), float(b[key][col])
            assert (np.isnan(x) and np.isnan(y)) or abs(x - y) < 2e-6 * max(1, abs(x)), (key, col, x, y)


def _random_traffic(seed):
    rng = random.Random(seed)
    pkts, t = [], 1_300_000_000.0
    for f in range(60):
        src, dst = f"10.0.{rng.randrange(3)}.{rng.randrange(9)}", f"192.0.2.{rng.randrange(9)}"
        sport, dport = rng.randrange(1024, 65535), rng.choice([80, 443, 53, 25])
        proto = rng.choice(["TCP", "TCP", "TCP", "UDP"])
        start, ack = t + rng.random() * 50, rng.choice([1000, 0xFFFFFF00])      # some wrap
        if proto == "TCP":
            pkts.append(Packet(start, src, dst, sport, dport, "TCP", 0, tcp_flags=FLAG_SYN, tcp_seq=7))
        for k in range(rng.randrange(0, 12)):
            start += rng.random()
            ack += rng.randrange(0, 3000)
            fl = FLAG_ACK | rng.choice([0, FLAG_PSH, FLAG_FIN, FLAG_RST])
            pkts.append(Packet(start, src, dst, sport, dport, proto, rng.choice([0, 48, 900]),
                               tcp_flags=fl if proto == "TCP" else 0, tcp_seq=100 + k,
                               tcp_ack=ack & 0xFFFFFFFF))
        if proto == "TCP" and rng.random() < 0.3:          # the client reuses the port
            ack = rng.randrange(1 << 32)
            start += 1
            if rng.random() < 0.7:
                pkts.append(Packet(start, src, dst, sport, dport, "TCP", 0, tcp_flags=FLAG_SYN,
                                   tcp_seq=9))
            for k in range(3):
                start += 0.1
                ack += 1000
                pkts.append(Packet(start, src, dst, sport, dport, "TCP", 10, tcp_flags=FLAG_ACK,
                                   tcp_seq=500 + k, tcp_ack=ack & 0xFFFFFFFF))
    return sorted(pkts, key=lambda p: p.ts)


@pytest.mark.parametrize("seed", range(6))
def test_both_paths_agree_on_random_traffic(tmp_path, seed):
    path = str(tmp_path / "t.pcap")
    write_pcap(path, _random_traffic(seed))
    assert_same(path)


REAL = sorted(glob.glob("pcaps/real/*.pcap"))


@pytest.mark.skipif(not REAL, reason="real captures not downloaded")
@pytest.mark.parametrize("path", REAL)
def test_both_paths_agree_on_real_captures(path):
    assert_same(path, skip_ipv6=True)


def test_windows_cover_every_packet_once(tmp_path):
    path = str(tmp_path / "t.pcap")
    pkts = _random_traffic(1)
    write_pcap(path, pkts)
    parts = list(read_windows(path, 7.0))
    assert sum(n for _, _, n in parts) == len(pkts) and len(parts) > 3
    for t0, h, _ in parts:
        assert (h.t0 >= t0 - 1e-6).all() and (h.t1 < t0 + 7.0 + 1e-6).all()
