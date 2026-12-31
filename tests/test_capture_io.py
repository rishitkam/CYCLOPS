"""Capture-file edge cases: padding, snaplen, fragments, pcapng, IPv6, garbage."""
import hashlib
import random
import socket
import struct

import pytest

from halfsight import pcap as P
from halfsight.pcap import read_pcap


def _udp(n, sport=53000, dport=9999):
    return struct.pack("!HHHH", sport, dport, 8 + n, 0) + b"z" * n


def _tcp(payload=b"", dport=80):
    return struct.pack("!HHIIBBHHH", 4000, dport, 1, 2, 0x50, 0x10, 100, 0, 0) + payload


def _ip4(l4, proto=17, ident=7, frag=0, total=None):
    total = 20 + len(l4) if total is None else total
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, frag, 64, proto, 0,
                       bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])) + l4


def _ip6(body, nxt):
    return (struct.pack("!IHBB", 6 << 28, len(body), nxt, 64)
            + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
            + socket.inet_pton(socket.AF_INET6, "2001:db8::2") + body)


def _eth(ip, etype=0x0800):
    return (b"\x02" * 12 + struct.pack("!H", etype) + ip).ljust(60, b"\x00")


def _read(tmp_path, frames, link=1):
    raw = struct.pack("<IHHiIII", P.PCAP_MAGIC_US, 2, 4, 0, 0, 65535, link)
    for f in frames:
        raw += struct.pack("<IIII", 5, 0, len(f), len(f)) + f
    return _read_raw(tmp_path, raw)


def _read_raw(tmp_path, raw):
    path = tmp_path / "x.pcap"              # deliberately the wrong suffix for pcapng
    path.write_bytes(raw)
    return list(read_pcap(str(path), backend="pure"))


def test_padding_is_not_payload_and_digest_is_set(tmp_path):
    ip = _ip4(_tcp(), 6)
    (p,) = _read(tmp_path, [_eth(ip)])
    assert p.length == 0
    assert p.digest == hashlib.sha256(ip).hexdigest()


def test_snaplen_keeps_wire_length_and_is_not_partial_http(tmp_path):
    ip = _ip4(_tcp(b"GET / HTTP/1.1\r\n" + b"a" * 900 + b"\r\n\r\n"), 6)
    (p,) = _read(tmp_path, [_eth(ip)[:96]])
    assert p.length == 920
    assert not p.http_partial


def test_tso_zero_total_length_uses_captured(tmp_path):
    (p,) = _read(tmp_path, [_eth(_ip4(_udp(500), total=0))])
    assert p.length == 500


def test_fragments_follow_first_and_orphans_are_skipped(tmp_path):
    first = _ip4(_udp(1000), frag=0x2000)
    later = _ip4(b"\xff" * 700, frag=126)
    orphan = _ip4(b"\xff" * 700, ident=99, frag=126)
    pk = _read(tmp_path, [_eth(x) for x in (first, later, orphan)])
    assert [(p.src_port, p.dst_port, p.length) for p in pk] == [(53000, 9999, 1000),
                                                               (53000, 9999, 700)]


def test_fragment_table_is_bounded():
    frags = {}
    for i in range(P.MAX_FRAGMENTS + 50):
        P._remember_fragment(frags, i, (1, 2))
    assert len(frags) == P.MAX_FRAGMENTS


def test_ipv6_extension_headers_and_fragments(tmp_path):
    opt = bytes([60, 0]) + b"\x00" * 6 + bytes([17, 0]) + b"\x00" * 6
    first = _ip6(struct.pack("!BBHI", 17, 0, 1, 42) + _udp(80), 44)
    later = _ip6(struct.pack("!BBHI", 17, 0, 11 << 3, 42) + b"q" * 64, 44)
    pk = _read(tmp_path, [_eth(x, 0x86DD) for x in (_ip6(opt + _udp(30), 0), first, later)])
    assert [p.length for p in pk] == [30, 80, 64]
    assert {(p.src_ip, p.dst_ip, p.dst_port) for p in pk} == {("2001:db8::1", "2001:db8::2", 9999)}


@pytest.mark.parametrize("link,hdr", [(101, b""), (113, b"\0" * 14 + b"\x86\xdd"),
                                      (276, b"\x86\xdd" + b"\0" * 18)])
def test_ipv6_on_other_links(tmp_path, link, hdr):
    (p,) = _read(tmp_path, [hdr + _ip6(_udp(9), 17)], link)
    assert p.length == 9


def _block(e, t, body):
    body += b"\0" * (-len(body) % 4)
    n = struct.pack(e + "I", 12 + len(body))
    return struct.pack(e + "I", t) + n + body + n


def _section(e, res=None, ticks=0):
    f = _eth(_ip4(_udp(40)))
    opts = b"" if res is None else struct.pack(e + "HHB3x", 9, 1, res) + b"\0" * 4
    return (_block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
            + _block(e, 1, struct.pack(e + "HHI", 1, 0, 0) + opts)
            + _block(e, 0xBAD, b"unknown!")
            + _block(e, 6, struct.pack(e + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF,
                                       len(f), len(f)) + f)
            + _block(e, 3, struct.pack(e + "I", len(f)) + f))


def test_pcapng_sections_endianness_and_resolution(tmp_path):
    raw = (_section("<", None, 1_700_000_000_500_000)
           + _section(">", 9, 1_700_000_000_250_000_000)
           + _section("<", 0x80 | 10, 1_700_000_000 * 1024 + 512))
    pk = _read_raw(tmp_path, raw)
    assert [p.ts for p in pk[::2]] == pytest.approx(
        [1_700_000_000.5, 1_700_000_000.25, 1_700_000_000.5], abs=1e-3)
    assert len(pk) == 6 and all(p.length == 40 for p in pk)


def test_pcapng_truncated_or_corrupt_stops_cleanly(tmp_path):
    raw = _section("<")
    for cut in range(4, len(raw), 3):
        _read_raw(tmp_path, raw[:cut])
    for bad in (0, 4, 8, 13, 0xFFFFFFFC):
        assert len(_read_raw(tmp_path, raw + struct.pack("<II", 6, bad) + b"\0" * 64)) == 2


def test_random_bytes_never_crash(tmp_path):
    rng = random.Random(1)
    good = [_ip4(_tcp(b"GET "), 6), _ip4(_udp(40, dport=53)), _ip6(_udp(20), 17)]
    frames = []
    for i in range(6000):
        b = bytearray(rng.randbytes(rng.randrange(0, 90)) if i % 2 else rng.choice(good))
        for _ in range(3):
            if b:
                b[rng.randrange(len(b))] = rng.randrange(256)
        frames.append(bytes(b))
    for link in (1, 101, 113, 276, 9999):
        _read(tmp_path, frames, link)
    ng = _section("<")
    for _ in range(500):
        b = bytearray(ng)
        b[rng.randrange(4, len(b))] = rng.randrange(256)
        _read_raw(tmp_path, bytes(b))
