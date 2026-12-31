"""TLS fingerprints: checked against published values, real malware and hostile bytes."""
import hashlib
import os
import random
import struct
from collections import Counter

import pytest

from halfsight.pcap import read_pcap
from halfsight.tls import Hello, HelloCollector, parse_hello

CHROME = dict(
    version=0x0303, sni="example.com", alpn=[b"h2", b"http/1.1"],
    ciphers=[0x1A1A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
             0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035],
    extensions=[0x2A2A, 0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0023, 0x0010, 0x0005, 0x000D,
                0x0012, 0x0033, 0x002D, 0x002B, 0x001B, 0x4469, 0x3A3A, 0x0015],
    signature_algorithms=[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
    supported_versions=[0x4A4A, 0x0304, 0x0303], groups=[0x1A1A, 0x001D, 0x0017, 0x0018],
    point_formats=[0])


def vec(n, data):
    return len(data).to_bytes(n, "big") + data


def u16s(xs):
    return struct.pack(f"!{len(xs)}H", *xs)


def build(h, pad=0):
    """Serialise a ClientHello so the parser is tested on real wire format."""
    body = {0x0000: vec(2, b"\0" + vec(2, (h["sni"] or "").encode())),
            0x000A: vec(2, u16s(h["groups"])), 0x000B: vec(1, bytes(h["point_formats"])),
            0x000D: vec(2, u16s(h["signature_algorithms"])),
            0x002B: vec(1, u16s(h["supported_versions"])),
            0x0010: vec(2, b"".join(vec(1, a) for a in h["alpn"])), 0x0015: b"\0" * pad}
    ext = b"".join(struct.pack("!H", e) + vec(2, body.get(e, b"")) for e in h["extensions"])
    msg = (struct.pack("!H", h["version"]) + b"R" * 32 + vec(1, b"S" * 32)
           + vec(2, u16s(h["ciphers"])) + vec(1, b"\0") + vec(2, ext))
    return b"\x16\x03\x01" + vec(2, b"\x01" + vec(3, msg))


def test_ja4_matches_the_published_example():
    # The worked example in FoxIO's JA4 specification
    h = parse_hello(build(CHROME))
    assert h.ja4 == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert h.sni == "example.com"


def test_ja4_survives_shuffled_extensions_but_ja3_does_not():
    other = dict(CHROME, extensions=CHROME["extensions"][::-1])
    a, b = parse_hello(build(CHROME)), parse_hello(build(other))
    assert a.ja4 == b.ja4 and a.ja3 != b.ja3


def test_ja3_string_layout():
    h = Hello("client", 769, [4, 5, 10], [0, 10, 11], groups=[23, 24], point_formats=[0])
    assert h.ja3 == hashlib.md5(b"769,4-5-10,0-10-11,23-24,0").hexdigest()


def test_hello_split_over_segments_is_joined():
    raw = build(CHROME, pad=1400)               # as large as a post-quantum hello
    c, seq = HelloCollector(), 0xFFFFFF00       # and the sequence number wraps
    assert c.feed("k", seq, raw[:700]) is None
    assert c.feed("k", seq, raw[:700]) is None                      # a retransmit
    assert c.feed("k", (seq + 700) & 0xFFFFFFFF, raw[700:]).sni == "example.com"


def test_hostile_bytes_never_raise():
    rng, raw = random.Random(5), build(CHROME)
    for _ in range(4000):
        b = bytearray(raw[:rng.randrange(1, len(raw) + 1)])
        for _ in range(rng.randrange(6)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        HelloCollector().feed("k", 0, bytes(b))
        parse_hello(bytes(b))


def test_waiting_room_is_bounded():
    c = HelloCollector()
    for i in range(20_000):
        c.feed(i, 0, build(CHROME)[:100])
    assert len(c._waiting) <= 4096


REAL = "pcaps/real/cobaltstrike-hancitor.pcap"


@pytest.mark.skipif(not os.path.exists(REAL), reason="real captures not downloaded")
def test_real_cobalt_strike_capture():
    hellos = [p.hello for p in read_pcap(REAL, backend="pure") if p.hello]
    ja3 = Counter(h.ja3 for h in hellos if h.side == "client")
    print(ja3, Counter(h.ja4 for h in hellos if h.side == "client"))
    assert sum(ja3.values()) >= 100 and any(h.side == "server" for h in hellos)
