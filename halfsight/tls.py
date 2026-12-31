"""Fingerprint encrypted sessions from their first, still-readable message.

Nothing is decrypted. A TLS client opens by listing, in the clear, the ciphers and
extensions it supports. That list depends on the software, not on the user, so it
identifies the program: a browser, a Go binary, a malware implant.

  JA3   md5 of the list in the order sent (Salesforce, BSD licence)
  JA4   sorted, so shuffled extensions do not change it (FoxIO, BSD licence)
  JA3S  the server's answer, for taps that see only the server's half

JA4S and the rest of the JA4+ family carry a non-open licence and are not used here.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

HANDSHAKE, CLIENT_HELLO, SERVER_HELLO = 0x16, 1, 2
MAX_HELLO = 16 * 1024 + 5       # one TLS record; bigger hellos are not hellos
MAX_WAITING = 4096              # half-received hellos remembered at once

_VERSION = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}


def is_grease(v: int) -> bool:
    """Random filler values (RFC 8701) that browsers insert; never part of an identity."""
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


@dataclass
class Hello:
    side: str                               # 'client' | 'server'
    version: int
    ciphers: List[int]
    extensions: List[int]
    groups: List[int] = field(default_factory=list)
    point_formats: List[int] = field(default_factory=list)
    signature_algorithms: List[int] = field(default_factory=list)
    supported_versions: List[int] = field(default_factory=list)
    alpn: List[bytes] = field(default_factory=list)
    sni: Optional[str] = None

    @property
    def ja3(self) -> str:
        """JA3 for a client, JA3S for a server."""
        def dash(xs):
            return "-".join(str(x) for x in xs if not is_grease(x))
        parts = [str(self.version), dash(self.ciphers), dash(self.extensions)]
        if self.side == "client":
            parts += [dash(self.groups), "-".join(map(str, self.point_formats))]
        return hashlib.md5(",".join(parts).encode(), usedforsecurity=False).hexdigest()

    @property
    def ja4(self) -> Optional[str]:
        if self.side != "client":
            return None
        ciphers = [c for c in self.ciphers if not is_grease(c)]
        exts = [e for e in self.extensions if not is_grease(e)]
        real = [v for v in self.supported_versions if not is_grease(v)]
        version = _VERSION.get(max(real) if real else self.version, "00")
        head = (f"t{version}{'d' if self.sni is not None else 'i'}"
                f"{min(99, len(ciphers)):02d}{min(99, len(exts)):02d}{_alpn_tag(self.alpn)}")
        rest = ",".join(sorted(f"{e:04x}" for e in exts if e not in (0x0000, 0x0010)))
        if self.signature_algorithms:
            rest += "_" + ",".join(f"{s:04x}" for s in self.signature_algorithms if not is_grease(s))
        return f"{head}_{_short(','.join(sorted(f'{c:04x}' for c in ciphers)))}_{_short(rest)}"


def _short(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "0" * 12


def _alpn_tag(alpn: List[bytes]) -> str:
    if not alpn or not alpn[0]:
        return "00"
    a, z = alpn[0][:1], alpn[0][-1:]
    if a.isalnum() and z.isalnum():
        return (a + z).decode()
    return alpn[0].hex()[0] + alpn[0].hex()[-1]


class _Reader:
    """Bounds-checked cursor. Any overrun raises, so hostile lengths cannot mislead us."""

    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.d):
            raise ValueError("short")
        self.i += n
        return self.d[self.i - n:self.i]

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("!H", self.take(2))[0]

    def vec(self, size_bytes: int) -> "_Reader":
        return _Reader(self.take(int.from_bytes(self.take(size_bytes), "big")))

    def u16s(self) -> List[int]:
        rest = self.d[self.i:]
        return list(struct.unpack(f"!{len(rest) // 2}H", rest[:len(rest) // 2 * 2]))

    @property
    def more(self) -> bool:
        return self.i < len(self.d)


def looks_like_hello(payload: bytes) -> bool:
    return (len(payload) >= 6 and payload[0] == HANDSHAKE and payload[1] == 3
            and payload[5] in (CLIENT_HELLO, SERVER_HELLO))


def record_length(payload: bytes) -> int:
    return 5 + struct.unpack("!H", payload[3:5])[0]


def parse_hello(record: bytes) -> Optional[Hello]:
    """Parse one complete TLS record holding a ClientHello or ServerHello."""
    if not looks_like_hello(record):
        return None
    try:
        kind = record[5]
        r = _Reader(record[5:record_length(record)])
        r.take(1)
        body = r.vec(3)
        version = body.u16()
        body.take(32)                                   # random
        body.vec(1)                                     # session id
        if kind == CLIENT_HELLO:
            ciphers = body.vec(2).u16s()
            body.vec(1)                                 # compression methods
        else:
            ciphers = [body.u16()]
            body.take(1)
        h = Hello("client" if kind == CLIENT_HELLO else "server", version, ciphers, [])
        exts = body.vec(2) if body.more else _Reader(b"")
        while exts.more:
            code, e = exts.u16(), exts.vec(2)
            h.extensions.append(code)
            if kind == CLIENT_HELLO:
                _client_extension(h, code, e)
            elif code == 0x002B:
                h.supported_versions = e.u16s()
        return h
    except (ValueError, IndexError, struct.error):
        return None


def _client_extension(h: Hello, code: int, e: _Reader) -> None:
    if code == 0x0000 and e.more:
        names = e.vec(2)
        while names.more:
            kind, name = names.u8(), names.vec(2).d
            if kind == 0 and h.sni is None:
                h.sni = name.decode("ascii", "replace")
    elif code == 0x000A:
        h.groups = e.vec(2).u16s()
    elif code == 0x000B:
        h.point_formats = list(e.vec(1).d)
    elif code == 0x000D:
        h.signature_algorithms = e.vec(2).u16s()
    elif code == 0x002B:
        h.supported_versions = e.vec(1).u16s()
    elif code == 0x0010:
        protos = e.vec(2)
        while protos.more:
            h.alpn.append(protos.vec(1).d)


class HelloCollector:
    """Joins a hello that was split over several TCP segments.

    Post-quantum key shares pushed browser hellos past one packet, so a parser that
    reads single packets goes blind on modern Chrome and Firefox.
    """

    def __init__(self) -> None:
        self._waiting: Dict[Tuple, Tuple[int, bytearray]] = {}

    def feed(self, key: Tuple, seq: int, payload: bytes) -> Optional[Hello]:
        held = self._waiting.get(key)
        if held is not None:
            want, buf = held
            if seq != want:                             # retransmit or gap: keep waiting
                return None
            buf += payload
        elif looks_like_hello(payload):
            buf = bytearray(payload)
        else:
            return None
        need = record_length(buf)
        if len(buf) >= need or need > MAX_HELLO:
            self._waiting.pop(key, None)
            return parse_hello(bytes(buf)) if need <= MAX_HELLO else None
        if held is None and len(self._waiting) >= MAX_WAITING:
            self._waiting.pop(next(iter(self._waiting)))
        self._waiting[key] = ((seq + len(payload)) & 0xFFFFFFFF, buf)
        return None
