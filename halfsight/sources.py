"""Live inputs. Each one feeds an Analyzer until it is stopped or runs dry.

We never open a network card ourselves. tcpdump does that, as root, and pipes packets to
us; the code that parses hostile bytes runs as an ordinary user. If someone finds a hole
in the parser they get a process with no privileges and no way to send a packet out.

    sudo tcpdump -i eth0 -U -w - | cyclops live -
"""
from __future__ import annotations

import os
import queue
import socket
import threading
import time
from typing import BinaryIO, Callable, Iterable, Iterator, Optional

from .analyzer import Analyzer
from .netflow import FlowDecoder
from .pcap import PCAPNG_SHB, PacketDecoder, _frames_classic, _frames_pcapng, read_pcap
from .replay import PcapReplay
from .types import Packet

CAPTURES = (".pcap", ".pcapng", ".cap")
_DONE = object()


def frames(stream: BinaryIO) -> Iterator[tuple]:
    """Frames from a pcap or pcapng stream that cannot be rewound, such as a pipe."""
    if stream.peek(4)[:4] == PCAPNG_SHB:
        return _frames_pcapng(stream)
    return _frames_classic(stream)


class Source:
    """Base: runs in the calling thread; `stop()` may be called from any other."""

    name = "source"

    def __init__(self) -> None:
        self._stop = threading.Event()
        self.error: Optional[str] = None

    def stop(self) -> None:
        self._stop.set()

    def run(self, analyzer: Analyzer) -> None:
        try:
            self._run(analyzer)
        finally:
            analyzer.finish()

    def _run(self, analyzer: Analyzer) -> None:
        raise NotImplementedError


class PacketSource(Source):
    """Packets from a blocking iterator, with the clock still moving when the wire is quiet."""

    def __init__(self, packets: Iterable[Packet], name: str):
        super().__init__()
        self.name = name
        self._packets = packets
        self._queue: "queue.Queue" = queue.Queue(maxsize=50_000)

    def _put(self, item) -> bool:
        while not self._stop.is_set():
            try:
                self._queue.put(item, timeout=0.5)
                return True
            except queue.Full:
                continue            # we are behind; tcpdump counts what the kernel drops
        return False

    def _read(self) -> None:
        try:
            for p in self._packets:
                if not self._put(p):
                    return
        except (OSError, ValueError) as e:
            self.error = str(e)
        self._put(_DONE)

    def _run(self, analyzer: Analyzer) -> None:
        threading.Thread(target=self._read, daemon=True, name="cyclops-reader").start()
        heard = time.monotonic()
        while not self._stop.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                if analyzer.first_ts is not None:       # capture time, not our wall clock
                    now = time.monotonic()
                    analyzer.advance(analyzer.clock + now - heard)
                    heard = now
                continue
            if item is _DONE:
                return
            heard = time.monotonic()
            analyzer.add_packet(item)


def pipe(stream: BinaryIO) -> PacketSource:
    decoder = PacketDecoder()

    def packets() -> Iterator[Packet]:
        for ts, link, frame in frames(stream):
            p = decoder.decode(ts, link, frame)
            if p is not None:
                yield p
    return PacketSource(packets(), "live capture")


def replay(path: str, speed: float) -> PacketSource:
    """A capture played back at its own pace, `speed` times faster."""
    r = PcapReplay(path, speed=speed)
    src = PacketSource(r.packets(), f"replay of {os.path.basename(path)} at {speed:g}x")
    halt = src.stop

    def stop() -> None:
        r.stop()
        halt()
    src.stop = stop             # type: ignore[method-assign]
    return src


class Folder(Source):
    """Captures dropped into a folder, e.g. by `tcpdump -G 60 -w cap-%s.pcap`."""

    def __init__(self, path: str, poll_s: float = 2.0,
                 on_file: Optional[Callable[[str], None]] = None):
        super().__init__()
        if not os.path.isdir(path):
            raise NotADirectoryError(f"no such folder: {path}")
        self.path, self.poll_s, self.on_file = path, poll_s, on_file
        self.name = f"folder {path}"
        self._sizes: dict = {}
        self._done: set = set()

    def _ready(self) -> list:
        """Files whose size held still since the last look, oldest first."""
        out, sizes = [], {}
        with os.scandir(self.path) as entries:
            for e in entries:
                if not e.name.lower().endswith(CAPTURES) or not e.is_file(follow_symlinks=False):
                    continue
                st = e.stat(follow_symlinks=False)
                mark = (st.st_size, st.st_mtime_ns)
                sizes[e.name] = mark
                if e.name not in self._done and self._sizes.get(e.name) == mark and st.st_size:
                    out.append((st.st_mtime_ns, e.name))
        self._sizes = sizes
        self._done &= set(sizes)        # forget files that were rotated away
        return [name for _, name in sorted(out)]

    def _run(self, analyzer: Analyzer) -> None:
        while not self._stop.is_set():
            for name in self._ready():
                self._done.add(name)
                try:
                    for p in read_pcap(os.path.join(self.path, name)):
                        analyzer.add_packet(p)
                        if self._stop.is_set():
                            return
                except (OSError, ValueError) as e:
                    self.error = f"{name}: {e}"
                    continue
                if self.on_file:
                    self.on_file(name)
            self._stop.wait(self.poll_s)


class Exporters(Source):
    """NetFlow, IPFIX and sFlow over UDP. All three can share one port."""

    def __init__(self, port: int = 2055, bind: str = "127.0.0.1", allow: Iterable[str] = ()):
        super().__init__()
        self.allow = frozenset(allow)
        self.decoder = FlowDecoder()
        self.refused = 0
        self._sock = socket.socket(socket.AF_INET6 if ":" in bind else socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        except OSError:
            pass                        # keep the system default
        self._sock.bind((bind, port))
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self.name = f"flow exporters on {bind}:{self.port}"

    def _run(self, analyzer: Analyzer) -> None:
        try:
            while not self._stop.is_set():
                try:
                    data, peer = self._sock.recvfrom(65535)
                except socket.timeout:
                    analyzer.advance(time.time())
                    continue
                if self.allow and peer[0] not in self.allow:
                    self.refused += 1
                    continue
                now = time.time()
                got = self.decoder.feed(data, peer[0], now)
                for f in got.flows:
                    analyzer.add_flow(f, now)
                for p in got.packets:
                    analyzer.add_packet(p)
        finally:
            self._sock.close()
