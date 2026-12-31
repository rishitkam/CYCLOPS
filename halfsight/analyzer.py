"""One analyzer for every source: files, live capture, folders and flow exporters.

Traffic goes in one packet (or flow record) at a time; alerts come out. Memory is bounded,
so it can run for months:

  * Time is cut into windows. Only the current window's flows are held.
  * Floods, scans and exfiltration are also checked every few seconds (`peek_s`), because
    they are urgent. The statistical detectors wait for the window to close: looking at the
    same growing data again and again would find a "pattern" by luck sooner or later.
  * Beacons slower than a window are caught by a short memory per src->dst channel, looked
    at only each time its number of events doubles, for the same reason.
  * Some implants dial once and keep the line open for days. Those connections get the same
    memory, with every burst of data on the line as one event.
"""
from __future__ import annotations

import time
from typing import Callable, Dict, List, Optional, Set, Tuple

from .triage import Triage
from .pipeline import BENIGN_PERIODIC_PORTS, FlowTable, Pipeline
from .types import Alert, Packet, UniFlow

MAX_SERIES = 256            # events remembered per channel
TAP_GAP_S = 5.0             # silence that separates two bursts on an open connection
OPEN_LINE_S = 1800.0        # a connection this old is judged by what happens inside it
RECORD_GAP_S = 60.0         # UDP has no goodbye: this much silence ends a conversation
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class _Channel:
    __slots__ = ("flow", "events", "next_look")

    def __init__(self, f: UniFlow, first_look: int):
        self.flow = UniFlow(f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.proto, start_ts=f.start_ts)
        self.events = 0
        self.next_look = first_look


def _taps(f: UniFlow, last: float) -> List[Tuple[float, int]]:
    """When something was said on this connection: bursts of data with silence in between.
    `last`: when we last heard it, so a steady stream is not cut into one burst per window.

    Flow records only say when they were exported, which is a clock of its own."""
    if f.proto != "TCP" or f.from_record or not 0 < f.data_packets <= 2000:
        return []
    out = []
    for ts, size in zip(f.arrival_ts, f.payload_sizes):
        if size:
            if ts - last >= TAP_GAP_S:
                out.append((ts, size))
            last = ts
    return out[-MAX_SERIES:]


class ChannelMemory:
    """Recent check-in times per src->dst pair, for beacons slower than one window.

    Newcomers wait in a trial area and move up on their second appearance, so a flood of
    one-off spoofed addresses can only push out other newcomers, not a tracked beacon.
    """

    def __init__(self, size: int, first_look: int):
        self.trial_size = max(1, size // 2)
        self.kept_size = max(1, size - size // 2)
        self.first_look = first_look
        self.trial: Dict[Tuple[str, str], _Channel] = {}
        self.kept: Dict[Tuple[str, str], _Channel] = {}

    def add(self, f: UniFlow, key: Optional[Tuple] = None,
            events: Optional[List[Tuple[float, int]]] = None) -> _Channel:
        key = key or (f.src_ip, f.dst_ip)
        events = events or [(f.start_ts, f.bytes)]
        c = self.kept.pop(key, None) or self.trial.pop(key, None)
        known = c is not None
        if c is None:
            c = _Channel(f, self.first_look)
        area, size = (self.kept, self.kept_size) if known else (self.trial, self.trial_size)
        if len(area) >= size:
            area.pop(next(iter(area)))          # least recently seen
        area[key] = c
        s = c.flow
        s.last_ts = max(s.last_ts, f.last_ts)
        s.packets += f.packets
        s.bytes += f.bytes
        s.syn += f.syn
        s.synack += f.synack
        s.ack += f.ack
        s.hello = s.hello or f.hello
        c.events += len(events)
        s.arrival_ts = (s.arrival_ts + [t for t, _ in events])[-MAX_SERIES:]
        s.payload_sizes = (s.payload_sizes + [b for _, b in events])[-MAX_SERIES:]
        s.pkt_digests = (s.pkt_digests + f.pkt_digests[:1])[-MAX_SERIES:]
        return c

    def last_heard(self, key: Tuple) -> float:
        c = self.kept.get(key) or self.trial.get(key)
        return c.flow.last_ts if c else float("-inf")

    def __iter__(self):
        yield from self.kept.items()
        yield from self.trial.items()


class Analyzer:
    def __init__(self, pipeline: Optional[Pipeline] = None, window_s: float = 300.0,
                 peek_s: Optional[float] = None, repeat_s: Optional[float] = None,
                 max_flows: int = 200_000, max_channels: int = 200_000,
                 on_alerts: Optional[Callable[[List[Alert], float], None]] = None,
                 on_window: Optional[Callable[[List[UniFlow], float], None]] = None,
                 triage: Optional[Triage] = None):
        """`peek_s`: how often to run the urgent checks between windows (None: never).
        `repeat_s`: raise the same alert again after this long (None: once per run).
        `triage`: ranks our machines by how infected they act; it never raises anything."""
        self.pipe = pipeline or Pipeline()
        self.pipe.wanted = self._wanted
        self.window_s, self.peek_s, self.repeat_s = window_s, peek_s, repeat_s
        self.max_flows = max_flows
        self.on_alerts, self.on_window, self.triage = on_alerts, on_window, triage
        self.table = FlowTable()
        self.channels = ChannelMemory(max_channels, self.pipe.beacon.min_events)
        self.lines = ChannelMemory(max(2, max_channels // 10), 2 * self.pipe.beacon.min_events)
        self.packets = self.records = self.windows = self.cut_short = 0
        self.first_ts: Optional[float] = None
        self.clock = 0.0                        # newest timestamp seen
        self._start = 0.0                       # of the current window
        self._next_peek = 0.0
        self._previous: Set[Tuple] = set()      # connections alive in the last window
        self._ends: Dict[Tuple, float] = {}     # when each exported connection was last heard
        self._raised: Dict[Tuple[str, str], Tuple[float, int]] = {}

    # ---- traffic in --------------------------------------------------------
    def add_packet(self, p: Packet) -> None:
        self.advance(p.ts)
        self.table.ingest(p)
        self.packets += 1
        self._check_room()

    def add_flow(self, f: UniFlow, now: float) -> None:
        """A finished flow from an exporter. `now` is when it arrived, not when it ran."""
        self.advance(now)
        self.table.merge(f)
        self.records += 1
        self._check_room()

    def advance(self, now: float) -> None:
        """Move the clock. Call it when the wire is quiet too, or the last window never closes."""
        if self.first_ts is None:
            self.first_ts = self.clock = self._start = now
            self._next_peek = now + (self.peek_s or 0)
            return
        self.clock = max(self.clock, now)
        if now - self._start >= self.window_s:
            self._close(self._start + self.window_s)
            self._start = now
        elif self.peek_s and now >= self._next_peek:
            began = time.perf_counter()
            self._deliver(self.pipe.run_window(self.table.snapshot(), now, self.window_s, urgent=True), now)
            # never spend more than a tenth of the time peeking
            self._next_peek = now + max(self.peek_s, 10 * (time.perf_counter() - began))

    def finish(self) -> None:
        """End of input: close the window and look at every remembered channel once."""
        if self.first_ts is None:
            return
        now = self.clock + 1.0
        self._close(now)
        found = [self._look(c, now) for _, c in list(self.channels)]
        found += [self._look(c, now, line=True) for _, c in list(self.lines)]
        self._deliver([a for a in found if a], now)

    # ---- internals -----------------------------------------------------------
    def _check_room(self) -> None:
        if len(self.table.flows) >= self.max_flows:     # a spoofed flood: judge it now
            self.cut_short += 1
            self._close(self.clock)
            self._start = self.clock

    def _close(self, now: float) -> None:
        flows = self.table.snapshot()
        self.table = FlowTable()
        if not flows:
            self._previous = set()
            return
        self.windows += 1
        alerts = self.pipe.run_window(flows, now=now, window_s=self.window_s)
        ready, ready_lines = [], []
        for f in flows:
            if f.dst_port in BENIGN_PERIODIC_PORTS:
                continue
            line = (f.src_ip, f.dst_ip, f.src_port, f.dst_port)
            taps = _taps(f, self.lines.last_heard(line))
            if taps:
                c = self.lines.add(f, line, taps)
                if c.events >= c.next_look:
                    ready_lines.append(c)
            key = (f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.proto)
            if self._continues(f, key):
                continue        # the same connection cut by the window edge, not a new call
            c = self.channels.add(f)
            if c.events >= c.next_look:
                ready.append(c)
        self._previous = {(f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.proto) for f in flows}
        for group, line in ((ready, False), (ready_lines, True)):
            for c in group:
                if c.events >= c.next_look:
                    c.next_look = 2 * c.events
                    alerts.append(self._look(c, now, line))
        self._deliver([a for a in alerts if a], now)
        if self.triage:
            self.triage.add_window(flows, now)
        if self.on_window:
            self.on_window(flows, now)

    def _continues(self, f: UniFlow, key: Tuple) -> bool:
        """Is this the rest of a connection we already counted?

        Routers cut a long connection into a record every 1 to 30 minutes (the active
        timeout). Counted as calls, every VPN would be a beacon with a perfect clock."""
        if not f.from_record:
            return key in self._previous and not f.syn
        last = self._ends.pop(key, None)
        if len(self._ends) >= self.max_flows:
            self._ends.pop(next(iter(self._ends)))          # least recently heard
        self._ends[key] = f.last_ts
        if last is None or f.syn:
            return False
        return f.proto == "TCP" or f.start_ts - last <= RECORD_GAP_S

    def _look(self, c: _Channel, now: float, line: bool = False) -> Optional[Alert]:
        f = c.flow
        if line and f.last_ts - f.start_ts < OPEN_LINE_S:
            return None
        return self.pipe.beacon_alert(f.src_ip, f.dst_ip, [f], f.arrival_ts, f.payload_sizes, now, line)

    def _wanted(self, a: Alert) -> bool:
        """Say each thing once, unless it got worse or enough time has passed."""
        key, rank = (a.threat, a.flow_key), _RANK[a.severity]
        last = self._raised.get(key)
        if last is not None:
            again = self.repeat_s is not None and a.ts - last[0] >= self.repeat_s
            worse = self.peek_s is not None and rank > last[1]
            if not (again or worse):
                return False
            del self._raised[key]
        elif len(self._raised) >= 100_000:
            self._raised.pop(next(iter(self._raised)))
        self._raised[key] = (a.ts, rank)
        return True

    def _deliver(self, alerts: List[Alert], now: float) -> None:
        fresh = [a for a in alerts if a.bundle is not None]
        if fresh and self.on_alerts:
            self.on_alerts(fresh, now)
