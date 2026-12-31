"""Look here first: every machine we protect, ordered by how infected it acts.

This is a ranking and not an alarm, on purpose. Tested on malware families it had never
met, it puts an infected machine near the top of the list but cannot tell it from the
oddest healthy one with any certainty (eval/results/host_model.json). So it raises
nothing. It answers what an analyst asks at nine in the morning: which few do I open?

Two things decide the order: the model, and how many machines never answered. The second
is one plain number and finds anything that scans or spams. The model finds what it
cannot, like a machine that floods one victim. Both are compared with the machines
around them and not with a fixed limit, because normal is different on every network.

Evidence adds up over time. One strange five minutes is a software update; a strange
day is not.
"""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from .forest import Forest
from .home import HomeNet
from .hostfeatures import MIN_FLOWS, host_features, matrix
from .records import from_uniflows
from .types import UniFlow

SLICE_S = 300.0             # what the model was trained on
HELP = 0.5                  # weight of "never answered" next to the model (eval/train_hosts.py)
MODEL = Path(__file__).with_name("host_model.npz")

SAYS = {                    # what a measurement means, in words: (when high, when low)
    "flows": ("starts very many connections", "starts few connections"),
    "peers": ("talks to very many machines", "talks to few machines"),
    "ports": ("uses many different services", "uses few services"),
    "flows_per_peer": ("keeps going back to the same machines", "rarely goes back to the same machine"),
    "top_peer_share": ("most of its traffic goes to one machine", "spreads its traffic evenly"),
    "top_port_share": ("nearly everything goes to one service", "no main service"),
    "peer_entropy": ("spreads itself over many machines", "sticks to a few machines"),
    "udp_share": ("mostly UDP", "hardly any UDP"),
    "icmp_share": ("sends pings", "sends no pings"),
    "web_share": ("almost only web", "hardly any web"),
    "mail_share": ("sends mail directly", "sends no mail"),
    "dns_share": ("asks outside name servers directly", "asks no outside name servers"),
    "high_port_share": ("uses unusual high ports", "uses only well-known ports"),
    "pkts_per_flow": ("long conversations", "very short conversations"),
    "bytes_per_flow": ("says a lot each time", "says very little each time"),
    "bytes_per_flow_iqr": ("message sizes vary", "messages are all about the same size"),
    "bytes_per_data_pkt": ("large packets", "small packets"),
    "same_size_share": ("sends exactly the same size again and again", "never repeats a size"),
    "silent_share": ("many connections that never say anything", "every connection says something"),
    "flow_gap": ("long pauses between connections", "hardly pauses between connections"),
    "flow_gap_cv": ("comes in bursts", "steady pace, no bursts"),
    "active_share": ("busy all the time", "mostly quiet"),
    "burst": ("opens many connections at once", "never opens many at once"),
    "repeat_peers": ("returns to most machines it meets", "meets most machines once"),
    "regularity": ("calls someone on a clock", "no clock"),
    "bytes_total": ("sends a lot of data", "sends little data"),
    "unanswered_share": ("many of its calls go unanswered", "its calls get answered"),
    "unanswered_peers": ("many machines never answer it", "everyone answers it"),
    "measured_share": ("connections stay open long enough to measure", "connections too short to measure"),
    "reply_per_flow": ("gets large replies (rebuilt)", "gets tiny replies (rebuilt)"),
    "reply_iqr": ("replies vary in size (rebuilt)", "replies are all the same size (rebuilt)"),
    "out_in_ratio": ("sends more than it gets back (rebuilt)", "gets more than it sends (rebuilt)"),
    "small_reply_share": ("nearly every reply is tiny (rebuilt)", "replies are not tiny (rebuilt)"),
}


def _log_odds(p: np.ndarray) -> np.ndarray:
    return np.log((p + 0.002) / (1.002 - p))


def standing(v: np.ndarray) -> np.ndarray:
    """Where each machine stands among the machines around it: 0 is the lowest, 1 the highest."""
    low, high = (np.searchsorted(np.sort(v), v, side) for side in ("left", "right"))
    return (low + high - 1) / 2 / max(1, len(v) - 1)


class _Host:
    __slots__ = ("total", "windows", "why", "last")

    def __init__(self):
        self.total, self.windows, self.why, self.last = 0.0, 0, {}, 0.0


class Triage:
    def __init__(self, home: Optional[HomeNet] = None, model: Optional[Forest] = None, max_hosts: int = 50_000):
        self.home = home or HomeNet()
        self.model = model or (Forest.load(MODEL) if MODEL.exists() else None)
        self.max_hosts = max_hosts
        self.hosts: Dict[str, _Host] = {}
        self.too_quiet = 0                  # host-windows with too little traffic to judge
        self._lock = threading.Lock()       # the console reads the list while traffic is written into it

    def add_window(self, flows: Sequence[UniFlow], now: float) -> None:
        """Judge every home machine that sent something in this window."""
        if self.model is None:
            return
        # it learned from packets; exported flow records lack the half it leans on most
        mine = [f for f in flows if not f.from_record
                and self.home.inside(f.src_ip) and self.home.outside(f.dst_ip)]
        slices: Dict[int, List[UniFlow]] = {}
        start = min((f.start_ts for f in mine), default=0.0)
        for f in mine:
            slices.setdefault(int((f.start_ts - start) // SLICE_S), []).append(f)
        for part in slices.values():
            self._judge(part, now)

    def _judge(self, flows: List[UniFlow], now: float) -> None:
        h, names = from_uniflows(flows)
        ids, f = host_features(h, SLICE_S, np.ones(len(h), bool))
        enough = f["flows"] >= MIN_FLOWS
        self.too_quiet += int((~enough).sum())
        if not enough.any():
            return
        x = matrix(f, self.model.names)[enough]
        odds = _log_odds(self.model.predict(x))
        why = [self.model.explain(row) for row in x]
        with self._lock:
            for ip, row, o, moved in zip((names[i] for i in ids[enough]), np.nan_to_num(x), odds, why):
                host = self.hosts.pop(ip, None) or _Host()
                if len(self.hosts) >= self.max_hosts:
                    self.hosts.pop(next(iter(self.hosts)))
                self.hosts[ip] = host
                host.total += float(o)
                host.windows += 1
                host.last = now
                for value, (name, v) in zip(row, moved.items()):
                    old = host.why.get(name, (0.0, 0.0))
                    host.why[name] = (old[0] + v, old[1] + float(value))

    def top(self, n: int = 10) -> List[dict]:
        """The first machines to open, with the reasons in words."""
        with self._lock:
            if not self.hosts:
                return []
            model = np.array([h.total / h.windows for h in self.hosts.values()])
            silent = np.array([h.why["unanswered_peers"][1] / h.windows for h in self.hosts.values()])
            place = np.lexsort((-model, -(standing(model) + HELP * standing(silent))))
            hosts = list(self.hosts.items())
            order = [hosts[i] for i in place[:n]]
            return [{"host": ip, "place": i + 1, "of": len(hosts), "windows": h.windows,
                     "score": round(h.total / h.windows, 3), "odder_than": self._percentile(h.total / h.windows),
                     "unanswered": round(h.why["unanswered_peers"][1] / h.windows, 1),
                     "why": self._reasons(h), "last_ts": h.last}
                    for i, (ip, h) in enumerate(order)]

    def report(self, n: int = 10) -> dict:
        campus = self.model.extra.get("campus") if self.model else None
        return {"machines": self.top(n), "judged": len(self.hosts), "too_quiet": self.too_quiet,
                "compared_with": 0 if campus is None else len(campus)}

    def _percentile(self, score: float) -> Optional[float]:
        """Share of real campus machines that act less infected than this."""
        campus = self.model.extra.get("campus")
        return None if campus is None else round(float(np.searchsorted(campus, score) / len(campus)), 3)

    def _reasons(self, h: _Host, n: int = 3) -> List[str]:
        middle = self.model.extra.get("middle")
        found: List[Tuple[float, str]] = []
        for i, name in enumerate(self.model.names):
            pushed, value = h.why[name]
            if pushed > 0 and name in SAYS:
                typical = 0.0 if middle is None else float(middle[i])
                found.append((pushed, SAYS[name][0 if value / h.windows >= typical else 1]))
        return [text for _, text in sorted(found, reverse=True)[:n]]
