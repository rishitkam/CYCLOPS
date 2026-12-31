"""Describe each host's behaviour in a time window, from one direction only.

One row per active home host per window. Columns come in three tiers so that the
value of seeing, or rebuilding, the other half can be measured instead of claimed:

    PLAIN  what crossed the tap: counts, sizes, ports, timing
    GHOST  what our half reveals about the other: replies read off ACK numbers,
           connections that never got an answer
    TRUTH  the real other half. Only exists in two-sided datasets; used as the
           ceiling in evaluation and never available in production

Deliberately absent: addresses, clock times, TTLs, window sizes and round-trip times.
They would let the model recognise the lab instead of the behaviour (docs/research.md).
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

import numpy as np

from .records import HalfFlows

MIN_FLOWS = 5       # below this we say "not enough to judge", not "clean"

PLAIN = [
    "flows", "peers", "ports", "flows_per_peer", "top_peer_share", "top_port_share",
    "peer_entropy", "udp_share", "icmp_share", "web_share", "mail_share", "dns_share",
    "high_port_share", "pkts_per_flow", "bytes_per_flow", "bytes_per_flow_iqr",
    "bytes_per_data_pkt", "same_size_share", "silent_share", "flow_gap", "flow_gap_cv",
    "active_share", "burst", "repeat_peers", "regularity", "bytes_total",
]
GHOST = [
    "unanswered_share", "unanswered_peers", "measured_share", "reply_per_flow",
    "reply_iqr", "out_in_ratio", "small_reply_share",
]
TRUTH = ["true_unanswered_share", "true_reply_per_flow", "true_out_in_ratio",
         "true_unanswered_peers"]


class _Groups:
    """Group-by over one integer key, sorted once and reused."""

    def __init__(self, key: np.ndarray):
        self.order = np.argsort(key, kind="stable")
        k = key[self.order]
        self.start = np.flatnonzero(np.r_[True, k[1:] != k[:-1]]) if len(k) else np.empty(0, int)
        self.keys = k[self.start]
        self.n = np.diff(np.r_[self.start, len(k)])
        self.owner = np.empty(len(k), int)
        self.owner[self.order] = np.repeat(np.arange(len(self.start)), self.n)

    def sum(self, x: np.ndarray) -> np.ndarray:
        return np.bincount(self.owner, weights=x, minlength=len(self.keys))

    def quantiles(self, x: np.ndarray, qs: Tuple[float, ...]) -> List[np.ndarray]:
        """Per-group quantiles, ignoring NaN. Groups with nothing to measure give NaN."""
        ok = np.isfinite(x)
        own, val = self.owner[ok], x[ok]
        o = np.lexsort((val, own))
        val = val[o]
        n = np.bincount(own, minlength=len(self.keys))
        first = np.r_[0, np.cumsum(n)[:-1]]
        out = []
        for q in qs:
            r = np.full(len(self.keys), np.nan)
            has = n > 0
            r[has] = val[(first + np.floor(q * (n - 1)).astype(int))[has]]
            out.append(r)
        return out


def _pairs(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Dense id per distinct (a, b)."""
    _, ib = np.unique(b, return_inverse=True)
    return a.astype(np.int64) * (int(ib.max(initial=0)) + 1) + ib


def _share_stats(host: np.ndarray, other: np.ndarray, hosts: int):
    """Per host: distinct others, biggest share, entropy, and the per-pair groups."""
    g = _Groups(_pairs(host, other))
    owner = host[g.order][g.start]
    total = np.bincount(owner, weights=g.n, minlength=hosts)
    p = g.n / total[owner]
    top = np.zeros(hosts)
    np.maximum.at(top, owner, p)
    return (np.bincount(owner, minlength=hosts), top,
            np.bincount(owner, weights=-p * np.log2(p), minlength=hosts), g, owner)


def host_features(h: HalfFlows, window_s: float, home: np.ndarray,
                  truth: Optional[Dict[str, np.ndarray]] = None) -> Tuple[np.ndarray, Dict[str, np.ndarray]]:
    """`home`: boolean per flow, true where the SENDER is a host we protect.
    `truth`: optional {"bytes", "seen"} per flow from the real other half.
    Returns (host ids, {feature: values}). Hosts with few flows are included; the
    caller decides what to do about them via the `flows` column."""
    keep = np.flatnonzero(home)
    if not len(keep):
        return np.empty(0, np.int64), {k: np.empty(0) for k in PLAIN + GHOST}
    h = h.take(keep)
    by = _Groups(h.src)
    m, host, n = len(by.keys), by.owner, by.n.astype(float)
    tcp, udp, icmp = h.proto == 6, h.proto == 17, h.proto == 1

    def share(mask, of=None):
        d = n if of is None else by.sum(of)
        return np.divide(by.sum(mask), d, out=np.full(m, np.nan), where=d > 0)

    peers, top_peer, peer_ent, pg, pair_host = _share_stats(host, h.dst, m)
    ports, top_port, *_ = _share_stats(host, h.dport, m)
    f: Dict[str, np.ndarray] = {
        "flows": n, "peers": peers, "ports": ports, "flows_per_peer": n / peers,
        "top_peer_share": top_peer, "top_port_share": top_port, "peer_entropy": peer_ent,
        "udp_share": share(udp), "icmp_share": share(icmp),
        "web_share": share(np.isin(h.dport, (80, 443, 8080))),
        "mail_share": share(np.isin(h.dport, (25, 465, 587))),
        "dns_share": share(h.dport == 53), "high_port_share": share(h.dport > 1024),
        "pkts_per_flow": by.sum(h.pkts) / n, "bytes_total": by.sum(h.bytes),
        "silent_share": share(h.data_pkts == 0),
        "burst": _burst(by, h.t0, window_s), "active_share": _active(by, h.t0, window_s),
    }
    q1, mid, q3 = by.quantiles(h.bytes.astype(float), (0.25, 0.5, 0.75))
    f["bytes_per_flow"], f["bytes_per_flow_iqr"] = mid, (q3 - q1) / (mid + 1)
    data = by.sum(h.data_pkts)
    f["bytes_per_data_pkt"] = np.divide(f["bytes_total"], data, out=np.zeros(m), where=data > 0)

    # flows that carry exactly the same number of bytes: machines repeat themselves
    talk = h.bytes > 0
    f["same_size_share"] = np.full(m, np.nan)
    if talk.any():
        ids, back = np.unique(host[talk], return_inverse=True)
        f["same_size_share"][ids] = _share_stats(back, h.bytes[talk], len(ids))[1]

    # timing: gaps between a host's flow starts, then the steadiest single channel
    o = np.lexsort((h.t0, host))
    gap = np.diff(h.t0[o], prepend=np.nan)
    gap[by.start] = np.nan
    gaps = np.empty(len(h))
    gaps[o] = gap
    f["flow_gap"] = by.quantiles(gaps, (0.5,))[0]
    f["flow_gap_cv"] = _cv(by, gaps)
    o = np.lexsort((h.t0, pg.owner))
    gap = np.diff(h.t0[o], prepend=np.nan)
    gap[pg.start] = np.nan
    gaps[o] = gap
    steady = np.where(pg.n >= 5, 1.0 / (1.0 + _cv(pg, gaps)), 0.0)
    f["regularity"] = np.zeros(m)
    np.maximum.at(f["regularity"], pair_host, np.nan_to_num(steady))
    f["repeat_peers"] = np.bincount(pair_host, weights=pg.n >= 3, minlength=m) / peers

    # GHOST: read the unseen side off our own packets
    opened = tcp & (h.syn > 0)
    dead = opened & (h.ack == 0)            # we knocked and never had anything to ACK
    f["unanswered_share"] = share(dead, opened)
    f["unanswered_peers"] = _peers_where(pg, pair_host, dead, m)
    seen = np.isfinite(h.ghost)
    f["measured_share"] = share(seen, tcp)
    reply = np.where(seen, np.maximum(0, h.ghost - 1), np.nan)      # the last ACK also counts a FIN
    f["reply_per_flow"], f["reply_iqr"] = _mid_iqr(by, reply)
    f["small_reply_share"] = share(seen & (h.ghost < 200), seen)
    f["out_in_ratio"] = np.log((by.sum(h.bytes * seen) + 1) / (by.sum(np.nan_to_num(reply)) + 1))

    if truth is not None:
        got, answered = truth["bytes"][keep].astype(float), truth["seen"][keep]
        f["true_unanswered_share"] = share(~answered)
        f["true_unanswered_peers"] = _peers_where(pg, pair_host, ~answered, m)
        f["true_reply_per_flow"] = _mid_iqr(by, got)[0]
        f["true_out_in_ratio"] = np.log((f["bytes_total"] + 1) / (by.sum(got) + 1))
    return by.keys, f


def _mid_iqr(g: _Groups, x: np.ndarray):
    q1, mid, q3 = g.quantiles(x, (0.25, 0.5, 0.75))
    return mid, (q3 - q1) / (mid + 1)


def _peers_where(pg: _Groups, pair_host: np.ndarray, mask: np.ndarray, m: int) -> np.ndarray:
    """Distinct peers with at least one flow where `mask` holds."""
    return np.bincount(pair_host, weights=pg.sum(mask) > 0, minlength=m)


def _cv(g: _Groups, x: np.ndarray) -> np.ndarray:
    ok = np.isfinite(x)
    v = np.where(ok, x, 0.0)
    n = g.sum(ok)
    with np.errstate(invalid="ignore", divide="ignore"):
        mean = g.sum(v) / n
        var = np.maximum(0, g.sum(v * v) / n - mean ** 2)
        return np.where(n >= 2, np.sqrt(var) / mean, np.nan)


def _seconds(g: _Groups, t0: np.ndarray, window_s: float) -> _Groups:
    sec = np.floor(t0 - t0.min()).astype(np.int64)
    return _Groups(g.owner * (int(window_s) + 2) + np.minimum(sec, int(window_s) + 1))


def _active(g: _Groups, t0: np.ndarray, window_s: float) -> np.ndarray:
    """Share of the window's seconds in which the host started something."""
    s = _seconds(g, t0, window_s)
    return np.bincount(s.keys // (int(window_s) + 2), minlength=len(g.keys)) / window_s


def _burst(g: _Groups, t0: np.ndarray, window_s: float) -> np.ndarray:
    """Most flows started in any one second."""
    s = _seconds(g, t0, window_s)
    out = np.zeros(len(g.keys))
    np.maximum.at(out, s.keys // (int(window_s) + 2), s.n)
    return out


def matrix(f: Dict[str, np.ndarray], names: List[str]) -> np.ndarray:
    return np.column_stack([f[k].astype(np.float64) for k in names]) if names else np.empty((0, 0))
