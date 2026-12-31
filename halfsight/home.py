"""Which addresses are ours.

Several questions only make sense once the sensor knows this: "calls home" needs a home,
and "data leaving" needs an outside. Set it with CYCLOPS_HOME or --home, e.g.
"147.32.0.0/16,2001:db8::/32". Without it, private ranges count as ours for exfiltration,
and for beacons every pair is judged: better noisy than silently blind on a network that
uses public addresses.
"""
from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from typing import Iterable, Optional

# is_private also covers TEST-NET and benchmarking ranges, so list them explicitly.
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")


class HomeNet:
    def __init__(self, nets: Optional[Iterable[str]] = None):
        if nets is None:
            nets = [n.strip() for n in os.getenv("CYCLOPS_HOME", "").split(",") if n.strip()]
        self.configured = [ipaddress.ip_network(n, strict=False) for n in nets]
        self._nets = self.configured or [ipaddress.ip_network(n) for n in PRIVATE]
        self.inside = lru_cache(maxsize=200_000)(self._inside)
        self.outside = lru_cache(maxsize=200_000)(self._outside)
        self.one_machine = lru_cache(maxsize=200_000)(self._one_machine)

    @staticmethod
    def _one_machine(ip: str) -> bool:
        """False for multicast and broadcast: talking to everyone is not calling someone."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return not (a.is_multicast or a.is_unspecified or ip == "255.255.255.255"
                    or a.is_private and ip.endswith(".255"))

    def _inside(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in self._nets)

    def _outside(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return self.one_machine(ip) and not (self.inside(ip) or a.is_loopback or a.is_link_local)

    def leaves(self, src: str, dst: str) -> bool:
        """Could src -> dst be one of our machines calling out? Yes when we do not know."""
        if not self.configured:
            return self.one_machine(src) and self.one_machine(dst)
        return self.inside(src) and self.outside(dst)
