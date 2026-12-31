"""Half-flow records as arrays: one format, three ways in.

    live packets  -> FlowTable -> from_uniflows()  \\
    NetFlow/IPFIX -> UniFlow   -> from_uniflows()   >  HalfFlows -> host_features()
    huge pcaps    -> fastpath.read_windows()       /

The model is trained through the third door and runs in production through the first
two, so all three must agree. `tests/test_records.py` checks that they do.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

import numpy as np

from .types import UniFlow

PROTO = {"ICMP": 1, "TCP": 6, "UDP": 17}

# name -> dtype. NaN in `ghost` or `rtt` means "could not be measured", never zero.
COLUMNS = {
    "src": np.int64, "dst": np.int64, "sport": np.int32, "dport": np.int32, "proto": np.int16,
    "t0": np.float64, "t1": np.float64, "pkts": np.int64, "bytes": np.int64,
    "data_pkts": np.int64, "syn": np.int64, "synack": np.int64, "fin": np.int64,
    "rst": np.int64, "ack": np.int64,
    "ghost": np.float64,    # bytes the unseen side sent, read off our ACK numbers
    "rtt": np.float64,      # seconds, our SYN to our first ACK
}


@dataclass
class HalfFlows:
    """Column store of one-directional flows. `src`/`dst` are opaque host ids."""
    cols: Dict[str, np.ndarray]

    def __len__(self) -> int:
        return len(self.cols["src"])

    def __getattr__(self, name: str) -> np.ndarray:
        try:
            return self.__dict__["cols"][name]
        except KeyError:
            raise AttributeError(name) from None

    def take(self, index: np.ndarray) -> "HalfFlows":
        return HalfFlows({k: v[index] for k, v in self.cols.items()})


def ghost_bytes(f: UniFlow) -> float:
    """Bytes the unseen side sent, or NaN if this half cannot tell us."""
    return float(f.ack_progress) if f.proto == "TCP" and f.ack_samples >= 2 else np.nan


def from_uniflows(flows: Sequence[UniFlow]) -> Tuple[HalfFlows, List[str]]:
    """Returns the records and the address each host id stands for."""
    ids: Dict[str, int] = {}
    rows = [(ids.setdefault(f.src_ip, len(ids)), ids.setdefault(f.dst_ip, len(ids)),
             f.src_port, f.dst_port, PROTO.get(f.proto, 0), f.start_ts, f.last_ts,
             f.packets, f.bytes, f.data_packets, f.syn, f.synack, f.fin, f.rst, f.ack,
             ghost_bytes(f), np.nan if f.handshake_rtt is None else f.handshake_rtt)
            for f in flows]
    data = list(zip(*rows)) or [()] * len(COLUMNS)
    return (HalfFlows({name: np.asarray(col, dtype=dt)
                       for (name, dt), col in zip(COLUMNS.items(), data)}), list(ids))
