"""
Core data structures for one-directional (passive / data-diode) traffic.

Everything downstream assumes we only ever observe ONE direction of a link.
A ``UniFlow`` is therefore a *half-flow*: we may see client -> server OR
server -> client, but almost never both. This asymmetry is a first-class
part of the model rather than an inconvenience to be papered over.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, List, Optional
import math

if TYPE_CHECKING:
    from .tls import Hello


@dataclass
class Packet:
    """A single passively observed packet (subset of fields a diode can copy)."""
    ts: float                 # capture timestamp (seconds, monotonic at the tap)
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str                # 'TCP' | 'UDP' | 'ICMP' | ...
    length: int               # L3 payload length in bytes
    tcp_flags: int = 0        # bitmask; see FLAG_* below
    tcp_tsval: Optional[int] = None   # TCP timestamp option TSval (RFC 7323)
    tcp_tsecr: Optional[int] = None   # TCP timestamp option TSecr
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    # Application metadata a passive parser can lift without a handshake:
    dns_qname: Optional[str] = None
    dns_qtype: Optional[str] = None
    sni: Optional[str] = None
    http_partial: bool = False   # saw partial/incomplete HTTP request line/headers
    digest: Optional[str] = None  # sha256 of the captured IP packet (set by the pcap reader)
    hello: Optional["Hello"] = None         # parsed TLS hello, on the packet that completes it
    payload: Optional[bytes] = field(default=None, repr=False)  # decoder scratch, cleared at once
    sampled: int = 1                        # stands for this many packets (sFlow 1-in-N)


# TCP flag bits
FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10


MAX_FLOW_DIGESTS = 64   # raw-packet hashes kept per flow (evidence, not storage)
MAX_ACK_STEP = 1 << 24  # no single ACK covers more than this; a bigger step is a new connection
MAX_SEQ_TRACK = 128     # recent TCP segments remembered per flow for retransmit detection


@dataclass
class UniFlow:
    """
    A unidirectional flow key + the observations we have for it.

    Deliberately stores only what a NetFlow/IPFIX exporter or a light packet
    parser can produce in one direction. The *return* direction is unknown and
    must be inferred (see halfflow.HalfFlowReconstructor).
    """
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str

    start_ts: float = 0.0
    last_ts: float = 0.0
    packets: int = 0
    data_packets: int = 0       # packets that carried payload
    keep_alives: int = 0        # of those, repeats of the last byte to ask "still there?"
    bytes: int = 0

    # flag counters (observed direction only)
    syn: int = 0
    synack: int = 0
    fin: int = 0
    rst: int = 0
    ack: int = 0
    psh: int = 0

    # timing series for spectral / periodicity analysis
    arrival_ts: List[float] = field(default_factory=list)
    payload_sizes: List[int] = field(default_factory=list)

    # TCP timestamp samples for passive RTT
    tsval_samples: List[tuple] = field(default_factory=list)   # (ts, tsval)
    tsecr_samples: List[tuple] = field(default_factory=list)   # (ts, tsecr)
    retransmits: int = 0
    retransmit_gaps: List[float] = field(default_factory=list)  # original -> repeat, seconds
    # SYN -> first ACK, as sent by the SAME side: a full round trip measured from
    # one direction only (the unseen SYN-ACK must have arrived in between).
    handshake_rtt: Optional[float] = None
    _syn_ts: Optional[float] = field(default=None, repr=False)
    _seq_next: Optional[int] = field(default=None, repr=False)  # the byte this side sends next
    _seq_seen: dict = field(default_factory=dict, repr=False)   # seq -> first-sent ts

    from_record: bool = False       # built from a NetFlow/IPFIX summary, not from packets
    sampling: int = 1               # largest 1-in-N rate seen; >1 means counts are estimates

    # sha256 of the first raw packets of this flow, for the evidence ledger
    pkt_digests: List[str] = field(default_factory=list, repr=False)

    # GHOSTFLOW reads the unseen side's volume off our ACK numbers: each ACK is a
    # receipt. A reused port starts again at a random number, so receipts are added up
    # one connection at a time and never across the jump between two of them.
    ack_progress: int = 0
    ack_last: Optional[int] = None
    ack_samples: int = 0

    # application observations
    dns_qnames: List[str] = field(default_factory=list)
    dns_qtypes: List[str] = field(default_factory=list)
    sni_names: List[str] = field(default_factory=list)
    hello: Optional["Hello"] = None      # the first TLS hello this side sent
    http_partial_count: int = 0

    @property
    def key(self) -> str:
        src, dst = (f"[{ip}]" if ":" in ip else ip for ip in (self.src_ip, self.dst_ip))
        return f"{src}:{self.src_port}->{dst}:{self.dst_port}/{self.proto}"

    @property
    def duration(self) -> float:
        return max(0.0, self.last_ts - self.start_ts)

    @property
    def byte_rate(self) -> float:
        d = self.duration
        return self.bytes / d if d > 0 else 0.0

    @property
    def mean_pkt_size(self) -> float:
        return self.bytes / self.packets if self.packets else 0.0

    def update(self, p: Packet) -> None:
        # min/max, not first/last: taps with several queues deliver slightly out of order
        self.start_ts = p.ts if self.packets == 0 else min(self.start_ts, p.ts)
        self.last_ts = p.ts if self.packets == 0 else max(self.last_ts, p.ts)
        k = p.sampled
        self.sampling = max(self.sampling, k)
        self.packets += k
        if p.digest and len(self.pkt_digests) < MAX_FLOW_DIGESTS:
            self.pkt_digests.append(p.digest)
        self.bytes += p.length * k
        self.data_packets += k * (p.length > 0)
        self.arrival_ts.append(p.ts)
        probe = self._is_keep_alive(p)
        self.keep_alives += k * probe
        self.payload_sizes.append(0 if probe else p.length)

        if p.proto == "TCP":
            f = p.tcp_flags
            if f & FLAG_SYN and f & FLAG_ACK:
                self.synack += k
            elif f & FLAG_SYN:
                self.syn += k
            if f & FLAG_FIN:
                self.fin += k
            if f & FLAG_RST:
                self.rst += k
            if f & FLAG_ACK:
                self.ack += k
            if f & FLAG_PSH:
                self.psh += k
            if p.tcp_tsval is not None:
                self.tsval_samples.append((p.ts, p.tcp_tsval))
            if p.tcp_tsecr is not None and p.tcp_tsecr != 0:
                self.tsecr_samples.append((p.ts, p.tcp_tsecr))
            self._track_acks(p)
            self._track_round_trip(p)

        if p.http_partial:
            self.http_partial_count += 1
        if p.dns_qname:
            self.dns_qnames.append(p.dns_qname)
            self.dns_qtypes.append(p.dns_qtype or "A")
        if p.sni:
            self.sni_names.append(p.sni)
        if p.hello is not None and self.hello is None:
            self.hello = p.hello

    def _is_keep_alive(self, p: Packet) -> bool:
        """An idle Windows connection repeats its last byte every 45 s or so. It says
        nothing new, so it is neither a slow request nor a tap on the line."""
        if p.proto != "TCP" or not p.tcp_seq:
            return False
        end = p.tcp_seq + p.length + bool(p.tcp_flags & (FLAG_SYN | FLAG_FIN)) & 0xFFFFFFFF
        if p.length == 1 and end == self._seq_next:
            return True
        ahead = 0 if self._seq_next is None else (end - self._seq_next) & 0xFFFFFFFF
        if self._seq_next is None or p.tcp_flags & FLAG_SYN or ahead < 0x80000000:
            self._seq_next = end
        return False

    def _track_acks(self, p: Packet) -> None:
        if p.tcp_flags & FLAG_SYN:
            self.ack_last = None                    # a new connection on the same ports
        if p.tcp_ack is None or not p.tcp_flags & FLAG_ACK:
            return
        a = p.tcp_ack & 0xFFFFFFFF
        self.ack_samples += 1
        ahead = 0 if self.ack_last is None else (a - self.ack_last) & 0xFFFFFFFF    # RFC 1982
        if self.ack_last is None or MAX_ACK_STEP <= ahead <= 0x100000000 - MAX_ACK_STEP:
            self.ack_last = a                       # start counting from here
        elif ahead < MAX_ACK_STEP:
            self.ack_progress += ahead
            self.ack_last = a
        # else: an old or reordered ACK, already counted

    def _track_round_trip(self, p: Packet) -> None:
        """Collect the two RTT tells that are visible from a single direction."""
        syn, ack = p.tcp_flags & FLAG_SYN, p.tcp_flags & FLAG_ACK
        if syn and not ack:
            # Karn's rule: after a repeated SYN we can't tell which one was answered
            self._syn_ts = p.ts if self.syn == 1 else None
        elif ack and not syn and self._syn_ts is not None:
            self.handshake_rtt = max(0.0, p.ts - self._syn_ts)
            self._syn_ts = None
        # A data segment whose sequence number was already sent is a retransmission.
        # seq 0/None means "not recorded" (flow exporters, synthetic packets).
        if p.tcp_seq and p.length > 0:
            sent = self._seq_seen.get(p.tcp_seq)
            if sent is None:
                if len(self._seq_seen) >= MAX_SEQ_TRACK:
                    self._seq_seen.pop(next(iter(self._seq_seen)))
                self._seq_seen[p.tcp_seq] = p.ts
            else:
                self.retransmits += 1
                if p.ts > sent and len(self.retransmit_gaps) < MAX_SEQ_TRACK:
                    self.retransmit_gaps.append(p.ts - sent)


@dataclass
class Alert:
    """Labelled, scored, evidence-bearing intelligence — the pipeline's output."""
    ts: float
    detector: str
    threat: str                 # canonical threat class
    severity: str               # 'info' | 'low' | 'medium' | 'high' | 'critical'
    confidence: float           # calibrated [0,1]
    flow_key: str
    title: str
    evidence: dict = field(default_factory=dict)     # human + machine readable
    contributions: dict = field(default_factory=dict)  # feature -> attribution (explainability)
    bundle: Optional[object] = field(default=None, repr=False, compare=False)  # sealed EvidenceBundle

    def to_record(self) -> dict:
        return {
            "ts": round(self.ts, 6),
            "detector": self.detector,
            "threat": self.threat,
            "severity": self.severity,
            "confidence": round(self.confidence, 4),
            "flow_key": self.flow_key,
            "title": self.title,
            "evidence": self.evidence,
            "contributions": self.contributions,
        }


def shannon_entropy(s: str) -> float:
    """Shannon entropy (bits/char) of a string — reused by DGA/DNS detectors."""
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())
