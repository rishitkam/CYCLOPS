"""Evidence, passive RTT and streaming: things that used to look fine and weren't."""
import hashlib
import struct

from halfsight import FlowTable, Pipeline
from halfsight.evidence.ledger import EvidenceBundle, EvidenceLedger
from halfsight.halfflow import HalfFlowReconstructor
from halfsight.ingest import run_streaming
from halfsight.pcap import read_pcap, write_pcap
from halfsight.types import FLAG_ACK, FLAG_PSH, FLAG_SYN, Packet, UniFlow
from eval import labeled as L


def _tcp(ts, flags, seq=None, length=0):
    return Packet(ts, "10.0.0.1", "1.2.3.4", 5555, 443, "TCP", length, tcp_flags=flags, tcp_seq=seq)


def _flow(*pkts):
    f = UniFlow("10.0.0.1", "1.2.3.4", 5555, 443, "TCP")
    for p in pkts:
        f.update(p)
    return f


def _spy_bundles(pipe):
    """Record every evidence bundle the pipeline seals."""
    sealed, add = [], pipe.ledger.add
    pipe.ledger.add = lambda b, ts: (sealed.append(b), add(b, ts))[1]
    return sealed


# ---- PULSE: RTT from one direction ----------------------------------------
def test_rtt_from_own_syn_to_ack_gap():
    f = _flow(_tcp(10.0, FLAG_SYN, 99), _tcp(10.042, FLAG_ACK, 100))
    assert HalfFlowReconstructor().passive_rtt(f) == 42.0


def test_rtt_ambiguous_after_repeated_syn():
    f = _flow(_tcp(10.0, FLAG_SYN, 99), _tcp(11.0, FLAG_SYN, 99), _tcp(11.04, FLAG_ACK, 100))
    assert f.handshake_rtt is None                      # Karn's rule


def test_retransmits_are_counted_and_timed():
    d = FLAG_ACK | FLAG_PSH
    f = _flow(_tcp(1.0, d, 100, 50), _tcp(1.1, d, 150, 50), _tcp(1.3, d, 100, 50))
    assert f.retransmits == 1
    assert HalfFlowReconstructor().passive_rtt(f) == 300.0


def test_missing_sequence_numbers_are_not_retransmits():
    d = FLAG_ACK | FLAG_PSH
    assert _flow(*[_tcp(k, d, 0, 50) for k in range(5)]).retransmits == 0


def test_flow_times_survive_reordered_packets():
    f = _flow(_tcp(5.0, FLAG_ACK), _tcp(9.0, FLAG_ACK), _tcp(4.0, FLAG_ACK))
    assert (f.start_ts, f.last_ts) == (4.0, 9.0)


# ---- WIRESEAL: evidence must be about the real packets ---------------------
def _raw_ip_hashes(path):
    """Recompute packet hashes straight from the file, without the engine."""
    out, data, i = set(), open(path, "rb").read(), 24
    while i < len(data):
        incl = struct.unpack("<I", data[i + 8:i + 12])[0]
        out.add(hashlib.sha256(data[i + 16 + 14:i + 16 + incl]).hexdigest())
        i += 16 + incl
    return out


def test_sealed_hashes_can_be_recomputed_from_the_pcap(tmp_path):
    path = str(tmp_path / "flood.pcap")
    write_pcap(path, L.syn_flood(0.0, "203.0.113.10", 2)[0])
    ft = FlowTable()
    for p in read_pcap(path, backend="pure"):
        ft.ingest(p)
    pipe = Pipeline()
    sealed = _spy_bundles(pipe)
    assert pipe.run_window(ft.snapshot(), now=100.0)
    for b in sealed:
        assert b.flow_record["hash_source"] == "raw-capture"
        assert b.packet_hashes and set(b.packet_hashes) <= _raw_ip_hashes(path)


def test_evidence_says_so_when_there_are_no_raw_bytes():
    ft = FlowTable()
    for p in L.syn_flood(0.0, "203.0.113.10", 2)[0]:
        ft.ingest(p)
    pipe = Pipeline()
    sealed = _spy_bundles(pipe)
    pipe.run_window(ft.snapshot(), now=100.0)
    assert sealed and all(b.flow_record["hash_source"] == "observed-fields" for b in sealed)


def test_proof_cannot_bring_its_own_root():
    led = EvidenceLedger("s", b"k")
    led.add(EvidenceBundle({"id": 1}, {}, [], {}, "m", "1"), 1.0)
    led.seal(1.0)
    assert led.verify_bundle_proof(led.bundle_proof(1, 0))
    fake = "ab" * 32
    assert not led.verify_bundle_proof(
        {"block_index": 1, "bundle_index": 0, "bundle_digest": fake, "merkle_root": fake, "proof": []})


# ---- streaming ingest ------------------------------------------------------
def _checkins(dst, dport, proto, period, n):
    return [Packet(1000.0 + i * period, "10.0.0.7", dst, 40000 + i, dport, proto, 48,
                   tcp_flags=(FLAG_ACK | FLAG_PSH) if proto == "TCP" else 0) for i in range(n)]


def test_streaming_does_not_call_ntp_a_c2(tmp_path):
    path = str(tmp_path / "ntp.pcap")
    write_pcap(path, _checkins("192.0.2.123", 123, "UDP", 64.0, 40))
    assert run_streaming(path, window_s=300.0)["alerts"] == []


def test_streaming_seals_beacons_found_across_windows(tmp_path):
    path = str(tmp_path / "slow.pcap")
    write_pcap(path, _checkins("198.51.100.9", 443, "TCP", 300.0, 20))
    r = run_streaming(path, window_s=600.0)
    assert [a.threat for a in r["alerts"]] == ["c2_beaconing"]
    assert abs(r["alerts"][0].evidence["period_s"] - 300.0) < 3.0
    assert r["ledger"]["blocks"] == 2 and r["ledger"]["chain_intact"]   # genesis + evidence


def test_streaming_keeps_feeding_known_channels_when_table_is_full(tmp_path):
    path = str(tmp_path / "full.pcap")
    write_pcap(path, _checkins("198.51.100.9", 443, "TCP", 300.0, 20))
    r = run_streaming(path, window_s=600.0, max_channels=1)
    assert [a.threat for a in r["alerts"]] == ["c2_beaconing"]


# ---- domains ---------------------------------------------------------------
def test_dga_under_indian_suffix_is_not_hidden_by_its_neighbours():
    names = [f"ministry{i}.gov.in" for i in range(15)] + ["xk4mz9qp2vw7bnrt.co.in"]
    ft = FlowTable()
    for i, q in enumerate(names):
        ft.ingest(Packet(float(i), "10.0.0.5", "10.0.0.53", 50000 + i, 53, "UDP", 60,
                         dns_qname=q, dns_qtype="A"))
    alerts = Pipeline().run_window(ft.snapshot(), now=100.0)
    assert ["xk4mz9qp2vw7bnrt" in a.title for a in alerts] == [True]


# ---- detectors must not trip over each other -------------------------------
def _threats(pkts):
    ft = FlowTable()
    for p in pkts:
        ft.ingest(p)
    return sorted({a.threat for a in Pipeline().run_window(ft.snapshot(), now=100.0)})


def test_fast_port_scan_is_not_also_a_syn_flood():
    scan = [Packet(10 + i * 0.002, "198.51.100.7", "10.0.0.20", 50000 + i, 1 + i, "TCP", 0,
                   tcp_flags=FLAG_SYN) for i in range(1000)]
    assert _threats(scan) == ["port_scan"]


def test_syn_flood_still_fires_while_someone_scans():
    scan = [Packet(1 + i * 0.05, "198.51.100.7", "203.0.113.10", 50000 + i, 1 + i, "TCP", 0,
                   tcp_flags=FLAG_SYN) for i in range(100)]
    assert _threats(scan + L.syn_flood(0.0, "203.0.113.10", 2)[0]) == ["port_scan", "syn_flood"]
