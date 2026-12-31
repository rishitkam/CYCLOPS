"""The blind-spot meter must add up, and must admit what it cannot see."""
import os

import pytest

from halfsight import FlowTable
from halfsight.coverage import Coverage
from halfsight.types import FLAG_ACK, FLAG_PSH, FLAG_SYN, Packet


def report(pkts):
    ft = FlowTable()
    for p in pkts:
        ft.ingest(p)
    c = Coverage()
    c.add(ft.snapshot())
    return {r["id"]: r for r in c.report()}


def tcp(t, flags, ack=0, size=0, dst="198.51.100.9", dport=443):
    return Packet(t, "10.0.0.5", dst, 4000, dport, "TCP", size, tcp_flags=flags, tcp_ack=ack, tcp_seq=5)


def test_every_flow_is_either_answered_or_explained():
    r = report([tcp(0, FLAG_SYN), tcp(1, FLAG_ACK, 100), tcp(2, FLAG_ACK | FLAG_PSH, 9000, 50),
                Packet(3, "10.0.0.5", "1.1.1.1", 5000, 443, "UDP", 1200),
                Packet(4, "10.0.0.5", "10.0.0.1", 5001, 53, "UDP", 40, dns_qname="example.com", dns_qtype="A"),
                Packet(5, "10.0.0.5", "9.9.9.9", 5002, 853, "TCP", 300, tcp_flags=FLAG_ACK, tcp_ack=1)])
    for row in r.values():
        assert row["flows"] == row["answered_flows"] + sum(w["flows"] for w in row["why_not"])
        assert row["bytes"] == row["answered_bytes"] + sum(w["bytes"] for w in row["why_not"])
    assert r["lookup"]["answered_share"] == round(1 / 3, 4)
    assert {w["reason"] for w in r["lookup"]["why_not"]} == {"encrypted DNS (port 853)", "encrypted DNS (over HTTPS)"}
    assert "QUIC encrypts its ACK numbers" in {w["reason"] for w in r["reply"]["why_not"]}


def test_silence_counts_as_an_answer():
    assert report([tcp(0, FLAG_SYN)])["reply"]["answered_share"] == 1.0


def test_no_traffic_means_no_percentage():
    assert all(row["answered_share"] is None for row in report([]).values())


REAL = "pcaps/real/cobaltstrike-hancitor.pcap"


@pytest.mark.skipif(not os.path.exists(REAL), reason="real captures not downloaded")
def test_real_capture():
    from halfsight.pcap import read_pcap
    r = report(read_pcap(REAL))
    for row in r.values():
        print(row["question"], row["answered_share"], [(w["reason"], w["share"]) for w in row["why_not"]])
    assert r["reply"]["answered_share"] > 0.5
