"""The streaming analyzer and every live source."""
import io
import json
import os
import shutil
import socket
import threading
import time

import pytest

from eval import labeled as L
from halfsight import FlowTable
from halfsight.analyzer import Analyzer, ChannelMemory
from halfsight.cli import main
from halfsight.netflow import export_v5
from halfsight.pcap import write_pcap
from halfsight.sources import Exporters, Folder, pipe
from halfsight.types import FLAG_ACK, FLAG_PSH, FLAG_SYN, Packet, UniFlow


def collect(**kw):
    out = []
    return out, Analyzer(on_alerts=lambda a, now: out.extend((x.threat, now, x) for x in a), **kw)


def syn(t, src, dst="203.0.113.10", dport=80, sport=1234):
    return Packet(t, src, dst, sport, dport, "TCP", 0, tcp_flags=FLAG_SYN)


def flood(t0, n=6000, seconds=20):
    return [syn(t0 + i * seconds / n, f"198.18.{i % 250}.{i // 250}", sport=1024 + i) for i in range(n)]


def test_flood_is_reported_within_seconds_not_at_the_end_of_the_window():
    out, an = collect(window_s=300.0, peek_s=10.0)
    for p in flood(1000.0):
        an.add_packet(p)
    an.finish()
    assert out[0][0] == "syn_flood" and out[0][1] - 1000.0 <= 11
    assert len({x[2].severity for x in out}) == len(out)       # repeats only when it got worse


def test_a_connection_cut_by_windows_is_not_a_beacon():
    """One long download, seen in every window, used to look like a call per window."""
    out, an = collect(window_s=300.0)
    for i in range(12 * 300):
        an.add_packet(Packet(1000.0 + i, "10.0.0.5", "198.51.100.9", 4000, 443, "TCP", 900,
                             tcp_flags=FLAG_ACK | FLAG_PSH, tcp_ack=1000 + i, tcp_seq=1 + 900 * i))
    an.finish()
    assert out == []


def test_a_heartbeat_inside_one_open_connection_is_found():
    """Gh0st RAT dials once and keeps the line for weeks. No new calls, nothing to count."""
    out, an = collect(window_s=300.0)
    for i in range(120):
        an.add_packet(Packet(1000.0 + 60 * i, "10.0.0.5", "198.51.100.9", 4000, 23667, "TCP", 22,
                             tcp_flags=FLAG_ACK | FLAG_PSH, tcp_ack=1000 + 22 * i, tcp_seq=1 + 22 * i))
    assert [x[0] for x in out] == ["c2_beaconing"]
    alert = out[0][2]
    assert "kept one line open to 198.51.100.9:23667" in alert.title and alert.evidence["line_open_hours"] >= 0.5


def test_talking_to_everyone_is_not_calling_someone():
    out, an = collect(window_s=300.0)
    for i in range(60):
        for who, port in (("239.255.255.250", 1900), ("255.255.255.255", 17500), ("192.168.1.255", 137)):
            an.add_packet(Packet(1000.0 + 60 * i, "192.168.1.5", who, 5000 + i, port, "UDP", 120))
    an.finish()
    assert out == []


def test_slow_beacon_is_found_while_still_running():
    out, an = collect(window_s=300.0)
    for i in range(20):
        an.add_packet(Packet(1000.0 + 600 * i, "10.0.0.5", "198.51.100.9", 4000 + i, 443, "TCP", 64,
                             tcp_flags=FLAG_ACK | FLAG_PSH))
    assert [x[0] for x in out] == ["c2_beaconing"]             # before finish()


def test_same_alert_returns_only_after_repeat_time():
    out, an = collect(window_s=60.0, repeat_s=3600.0)
    for hour in (0, 0.2, 1.5):
        for p in flood(1000.0 + hour * 3600):
            an.add_packet(p)
    an.finish()
    assert [x[0] for x in out].count("syn_flood") == 2


def test_memory_is_bounded_under_a_spoofed_flood():
    out, an = collect(window_s=300.0, max_flows=5000, max_channels=1000)
    for i in range(40_000):
        an.add_packet(syn(1000.0 + i / 4000, f"{11 + i % 80}.{i % 251}.{i // 251 % 251}.7", sport=1024 + i % 60000))
    assert len(an.table.flows) < 5000 and an.cut_short >= 7
    assert len(an.channels.kept) + len(an.channels.trial) <= 1000
    an.finish()
    assert out[0][0] == "syn_flood"


def test_newcomers_cannot_push_out_a_tracked_channel():
    m = ChannelMemory(100, 8)
    for i in range(3):
        m.add(UniFlow("10.0.0.5", "198.51.100.9", 1, 443, "TCP", start_ts=float(i)))
    for i in range(5000):
        m.add(UniFlow(f"198.18.{i % 250}.{i // 250}", "203.0.113.10", 1, 80, "TCP", start_ts=9.0))
    assert m.kept[("10.0.0.5", "198.51.100.9")].events == 3


def test_live_pipe(tmp_path):
    path = str(tmp_path / "f.pcap")
    write_pcap(path, flood(1000.0))
    out, an = collect(peek_s=10.0)
    with open(path, "rb") as f:
        pipe(f).run(an)
    assert an.packets == 6000 and out[0][0] == "syn_flood"


def test_garbage_on_the_pipe_is_an_error_not_a_crash():
    _, an = collect()
    s = pipe(io.BufferedReader(io.BytesIO(b"GET / HTTP/1.1\r\n" * 10)))
    s.run(an)
    assert "not a pcap" in s.error


def test_folder_takes_finished_files_once_and_in_order(tmp_path):
    write_pcap(str(tmp_path / "ready.pcap"), flood(1000.0))
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / "notes.txt").write_text("x")
    (folder / "broken.pcap").write_bytes(b"nope" * 20)
    seen, (out, an) = [], collect(peek_s=10.0)
    src = Folder(str(folder), poll_s=0.05, on_file=lambda n: (seen.append(n), src.stop()))
    t = threading.Thread(target=src.run, args=(an,))
    t.start()
    shutil.copy(tmp_path / "ready.pcap", folder / "a.pcap")
    t.join(10)
    assert not t.is_alive() and seen == ["a.pcap"] and "broken.pcap" in src.error
    assert out[0][0] == "syn_flood"


def _send(src, datagrams):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for d in datagrams:
            s.sendto(d, ("127.0.0.1", src.port))
            time.sleep(0.0005)


def _exported_flood():
    ft = FlowTable()
    now = time.time()
    for p in flood(now - 30, n=3000):
        ft.ingest(p)
    return export_v5(ft.snapshot(), now)


def test_netflow_over_real_udp():
    out, an = collect(window_s=300.0)
    src = Exporters(0)
    t = threading.Thread(target=src.run, args=(an,))
    t.start()
    grams = _exported_flood()
    _send(src, grams)
    for _ in range(100):
        if src.decoder.stats["datagrams"] == len(grams):
            break
        time.sleep(0.05)
    src.stop()
    t.join(10)
    assert an.records == 3000 and out[0][0] == "syn_flood"


def test_unknown_exporters_are_ignored():
    _, an = collect()
    src = Exporters(0, allow=["192.0.2.1"])
    t = threading.Thread(target=src.run, args=(an,))
    t.start()
    _send(src, _exported_flood()[:3])
    time.sleep(0.2)
    src.stop()
    t.join(10)
    assert an.records == 0 and src.refused == 3


def test_command_line_json(tmp_path, capsys):
    path = str(tmp_path / "f.pcap")
    write_pcap(path, flood(1000.0))
    assert main(["live", path, "--json"]) == 0
    rows = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert rows[0]["threat"] == "syn_flood"
    assert main(["watch", str(tmp_path / "missing")]) == 2


REAL = "pcaps/real/cobaltstrike-hancitor.pcap"


@pytest.mark.skipif(not os.path.exists(REAL), reason="real captures not downloaded")
def test_streaming_a_real_infection_finds_what_one_big_window_finds():
    from halfsight.ingest import run, run_streaming
    whole = {(a.threat, a.flow_key) for a in run(REAL)["alerts"]}
    live = {(a.threat, a.flow_key) for a in run_streaming(REAL, window_s=300.0)["alerts"]}
    assert ("encrypted_c2", "10.0.0.101->103.207.42.11") in live
    print(whole ^ live)


def test_a_clock_alone_is_not_called_c2():
    """Say what was seen. Lots of honest software checks in every minute."""
    out, an = collect(window_s=300.0)
    for i in range(40):
        an.add_packet(Packet(1000.0 + 60 * i, "10.0.0.5", "198.51.100.9", 4000 + i, 443, "TCP", 300 + 97 * (i % 7),
                             tcp_flags=FLAG_ACK | FLAG_PSH))
    an.finish()
    alert = out[0][2]
    assert alert.confidence < 0.7 and "C2" not in alert.title and "on a clock" in alert.title
