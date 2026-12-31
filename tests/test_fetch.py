"""The malware archive is fetched without the malware."""
import importlib.util
import json
from dataclasses import fields
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fetch_mcfp", ROOT / "datasets" / "fetch_mcfp.py")
fetch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch)
REAL = ROOT / "pcaps" / "real" / "cobaltstrike-hancitor.pcap"


def test_only_captures_are_listed():
    listed = json.loads((ROOT / "datasets" / "mcfp.json").read_text())
    assert len(listed) > 150 and all(c["file"].endswith(".pcap") for c in listed)
    with pytest.raises(ValueError):
        fetch.fetch({"dir": "CTU-Malware-Capture-Botnet-0", "file": "evil.exe.zip"}, 1000)


@pytest.mark.skipif(not REAL.exists(), reason="real captures not here")
def test_payload_goes_and_evidence_stays(tmp_path):
    from halfsight.pcap import read_pcap
    from halfsight.types import Packet
    raw = REAL.read_bytes()
    slim = fetch.headers_only(raw)
    assert b"This program cannot be run in DOS mode" in raw
    assert b"This program cannot be run in DOS mode" not in slim and len(slim) < len(raw) / 4
    (tmp_path / "slim.pcap").write_bytes(slim)
    full, cut = list(read_pcap(str(REAL))), list(read_pcap(str(tmp_path / "slim.pcap")))
    same = [f.name for f in fields(Packet) if f.name not in ("payload", "digest", "http_partial", "hello")]
    assert len(full) == len(cut) > 10_000
    assert [n for p, q in zip(full, cut) for n in same if getattr(p, n) != getattr(q, n)] == []
    callers = [[p.hello for p in half if p.hello and p.hello.side == "client"] for half in (full, cut)]
    assert callers[0] == callers[1] and len(callers[0]) > 100


def test_a_download_cut_mid_packet_loses_only_that_packet(tmp_path):
    from halfsight.pcap import read_pcap, write_pcap
    from halfsight.types import Packet
    path = tmp_path / "a.pcap"
    write_pcap(str(path), [Packet(float(i), "10.0.0.1", "192.0.2.1", 1000, 80, "TCP", 100) for i in range(5)])
    (tmp_path / "b.pcap").write_bytes(fetch.headers_only(path.read_bytes()[:-7]))
    assert len(list(read_pcap(str(tmp_path / "b.pcap")))) == 4
