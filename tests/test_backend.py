"""The API end to end: upload a capture, read alerts, and try to cook the books."""
import importlib
import json
import sys
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from eval import labeled as L  # noqa: E402
from halfsight.pcap import write_pcap  # noqa: E402


def boot():
    """Start the app from scratch, the way a restart would."""
    for name in [m for m in sys.modules if m.startswith("backend.app")]:
        del sys.modules[name]
    return importlib.import_module("backend.app.main")


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("CYCLOPS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    return tmp_path


def upload(client, path, name="lab.pcap"):
    with open(path, "rb") as f:
        r = client.post("/api/pcap/upload", files={"file": (name, f)})
    assert r.status_code == 202, r.text
    job = r.json()["job_id"]
    for _ in range(200):
        j = client.get(f"/api/jobs/{job}").json()
        if j["status"] in ("completed", "failed"):
            assert j["status"] == "completed", j
            return j
        time.sleep(0.05)
    raise AssertionError("job never finished")


def flood(tmp_path):
    path = tmp_path / "flood.pcap"
    write_pcap(str(path), L.syn_flood(0.0, "203.0.113.10", 2)[0])
    return path


def first_alert(client):
    return client.get("/api/alerts").json()["items"][0]


def test_evidence_survives_a_restart(state):
    app = boot()
    with TestClient(app.app) as c:
        upload(c, flood(state))
        ev = first_alert(c)["evidence_id"]
        before = c.get(f"/api/evidence/{ev}/verify").json()
        head = c.get("/api/status").json()["ledger"]["head"]
        assert before["verified"], before
    app = boot()
    with TestClient(app.app) as c:
        assert c.get(f"/api/evidence/{ev}/verify").json()["verified"]
        led = c.get("/api/status").json()["ledger"]
        assert led["head"] == head and led["blocks"] == 2 and led["chain_intact"]
        assert c.get(f"/api/ledger/check?head={head}").json()["known"]
        assert not c.get(f"/api/ledger/check?head={'0' * 64}").json()["known"]


def edit(app, table, where, change):
    with app.service._storage.engine.begin() as db:
        key, payload = db.execute(text(f"select rowid, payload from {table} where {where}")).first()
        payload = json.loads(payload)
        change(payload)
        db.execute(text(f"update {table} set payload=:p where rowid=:k"),
                   {"p": json.dumps(payload), "k": key})


@pytest.mark.parametrize("table,where,change,problem", [
    ("detection_records", "kind='alerts'", lambda p: p.update(severity="low", title="nothing here"),
     "alert_matches"),
    ("evidence_bundles", "1=1", lambda p: p["alert"].update(severity="low"), "contents_match"),
    ("evidence_blocks", "block_index=1", lambda p: p.update(ts=1.0), "signature"),
])
def test_editing_the_database_is_caught(state, table, where, change, problem):
    app = boot()
    with TestClient(app.app) as c:
        upload(c, flood(state))
        ev = first_alert(c)["evidence_id"]
        edit(app, table, where, change)
        r = c.get(f"/api/evidence/{ev}/verify").json()
        assert not r["verified"] and r["checks"][problem] is False and r["problems"]
        assert c.get("/api/ledger/headers").json()["audit"]["altered"]      # the phone hears of it too


def test_the_whole_record_is_read_again(state, monkeypatch):
    app = boot()
    monkeypatch.setattr(sys.modules["backend.app.evidence"], "AUDIT_EVERY_S", -1.0)
    with TestClient(app.app) as c:
        audit = lambda: c.get("/api/ledger/headers").json()["audit"]
        assert audit()["altered"] == 0
        upload(c, flood(state))
        fine = audit()
        assert fine["altered"] == 0 and fine["records"] == c.get("/api/status").json()["ledger"]["sealed_bundles"] > 0
        with app.service._storage.engine.begin() as db:
            db.execute(text("insert into detection_records select kind, 'ALT-9-9', replace(payload, 'EV-1-0', 'EV-9-9') "
                            "from detection_records where kind='alerts' limit 1"))
        assert audit()["first"] == "EV-9-9"                                 # an alert nobody sealed
        with app.service._storage.engine.begin() as db:
            db.execute(text("delete from evidence_bundles"))
        assert audit()["altered"] >= fine["records"]


def test_deleting_the_evidence_is_caught(state):
    app = boot()
    with TestClient(app.app) as c:
        upload(c, flood(state))
        ev = first_alert(c)["evidence_id"]
        with app.service._storage.engine.begin() as db:
            db.execute(text("delete from evidence_bundles"))
        assert c.get(f"/api/evidence/{ev}/verify").json()["verified"] is False
        assert c.get("/api/evidence/EV-99-0/verify").status_code == 404


def test_proof_can_be_checked_with_nothing_but_sha256(state):
    """What a judge's phone does: hash the text, walk the path, compare the header."""
    import hashlib
    h = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    app = boot()
    with TestClient(app.app) as c:
        upload(c, flood(state))
        p = c.get(f"/api/evidence/{first_alert(c)['evidence_id']}/proof").json()
        node = h(b"\x00" + bytes.fromhex(h(p["payload"].encode())))
        for sib, side in p["proof"]:
            pair = node + sib if side == "R" else sib + node
            node = h(b"\x01" + bytes.fromhex(pair))
        headers = c.get("/api/ledger/headers").json()["headers"]
        mine = json.loads(headers[p["block_index"]]["text"])
        assert node == mine["merkle_root"]
        for prev, cur in zip(headers, headers[1:]):
            assert json.loads(cur["text"])["prev_hash"] == h(prev["text"].encode())
        assert h(headers[-1]["text"].encode()) == c.get("/api/status").json()["ledger"]["head"]


def test_console_never_builds_markup_from_strings(state):
    """Domains in a capture are attacker-written. The console only ever sets text, and
    the browser must refuse inline script anyway."""
    import re
    from pathlib import Path
    front = Path(__file__).resolve().parents[1] / "frontend"
    code = "\n".join(p.read_text() for p in front.glob("*.js"))
    assert "document.createElement(tag)" in code
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|eval\(|Function\(", code)
    app = boot()
    with TestClient(app.app) as c:
        for page in ("/", "/proof.html"):
            r = c.get(page)
            assert "script-src 'self'" in r.headers["content-security-policy"]
            assert "<script>" not in r.text and "<style" not in r.text and "style=" not in r.text


def test_alerts_pile_up_across_uploads_and_restarts(state):
    app = boot()
    with TestClient(app.app) as c:
        upload(c, flood(state), "monday.pcap")
        upload(c, flood(state), "tuesday.pcap")
    app = boot()
    with TestClient(app.app) as c:
        items = c.get("/api/alerts").json()["items"]
        assert [a["capture"] for a in items] == ["tuesday.pcap", "monday.pcap"]
        assert all(c.get(f"/api/evidence/{a['evidence_id']}/verify").json()["verified"] for a in items)
        incidents = c.get("/api/incidents").json()["items"]
        assert len({i["incident_id"] for i in incidents}) == 2
        assert {i["host"] for i in incidents} == {"203.0.113.10"}


def test_detector_status_reports_work_done_not_green_lights(state):
    app = boot()
    with TestClient(app.app) as c:
        before = {d["name"]: d for d in c.get("/api/status").json()["detectors"]}
        assert all(d["windows_checked"] == d["alerts"] == 0 for d in before.values())
        upload(c, flood(state))
        s = c.get("/api/status").json()
        after = {d["name"]: d for d in s["detectors"]}
        assert after["FLOODLIGHT"]["alerts"] == 1 and after["SPECTER"]["windows_checked"] == 1
        reply = next(q for q in s["coverage"] if q["id"] == "reply")
        assert reply["flows"] == s["stats"]["flows"] > 0


def test_live_source_reaches_the_console_sealed(state):
    from halfsight import sources
    app = boot()
    with TestClient(app.app) as c, c.websocket_connect("/api/live") as ws:
        assert ws.receive_json()["type"] == "ready"
        app.service.start_live(sources.replay(str(flood(state)), speed=50), peek_s=1.0)
        with pytest.raises(RuntimeError):
            app.service.start_live(sources.replay(str(flood(state)), speed=50))
        event = ws.receive_json()
        assert event["type"] == "alerts_updated" and "203.0.113.10" in event["top"]
        app.service._live_thread.join(20)
        s = c.get("/api/status").json()
        assert s["live"]["running"] is False and s["live"]["error"] is None
        assert s["stats"]["packets"] == s["live"]["packets"] > 0
        assert c.get(f"/api/evidence/{first_alert(c)['evidence_id']}/verify").json()["verified"]


def test_a_dead_sensor_does_not_look_like_a_quiet_network(state):
    from halfsight.sources import Source

    class Broken(Source):
        name = "broken"

        def _run(self, analyzer):
            raise OSError("cable fell out")

    app = boot()
    app.service.start_live(Broken())
    app.service._live_thread.join(5)
    live = app.service.status()["live"]
    assert not live["running"] and "cable fell out" in live["error"]


def two_way(tmp_path):
    """Three downloads, both directions, with a delayed-ACK client."""
    from halfsight.types import FLAG_ACK, FLAG_PSH, FLAG_SYN, Packet
    out = []
    for c, size in enumerate((50_000, 7_300, 900)):
        t, me, you = 100.0 + c, ("10.0.0.5", "198.51.100.9", 4000 + c, 443), ("198.51.100.9", "10.0.0.5", 443, 4000 + c)
        out += [Packet(t, *me, "TCP", 0, tcp_flags=FLAG_SYN, tcp_seq=10),
                Packet(t + .02, *you, "TCP", 0, tcp_flags=FLAG_SYN | FLAG_ACK, tcp_seq=500, tcp_ack=11),
                Packet(t + .0201, *me, "TCP", 0, tcp_flags=FLAG_ACK, tcp_seq=11, tcp_ack=501),
                Packet(t + .021, *me, "TCP", 300, tcp_flags=FLAG_ACK | FLAG_PSH, tcp_seq=11, tcp_ack=501)]
        sent = 0
        while sent < size:
            n = min(1400, size - sent)
            out.append(Packet(t + .05 + sent / 1e6, *you, "TCP", n, tcp_flags=FLAG_ACK, tcp_seq=501 + sent, tcp_ack=311))
            sent += n
            out.append(Packet(t + .0501 + sent / 1e6, *me, "TCP", 0, tcp_flags=FLAG_ACK, tcp_seq=311, tcp_ack=501 + sent))
    path = tmp_path / "both.pcap"
    write_pcap(str(path), sorted(out, key=lambda p: p.ts))
    return path


def test_cover_one_eye_commits_before_it_reveals(state):
    app = boot()
    with TestClient(app.app) as c:
        with open(two_way(state), "rb") as f:
            r = c.post("/api/eye", files={"file": ("both.pcap", f)}, data={"keep": "caller"})
        assert r.status_code == 200, r.text
        r = r.json()
        assert [x["rebuilt"] for x in r["connections"]] == [50_000, 7_300, 900]
        assert not any("real" in key for x in r["connections"] for key in x)       # no peeking
        sealed = c.get(f"/api/evidence/{r['evidence_id']}/proof").json()
        assert [x[-1] for x in json.loads(sealed["payload"])["alert"]["connections"]] == [50_000, 7_300, 900]
        t = c.get(f"/api/eye/{r['id']}/truth").json()
        assert t["inside_range"] == 3 and all(low <= high for low, high in (r["range"] for r in t["connections"]))
        assert t["exact"] == 3 and t["real_bytes"] == t["rebuilt_bytes"] == 58_200
        assert abs(t["connections"][0]["rtt_ms"] - 20.1) < 0.2 and abs(t["connections"][0]["real_rtt_ms"] - 20) < 0.2


def test_samples_cannot_be_used_to_read_other_files(state):
    app = boot()
    with TestClient(app.app) as c:
        for name in ("../../README.md", "/etc/passwd", "nope.pcap"):
            assert c.post("/api/eye", data={"sample": name}).status_code == 404
        assert c.post("/api/samples/..%2F..%2FREADME.md/analyze").status_code in (404, 405)
        assert c.get("/api/eye/unknown/truth").status_code == 404


def test_a_connection_longer_than_one_window_is_one_flow(state):
    """Found with a real dnscat2 capture: the second window's copy failed the whole job."""
    from halfsight.types import Packet
    path = state / "long.pcap"
    write_pcap(str(path), [Packet(1000.0 + 10 * i, "10.0.0.5", "192.0.2.9", 5000, 5001, "UDP", 100) for i in range(500)])
    app = boot()
    with TestClient(app.app) as c:
        upload(c, path)
        flows = c.get("/api/flows").json()["items"]
        assert [(f["packets"], f["bytes"]) for f in flows] == [(500, 50_000)]


def test_the_ranking_reaches_the_console_and_raises_nothing(state):
    from halfsight.types import FLAG_SYN, Packet
    packets = [Packet(1000.0 + i / 2 + h / 100, f"10.0.0.{h}", f"198.51.100.{(i * h) % 200 + 1}", 2000 + i, 25 if h == 9 else 443,
                      "TCP", 0, tcp_flags=FLAG_SYN) for i in range(40) for h in range(1, 10)]
    write_pcap(str(state / "lan.pcap"), sorted(packets, key=lambda p: p.ts))
    app = boot()
    with TestClient(app.app) as c:
        assert c.get("/api/status").json()["triage"]["judged"] == 0
        upload(c, state / "lan.pcap")
        t = c.get("/api/status").json()["triage"]
        assert c.get("/api/alerts").status_code == 200
    with TestClient(boot().app) as c:                               # a restart does not blank the console
        after = c.get("/api/status").json()
        assert after["triage"] == t and after["stats"]["source"] == "lab.pcap"
    assert t["judged"] == 9 and [m["place"] for m in t["machines"]] == list(range(1, 10))
    assert not any(a["detector"] == "triage" for a in app.service.snapshot()["alerts"])


def test_results_page_shows_only_measured_numbers(state, monkeypatch):
    monkeypatch.setenv("CYCLOPS_RESULTS", str(state / "nowhere"))
    with TestClient(boot().app) as c:
        assert c.get("/api/results").json() == {}           # nothing measured, nothing claimed
    monkeypatch.delenv("CYCLOPS_RESULTS")
    with TestClient(boot().app) as c:
        d = c.get("/api/results").json()
        assert c.get("/results.js").headers["cache-control"] == "no-cache"
    sealed = d["families"]["sealed"]
    assert sealed["raised_loudly"] <= sealed["noticed_at_all"] <= sealed["families"]
    assert all(x["together"] <= 1 for x in d["ranking"]["days"]) and d["ranking"]["average"] and d["price"] and d["names"]["browsing"]


def test_marking_something_expected_is_itself_evidence(state):
    app = boot()
    with TestClient(app.app) as c:
        upload(c, flood(state))
        a, blocks = first_alert(c), c.get("/api/status").json()["ledger"]["blocks"]
        assert c.post(f"/api/alerts/{a['id']}/expect", json={"reason": ""}).status_code == 422
        rule = c.post(f"/api/alerts/{a['id']}/expect", json={"reason": "load test, ask Meera"}).json()
        assert first_alert(c)["expected"]["reason"] == "load test, ask Meera"
        assert c.get("/api/status").json()["ledger"]["blocks"] == blocks + 1
        assert c.get(f"/api/evidence/{a['evidence_id']}/verify").json()["verified"]         # the alert itself is as it was
        assert "load test" in c.get(f"/api/evidence/{rule['evidence_id']}/proof").json()["payload"]
    with TestClient(boot().app) as c:                                                       # and it survives a restart
        assert first_alert(c)["expected"]["rule"] == rule["id"]
        c.post(f"/api/rules/{rule['id']}/drop", json={"reason": "test is over"})
        assert "expected" not in first_alert(c) and c.get("/api/rules").json()["rules"] == []


def test_expected_never_hides_something_worse(state):
    app = boot()
    with TestClient(app.app):
        ex = app.service.expected
        quiet = {"id": "ALT-1-0", "threat": "c2_beaconing", "flow_key": "10.0.0.5->198.51.100.9", "severity": "low"}
        ex.expect(quiet, "our monitoring")
        assert ex.covers(quiet) and ex.covers({**quiet, "severity": "info"})
        assert not ex.covers({**quiet, "severity": "critical"})
        assert not ex.covers({**quiet, "flow_key": "10.0.0.6->198.51.100.9"})
        assert not ex.covers({**quiet, "threat": "port_scan"})


def test_the_password_locks_everything_but_the_proof(state, monkeypatch):
    from starlette.websockets import WebSocketDisconnect
    monkeypatch.setenv("CYCLOPS_PASSWORD", "test-only")
    with TestClient(boot().app) as c:
        assert [c.get(u).status_code for u in ("/", "/api/status", "/api/alerts", "/app.js")] == [401] * 4
        assert c.get("/api/status", auth=("me", "wrong")).status_code == 401
        assert c.get("/api/status", headers={"Authorization": "Basic %%%"}).status_code == 401
        assert c.get("/api/status", auth=("anyone", "test-only")).status_code == 200
        assert c.get("/proof.html").status_code == 200 and c.get("/api/ledger/headers").status_code == 200
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/api/live") as ws:
                ws.receive_json()
