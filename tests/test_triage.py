"""The host model: numpy only, same answers as scikit-learn, and it never raises an alarm."""
from pathlib import Path

import numpy as np
import pytest

from halfsight.forest import BLANK, Forest
from halfsight.home import HomeNet
from halfsight.hostfeatures import GHOST, PLAIN
from halfsight.triage import MODEL, SAYS, Triage
from halfsight.types import UniFlow


def toy(n=600, k=6):
    rng = np.random.default_rng(1)
    x = rng.normal(size=(n, k))
    x[rng.random(x.shape) < 0.1] = np.nan
    return x, np.nan_to_num(x[:, 0]) + np.nan_to_num(x[:, 3]) ** 2 > 0.8


def test_our_forest_votes_exactly_like_scikit_learn(tmp_path):
    ExtraTrees = pytest.importorskip("sklearn.ensemble").ExtraTreesClassifier
    x, y = toy()
    filled = np.where(np.isfinite(x), x, BLANK)
    m = ExtraTrees(25, min_samples_leaf=3, random_state=1).fit(filled, y)
    names = [f"f{i}" for i in range(6)]
    Forest.from_sklearn(m, names, middle=np.zeros(6)).save(tmp_path / "m.npz")
    ours = Forest.load(tmp_path / "m.npz")
    assert np.abs(ours.predict(x) - m.predict_proba(filled)[:, 1]).max() < 1e-6
    # an explanation adds up to the verdict it explains
    base = ours.value[ours.root].mean()
    assert base + sum(ours.explain(x[7]).values()) == pytest.approx(ours.predict(x[7:8])[0], abs=1e-6)


def test_the_shipped_model_holds_no_code():
    """A pickle runs whatever is inside it when it is opened. Ours has to open without one."""
    with np.load(MODEL, allow_pickle=False) as d:
        assert all(d[k].dtype != object for k in d.files)
    assert Forest.load(MODEL).names == PLAIN + GHOST and set(SAYS) == set(PLAIN + GHOST)


def web(ip, n, t0=0.0):
    """An ordinary afternoon: a few sites, real replies, uneven pauses."""
    rng, out, t = np.random.default_rng(int(ip.rsplit(".", 1)[1])), [], t0
    for i in range(n):
        t += rng.exponential(300 / n)
        out.append(UniFlow(ip, f"198.51.100.{rng.integers(1, 9)}", 40000 + i, 443, "TCP", t, t + 4, 20, data_packets=8,
                           bytes=int(rng.integers(600, 9000)), syn=1, ack=19, fin=1, ack_progress=int(rng.integers(5000, 400000)), ack_samples=19))
    return out


def knocking(ip, n, t0=0.0):
    """Hundreds of strangers' mail servers, almost none of which answer."""
    return [UniFlow(ip, f"203.0.{i % 200}.{i % 250 + 1}", 1025 + i, 25, "TCP", t0 + i * 300 / n, t0 + i * 300 / n + 3, 2, syn=2)
            for i in range(n)]


def test_the_machine_that_acts_infected_is_first_in_the_list():
    t = Triage(HomeNet(["10.0.0.0/8"]))
    for w in range(3):
        t.add_window(sum((web(f"10.0.0.{i}", 30, w * 300) for i in range(1, 20)), []) + knocking("10.0.0.66", 200, w * 300), w * 300 + 300)
    first = t.top(3)[0]
    assert (first["host"], first["place"], first["of"], first["windows"]) == ("10.0.0.66", 1, 20, 3)
    assert first["unanswered"] == 200 and first["why"] and all(isinstance(r, str) for r in first["why"])


def test_a_flooding_machine_is_not_hidden_behind_machines_with_dead_links():
    """Everybody has a few calls that go nowhere. That alone must not decide the order."""
    calm = [f for i in range(1, 20) for f in web(f"10.0.0.{i}", 30) + knocking(f"10.0.0.{i}", 2 + i % 3)]
    pings = [UniFlow("10.0.0.66", "203.0.113.80", 0, 0, "ICMP", i * 0.5, i * 0.5 + 0.4, 500, data_packets=500, bytes=500_000)
             for i in range(400)]
    t = Triage(HomeNet(["10.0.0.0/8"]))
    t.add_window(calm + pings, 300)
    where = {m["host"]: m["place"] for m in t.top(20)}
    assert where["10.0.0.66"] <= 10 and t.top(20)[-1]["place"] == 20


def test_quiet_machines_are_counted_as_unjudged_not_as_clean():
    t = Triage(HomeNet(["10.0.0.0/8"]))
    t.add_window(web("10.0.0.3", 3), 300)
    assert t.top() == [] and t.too_quiet == 1


def test_strangers_are_not_ranked():
    t = Triage(HomeNet(["10.0.0.0/8"]))
    t.add_window(knocking("203.0.113.9", 50), 300)
    assert t.top() == [] and t.too_quiet == 0


def test_memory_is_bounded():
    t = Triage(HomeNet(["10.0.0.0/8"]), max_hosts=5)
    t.add_window(sum((web(f"10.0.0.{i}", 8) for i in range(1, 12)), []), 300)
    assert len(t.hosts) == 5


def test_flow_records_are_not_ranked():
    """The model learned from packets. Judging records with it would be guessing."""
    t = Triage(HomeNet(["10.0.0.0/8"]))
    flows = knocking("10.0.0.66", 200)
    for f in flows:
        f.from_record = True
    t.add_window(flows, 300)
    assert t.report()["judged"] == 0


def test_home_can_be_set_on_the_command_line(capsys, monkeypatch):
    from halfsight import cli
    monkeypatch.setenv("CYCLOPS_HOME", "")
    assert cli.main(["replay", "nothing.pcap", "--home", "10.0.0.0/99"]) == 2
    assert "10.0.0.0/99" in capsys.readouterr().err


def test_one_infected_machine_in_a_real_campus():
    """15 real minutes of a university. The model never saw this day or this malware."""
    from halfsight.ingest import run
    r = run(str(Path(__file__).parents[1] / "pcaps/real/campus-one-infected.pcap"))
    loud = [a.title for a in r["alerts"] if a.severity in ("high", "critical")]
    assert len(loud) == 1 and loud[0].startswith("10.32.87.98 tried 236 machines")
    assert r["triage"]["machines"][0]["host"] == "10.32.87.98" and r["triage"]["judged"] > 80
