"""Train and judge the host model on CTU-13: does this machine ACT infected?

    python3 datasets/fetch_ctu13.py && python3 -m eval.ctu13_extract
    python3 datasets/fetch_mcfp.py && python3 -m eval.mcfp_extract
    python3 -m eval.train_hosts                   # judge, then write the shipped model
    python3 -m eval.train_hosts 5 7 10 11 12      # only these scenarios, nothing written

How it is kept honest:

    whole malware families are held out   the model never trained on the family it is tested on
    tested hosts are never trained on     it is one campus throughout, so a model could learn
                                          who is who instead of what infection looks like
    thresholds come from training data    picked before the test family is opened
    background is counted, not hidden     nobody labelled the campus traffic. We call it clean
                                          for training and report every alert it raises
    baselines get the same treatment      one feature alone, and an ordinary linear model
    the lab is not the disease            archive malware was caught in a lab years after the campus
                                          was recorded. `lab_check` measures how much of a good
                                          score is just "this is not the campus"
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import QuantileTransformer

from eval.ctu13_extract import DATA, FAMILY
from halfsight.forest import BLANK, Forest
from halfsight.hostfeatures import GHOST, MIN_FLOWS, PLAIN, TRUTH
from halfsight.triage import _log_odds

ROOT = Path(__file__).resolve().parents[1]
DEV = [5, 7, 10, 11, 12]        # the recipe was chosen on these. Every other scenario was scored once
RECIPE = "extra trees"
DEMO = 6                        # the shipped model never sees this day or its malware (datasets/make_campus_sample.py)
CHOSEN_ON = [4, 5, 6, 7, 8, 10, 11, 12, 13]     # the ranking rule was picked on these. 1, 2, 3 and 9 were still closed
HELP = 0.5                      # how much "nobody answers it" counts next to the model
FALSE_RATE = 0.002              # background host-windows we accept alerting on
TIERS = {"plain": PLAIN, "plain+rebuilt": PLAIN + GHOST, "plain+real": PLAIN + TRUTH}

MODELS = {
    "forest": lambda: RandomForestClassifier(300, min_samples_leaf=3, max_features="sqrt", n_jobs=-1, random_state=7),
    "extra trees": lambda: ExtraTreesClassifier(200, min_samples_leaf=3, max_leaf_nodes=256, max_features="sqrt", n_jobs=-1, random_state=7),
    "boosting": lambda: HistGradientBoostingClassifier(max_iter=150, max_leaf_nodes=15, l2_regularization=1.0, random_state=7),
    "linear": lambda: make_pipeline(QuantileTransformer(n_quantiles=200, random_state=7), LogisticRegression(C=0.3, max_iter=2000)),
}


def load_lab(d: dict) -> dict:
    """Add the malware archive: 60 families caught one machine at a time (eval/mcfp_extract.py)."""
    a = np.load(ROOT / "datasets" / "mcfp" / "features.npz", allow_pickle=False)
    n, x = len(a["t"]), a["x"].astype(np.float64)
    wide = np.full((n, d["x"].shape[1]), BLANK)
    for j, name in enumerate(a["names"]):
        wide[:, d["names"].index(name)] = np.where(np.isfinite(x[:, j]), x[:, j], BLANK)
    _, cap = np.unique(a["name"], return_inverse=True)
    more = {"s": np.zeros(n, int), "t": a["t"], "host": cap.astype(np.int64) + 1, "x": wide,
            "y": np.where(a["family"] == "normal", -1, 1), "fam": a["family"], "enough": np.ones(n, bool),
            "side": _side(cap + 1, 7), "inner": _side(cap + 1, 13)}
    return {k: np.concatenate([d[k], more[k]]) if k in more else d[k] for k in d}


def load(scenarios=None, view="out") -> dict:
    parts, names = [], None
    for path in sorted((DATA / "features").glob("S*.npz")):
        d = np.load(path, allow_pickle=False)
        s = int(d["scenario"])
        if scenarios and s not in scenarios:
            continue
        x = d[f"{view}_x"]
        names = list(d["names"])[:x.shape[1]]
        n = len(x)
        parts.append((np.full(n, s), d[f"{view}_t"], d[f"{view}_host"], d[f"{view}_y"], x))
    s, t, host, y, x = (np.concatenate(c) for c in zip(*parts))
    return {"s": s, "t": t, "host": host, "y": y, "x": np.where(np.isfinite(x), x, BLANK), "names": names,
            "fam": np.array([FAMILY[i] for i in s]), "side": _side(host, 7), "inner": _side(host, 13),
            "enough": x[:, names.index("flows")] >= MIN_FLOWS}


def _side(host: np.ndarray, bit: int) -> np.ndarray:
    """Split hosts in two for good, the same way in every scenario."""
    return ((host * 2654435761 & 0xFFFFFFFF) >> bit) % 2


def weights(d: dict, rows: np.ndarray) -> np.ndarray:
    """Every family counts the same, and so does every infected machine inside it."""
    w = np.zeros(len(d["y"]))
    bad = rows[d["y"][rows] == 1]
    clean = rows[d["y"][rows] != 1]
    fams = np.unique(d["fam"][bad])
    for f in fams:
        mine = bad[d["fam"][bad] == f]
        who = d["host"][mine] * 100 + d["s"][mine]
        for one in np.unique(who):
            w[mine[who == one]] = 1 / (len(fams) * len(np.unique(who)) * (who == one).sum())
    w[clean] = 1 / len(clean)
    return w[rows] * len(rows) / 2


def fit(d, rows, cols, model="forest"):
    m = MODELS[model]()
    key = {"sample_weight": weights(d, rows)}
    if model == "linear":
        key = {"logisticregression__sample_weight": key["sample_weight"]}
    return m.fit(d["x"][np.ix_(rows, cols)], d["y"][rows] == 1, **key)


def score(m, d, rows, cols):
    return m.predict_proba(d["x"][np.ix_(rows, cols)])[:, 1] if len(rows) else np.empty(0)


def threshold(d, train, cols, model) -> float:
    """The score that background hosts the model has not met cross only FALSE_RATE of the time."""
    got = []
    for side in (0, 1):
        clean = d["y"] != 1
        a = train[~clean[train] | (d["inner"][train] == side)]
        b = train[clean[train] & (d["inner"][train] != side)]
        got.append(score(fit(d, a, cols, model), d, b, cols))
    return float(np.quantile(np.concatenate(got), 1 - FALSE_RATE, method="higher"))


def judge(d: dict, tier: str, model: str = "forest", lab_only: bool = False) -> dict:
    """Leave one campus family out. Returns the pooled scores with everything needed to report.

    `lab_only`: learn infection from the archive alone, never from a campus infection."""
    cols = [d["names"].index(n) for n in TIERS[tier]]
    out = []
    campus = d["s"] > 0
    for fam in np.unique(d["fam"][campus]):
        for side in (0, 1):
            known = (d["fam"] != fam) & ~(lab_only & campus & (d["y"] == 1))
            # a clean host of this day may be learned from only if it is on the other side
            train = np.flatnonzero(d["enough"] & known & ((d["y"] == 1) | (d["side"] != side)))
            test = np.flatnonzero(d["enough"] & campus & (d["fam"] == fam) & ((d["y"] == 1) | (d["side"] == side)))
            limit = threshold(d, train, cols, model)
            p = score(fit(d, train, cols, model), d, test, cols)
            out.append((test, p, p > limit))
    rows, p, hit = (np.concatenate(c) for c in zip(*out))
    return {"rows": rows, "p": p, "hit": hit}


def one_feature(d: dict, name: str) -> dict:
    """The best a single number could do: threshold set the same way."""
    v, out = d["x"][:, d["names"].index(name)], []
    for fam in np.unique(d["fam"]):
        train = d["enough"] & (d["fam"] != fam) & (d["y"] != 1)
        test = np.flatnonzero(d["enough"] & (d["fam"] == fam))
        out.append((test, v[test], v[test] > np.quantile(v[train], 1 - FALSE_RATE)))
    rows, p, hit = (np.concatenate(c) for c in zip(*out))
    return {"rows": rows, "p": p, "hit": hit}


def report(d: dict, r: dict) -> dict:
    rows, y = r["rows"], d["y"][r["rows"]]
    hours = {s: np.ptp(d["t"][d["s"] == s]) / 3600 + 1 / 12 for s in np.unique(d["s"][rows])}
    per = {}
    for s in hours:
        m = d["s"][rows] == s
        bad = m & (y == 1)
        base = m & (y == 0)
        machines = {}
        for h in np.unique(d["host"][rows][bad]):
            mine = bad & (d["host"][rows] == h)
            seen = d["t"][rows][mine]
            hits = seen[r["hit"][mine]]
            machines[f".{h & 255}"] = None if not len(hits) else round((hits.min() - seen.min()) / 60) + 5
        per[int(s)] = {
            "family": FAMILY[s], "infected_windows": int(bad.sum()),
            "caught_windows": round(float(r["hit"][bad].mean()), 3) if bad.any() else None,
            "machines": len(machines), "machines_caught": sum(v is not None for v in machines.values()),
            "minutes_to_catch": machines,
            "ap": round(float(average_precision_score(y[bad | base] == 1, r["p"][bad | base])), 3) if bad.any() else None,
            "background_alerts_per_hour": round(float(r["hit"][base].sum() / hours[s]), 2),
            "background_hosts_alerted": int(len(np.unique(d["host"][rows][base & r["hit"]]))),
            "background_hosts": int(len(np.unique(d["host"][rows][base]))),
            "normal_false_alarms": int(r["hit"][m & (y == -1)].sum()), "normal_windows": int((m & (y == -1)).sum()),
        }
    judged = [v for v in per.values() if v["infected_windows"]]
    fams = {}
    for v in judged:
        fams.setdefault(v["family"], []).append(v)
    k = y >= 0
    return {
        "recall_by_family": round(float(np.mean([np.mean([v["caught_windows"] for v in vs]) for vs in fams.values()])), 3),
        "ap_by_family": round(float(np.mean([np.mean([v["ap"] for v in vs]) for vs in fams.values()])), 3),
        "auc": round(float(roc_auc_score(y[k] == 1, r["p"][k])), 4),
        "machines_caught": f"{sum(v['machines_caught'] for v in judged)}/{sum(v['machines'] for v in judged)}",
        "background_alerts_per_hour": round(sum(v["background_alerts_per_hour"] * hours[s] for s, v in per.items()) / sum(hours.values()), 2),
        "scenarios": per,
    }


def line(name: str, r: dict) -> str:
    return (f"{name:28} recall {r['recall_by_family']:.3f}  AP {r['ap_by_family']:.3f}  AUC {r['auc']:.4f}  "
            f"machines {r['machines_caught']:>6}  background {r['background_alerts_per_hour']:.1f}/h")


def standing(v: np.ndarray) -> np.ndarray:
    """Where each machine stands among the machines around it: 0 is the lowest, 1 the highest."""
    low, high = (np.searchsorted(np.sort(v), v, side) for side in ("left", "right"))
    return (low + high - 1) / 2 / max(1, len(v) - 1)


def rules(d: dict, r: dict) -> dict:
    """The model, the plainest number we have, and both together, as reading orders.

    The number is how many machines never answered. It finds anything that scans and nothing
    that floods. The model is weaker on the first and far better on the second."""
    rows, odds = r["rows"], _log_odds(r["p"])
    silent = d["x"][rows, d["names"].index("unanswered_peers")]
    out = {"model": {}, "unanswered": {}, "together": {}}
    for s in np.unique(d["s"][rows]):
        m = d["s"][rows] == s
        hosts, back = np.unique(d["host"][rows][m], return_inverse=True)
        bad = np.bincount(back, d["y"][rows][m] == 1) > 0
        if not bad.any():
            continue
        a, b = (np.bincount(back, v[m]) / np.bincount(back) for v in (odds, silent))
        for name, v in (("model", a), ("unanswered", b), ("together", standing(a) + HELP * standing(b))):
            out[name][int(s)] = round(float(np.median([(v[~bad] > x).mean() + (v[~bad] == x).mean() / 2 for x in v[bad]])), 4)
    return out


def places(d: dict, r: dict) -> dict:
    """Pool each machine's evidence over the scenario and see where the infected ones land.
    0.10 means nine out of ten machines on campus look healthier."""
    rows, odds = r["rows"], _log_odds(r["p"])
    out = {}
    for s in np.unique(d["s"][rows]):
        m = d["s"][rows] == s
        hosts, back = np.unique(d["host"][rows][m], return_inverse=True)
        score = np.bincount(back, odds[m]) / np.bincount(back)
        bad = np.bincount(back, d["y"][rows][m] == 1) > 0
        place = np.array([(score[~bad] > x).mean() for x in score[bad]])
        out[int(s)] = {"family": FAMILY[int(s)], "infected": int(bad.sum()), "others": int((~bad).sum()),
                       "top_share": round(float(np.median(place)), 4), "best": round(float(place.min()), 4),
                       "in_top_10": int(sum((score[~bad] > x).sum() < 10 for x in score[bad]))} if bad.any() else None
    return {k: v for k, v in out.items() if v}


def lab_check(d: dict, folds: int = 5) -> dict:
    """Does the model know infection, or does it know the lab? (TESSERACT, table 1, third row)

    Clean lab machines should look like clean campus machines. As far as they do not,
    a score that compares lab malware with campus machines is flattering us."""
    cols = [d["names"].index(n) for n in PLAIN + GHOST]
    lab, bad, rng = d["s"] == 0, d["y"] == 1, np.random.default_rng(0)
    fold = np.full(len(d["y"]), -1)
    for part, by in ((lab & bad, d["fam"]), (lab & ~bad, d["host"]), (~lab & ~bad, d["host"])):
        who, back = np.unique(by[part], return_inverse=True)        # a family, a capture, a machine: never split
        fold[part] = rng.permutation(np.arange(len(who)) % folds)[back]
    use = d["enough"] & (fold >= 0)
    total, count, kind = {}, {}, {}
    for k in range(folds):
        test = np.flatnonzero(use & (fold == k))
        odds = _log_odds(score(fit(d, np.flatnonzero(use & (fold != k)), cols, RECIPE), d, test, cols))
        for i, o in zip(test, odds):
            who = (int(d["s"][i]), int(d["host"][i]))
            total[who], count[who] = total.get(who, 0.0) + o, count.get(who, 0) + 1
            kind[who] = "campus" if not lab[i] else "sick lab" if bad[i] else "clean lab"
    of = lambda name: [total[w] / count[w] for w in total if kind[w] == name]
    auc = lambda a, b: round(float(roc_auc_score([1] * len(a) + [0] * len(b), a + b)), 3)
    return {"infected_lab_vs_campus": auc(of("sick lab"), of("campus")),
            "clean_lab_vs_campus": auc(of("clean lab"), of("campus")),
            "infected_lab_vs_clean_lab": auc(of("sick lab"), of("clean lab")),
            "machines": {k: len(of(k)) for k in ("sick lab", "clean lab", "campus")}}


def ship(d: dict) -> None:
    """Fit on everything but the demo day and write the model the sensor loads."""
    cols = [d["names"].index(n) for n in PLAIN + GHOST]
    rows = np.flatnonzero(d["enough"] & (d["s"] != DEMO) & (d["fam"] != FAMILY[DEMO]))
    f = Forest.from_sklearn(fit(d, rows, cols, RECIPE), PLAIN + GHOST)
    # how healthy campus machines score when the model has not met them
    r = judge(d, "plain+rebuilt", RECIPE)
    clean = d["y"][r["rows"]] != 1
    who, back = np.unique(d["host"][r["rows"]][clean] * 100 + d["s"][r["rows"]][clean], return_inverse=True)
    f.extra = {"campus": np.sort(np.bincount(back, _log_odds(r["p"][clean])) / np.bincount(back)).astype(np.float32),
               "middle": np.median(d["x"][np.ix_(rows[(d["y"][rows] != 1) & (d["s"][rows] > 0)], cols)], axis=0).astype(np.float32)}
    f.save(ROOT / "halfsight" / "host_model.npz")
    print(f"shipped: {len(f.root)} trees, {len(f.left):,} nodes, {(ROOT / 'halfsight' / 'host_model.npz').stat().st_size / 1e3:.0f} kB, "
          f"compared with {len(who)} healthy campus machines")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenarios", nargs="*", type=int)
    ap.add_argument("--models", action="store_true", help="compare model types too")
    ap.add_argument("--no-archive", action="store_true", help="learn from CTU-13 only")
    a = ap.parse_args()
    began, d = time.time(), load(a.scenarios)
    e = d["enough"]
    out = {"recipe": RECIPE, "tuned_on": DEV, "features": {k: len(v) for k, v in TIERS.items()},
           "campus": {"host_windows": len(e), "enough_to_judge": int(e.sum()), "scenarios": np.unique(d["s"]).tolist(),
                      "infected_windows": int((e & (d["y"] == 1)).sum())}}
    if not a.no_archive:
        d = load_lab(d)
        lab = d["s"] == 0
        out["archive"] = {"infected_windows": int((lab & (d["y"] == 1)).sum()), "clean_windows": int((lab & (d["y"] == -1)).sum()),
                          "families": len(set(d["fam"][lab & (d["y"] == 1)]))}
        out["lab_check"] = lab_check(d)
    print(json.dumps({k: out[k] for k in ("campus", "archive", "lab_check") if k in out}))
    campus = {k: v if k == "names" else v[d["s"] > 0] for k, v in d.items()}
    base = {}
    for name in ("unanswered_peers", "flows", "peers", "regularity"):
        r = report(campus, one_feature(campus, name))
        base[name] = {k: r[k] for k in ("auc", "ap_by_family", "machines_caught")}
        print(line(f"only {name}", r))
    out["one_number_alone"] = base
    tiers = ["plain", "plain+rebuilt"] + (["plain+real"] if a.no_archive else [])
    for model in (MODELS if a.models else [RECIPE]):
        for tier in tiers:
            r = judge(d, tier, model)
            rep, where = report(d, r), places(d, r)
            print(line(f"{model}, {tier}", rep), flush=True)
            for group, want in (("tuned on", True), ("untouched", False)):
                got = [v for s, v in where.items() if (s in DEV) is want]
                if got:
                    print(f"    {group:10} infected machine in the top {np.mean([v['top_share'] for v in got]):.1%}  "
                          + "  ".join(f"S{s} {v['family']} {v['top_share']:.1%}" for s, v in where.items() if (s in DEV) is want))
            if model == RECIPE and tier == "plain+rebuilt":
                out["rules"] = {"chosen_on": CHOSEN_ON, "help": HELP, "top_share": rules(d, r)}
                for name, got in out["rules"]["top_share"].items():
                    for group, want in (("chosen on", True), ("never opened", False)):
                        v = [x for s, x in got.items() if (s in CHOSEN_ON) is want]
                        if v:
                            print(f"    {name:11}{group:13} top {np.mean(v):.1%}, worst {max(v):.1%}  "
                                  + "  ".join(f"S{s} {x:.1%}" for s, x in got.items() if (s in CHOSEN_ON) is want))
            if model == RECIPE:
                out[tier] = {k: rep[k] for k in ("auc", "ap_by_family", "recall_by_family", "machines_caught", "background_alerts_per_hour")} | {
                    "places": where, "scenarios": rep["scenarios"]}
    if not a.scenarios and not a.no_archive:
        (ROOT / "eval" / "results" / "host_model.json").write_text(json.dumps(out, indent=1) + "\n")
        ship(d)
    print(f"{time.time() - began:.0f} s")


if __name__ == "__main__":
    main()
