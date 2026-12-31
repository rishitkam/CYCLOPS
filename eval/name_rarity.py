"""How odd is an odd name? And what happens when an honest machine just browses?

    ./datasets/fetch_datasets.sh && python3 -m eval.name_rarity

A model that misreads 1% of real names sounds fine until somebody visits 300 sites. So
each name is judged by how rare its score is among real names, and each machine by
whether it has more odd names than luck would give it (pipeline.py, step 4).

The table comes from one half of the top 200,000 real sites (Tranco list), the browsing
test from the other half. Names the model trained on are in neither. The infected
machines look up names from 25 DGA families the same way, mixed in with real ones.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import numpy as np

from halfsight.dga_model import DGAModel, load_dataset
from halfsight.pipeline import Pipeline
from halfsight.types import UniFlow

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "datasets"
RUNS = 200


def machine(names, pipe=None) -> str:
    """What the sensor says about a machine that looked up these names in one window."""
    flows = [UniFlow("10.0.0.5", "10.0.0.53", 4000 + i, 53, "UDP", i / 5, i / 5, 1, bytes=40, dns_qnames=[q], dns_qtypes=["A"])
             for i, q in enumerate(names)]
    found = [a for a in (pipe or Pipeline()).run_window(flows, now=300.0, window_s=300.0) if a.threat == "dga_domain"]
    return "nothing" if not found else "loud" if found[0].severity in ("high", "critical") else "quiet"


def main() -> None:
    rng = np.random.default_rng(7)
    by_family: dict = {}
    known = set()
    for label, fam, name in load_dataset(str(DATA / "dga_domains_full.csv")):
        known.add(name)
        if label == "dga":
            by_family.setdefault(fam, []).append(name)
    for fam in sorted(by_family):           # the same shuffle as eval/train_dga.py, so this is its test part
        rng.shuffle(by_family[fam])
    real = [line.strip().split(",")[1] for line in (DATA / "tranco-top-1m.csv").read_text().splitlines()[:200_000]]
    real = list(rng.permutation([r for r in real if r not in known]))
    table, browse = real[:len(real) // 2], real[len(real) // 2:]

    model = DGAModel.load()
    z = np.sort([model.logit(n) for n in table])
    z = z[np.isfinite(z)]
    share = np.array([0.5, 0.2, 0.1, 0.05, 0.02, 0.01, 0.005, 0.002, 0.001, 5e-4, 2e-4, 1e-4, 5e-5, 1 / len(z)])
    score = np.quantile(z, 1 - share)
    (ROOT / "halfsight" / "name_rarity.json").write_text(json.dumps(
        {"source": "Tranco top 200,000, names the model never trained on", "names": len(z),
         "score": np.round(score, 3).tolist(), "share": share.tolist()}) + "\n")

    out = {"real_names_in_table": len(z), "browsing": {}, "infected": {}}
    for n in (20, 100, 300, 1000):
        got = Counter(machine(rng.choice(browse, n, replace=False)) for _ in range(RUNS))
        out["browsing"][n] = {k: got[k] for k in ("loud", "quiet", "nothing")}
        print(f"honest, {n:5} sites: {dict(got)}")
    for k in (5, 10, 25, 50):
        loud, seen = {}, {}
        for fam, names in sorted(by_family.items()):
            got = Counter(machine(rng.permutation(np.r_[rng.choice(names[3000:3800], k, replace=False), rng.choice(browse, 50, replace=False)]))
                          for _ in range(20))
            loud[fam], seen[fam] = got["loud"] / 20, 1 - got["nothing"] / 20
        out["infected"][k] = {"loud": round(float(np.mean(list(loud.values()))), 3), "noticed": round(float(np.mean(list(seen.values()))), 3),
                              "weak": sorted(f for f in loud if loud[f] < 0.5)}
        print(f"infected, {k:3} of its names among 50 real ones: {out['infected'][k]}")
    (ROOT / "eval" / "results" / "name_rarity.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
