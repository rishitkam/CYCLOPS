"""What the evaluation scripts measured, boiled down to what one page can show.

Reads eval/results/*.json and nothing else: no number on the results page is typed in by
hand. A file that is missing leaves its section out instead of leaving an old number in.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .where import folder

RESULTS = Path(os.getenv("CYCLOPS_RESULTS", str(folder("eval/results", "measured"))))

# CTU-13 days we learned something from while building. 1, 2, 3 and 9 were opened once, at the end.
STUDIED = {5: "tuned on", 7: "tuned on", 11: "tuned on"} | dict.fromkeys((4, 6, 8, 10, 12, 13), "looked at")


def _load(name: str) -> dict | None:
    try:
        return json.loads((RESULTS / f"{name}.json").read_text())
    except (OSError, ValueError):
        return None


def _campus(d: dict) -> dict[str, Any]:
    days = []
    for s in d["scenarios"]:
        c = s["counts"]
        loud = c.get("background_loud", 0) + c.get("normal_loud", 0)
        days.append({"scenario": s["scenario"], "family": s["family"], "hours": s["hours"], "machines": s["hosts"],
                     "packets": s["packets_kept"], "used": STUDIED.get(s["scenario"], "untouched"),
                     "infected_loud": c.get("infected_loud", 0), "infected_quiet": c.get("infected_quiet", 0),
                     "others_loud": loud, "others_quiet": c.get("background_quiet", 0) + c.get("normal_quiet", 0),
                     "first_loud_s": s["bot_first_loud_s"],
                     "said": sorted({a["threat"] for a in s["alerts"] if a["group"] == "infected" and a["severity"] in ("high", "critical")})})
    hours = sum(x["hours"] for x in days)
    return {"days": days, "hours": round(hours, 1), "packets": sum(x["packets"] for x in days),
            "others_loud": sum(x["others_loud"] for x in days), "others_loud_per_hour": round(sum(x["others_loud"] for x in days) / hours, 2)}


def _families(d: dict) -> dict[str, Any]:
    return {k: d[k] for k in ("open", "sealed")} | {
        "captures": len(d["captures"]), "hours": round(sum(c["hours"] for c in d["captures"])), "packets": sum(c["packets"] for c in d["captures"])}


def _rebuilt(d: dict) -> dict[str, Any]:
    r, cover = d["rebuilding"], d["held_out_coverage"].values()
    return {"halves": r["tcp_halves"], "rebuilt": r["rebuilt"], "real_bytes": r["real_bytes"], "rebuilt_bytes": r["rebuilt_bytes"],
            "total_error": r["total_error"], "promised": d["level"], "days": len(cover),
            "sizes": [{"size": k, "connections": v["connections"], "inside": round(sum(c[k] for c in cover) / len(cover), 4),
                       "worst_day": min(c[k] for c in cover)} for k, v in d["bands"].items()],
            "median_error": {k: v["median_error"] for k, v in r["by_real_size"].items()}}


def _ranking(d: dict) -> dict[str, Any]:
    one, both, order = d["plain"]["places"], d["plain+rebuilt"]["places"], d["rules"]["top_share"]
    kinds = {s: STUDIED.get(int(s), "untouched") for s in both}
    def mean(v, kind):
        days = [v[s] for s in both if kinds[s] == kind]
        return round(sum(days) / len(days), 4)
    seen = {s: x["top_share"] for s, x in one.items()}
    return {"infected_windows": d["archive"]["infected_windows"], "families": d["archive"]["families"], "lab_check": d.get("lab_check"),
            "average": {kind: {"seen_only": mean(seen, kind), "model": mean(order["model"], kind),
                               "unanswered": mean(order["unanswered"], kind), "together": mean(order["together"], kind)}
                        for kind in sorted(set(kinds.values()))},
            "days": [{"scenario": int(s), "family": both[s]["family"], "machines": both[s]["others"] + both[s]["infected"],
                      "infected": both[s]["infected"], "used": kinds[s], "seen_only": seen[s], "model": order["model"][s],
                      "unanswered": order["unanswered"][s], "together": order["together"][s]} for s in both]}


def summary() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, name, build in (("campus", "field_test", _campus), ("families", "archive_test", _families),
                             ("rebuilt", "ghost_ranges", _rebuilt), ("ranking", "host_model", _ranking),
                             ("names", "name_rarity", lambda d: d),
                             ("price", "evasion", lambda d: [{"goal": k, "price": v["price"]} for k, v in d.items()])):
        raw = _load(name)
        if raw is not None:
            out[key] = build(raw)
    return out
