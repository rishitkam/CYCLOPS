"""Cover One Eye as an API: answer first, seal the answer, reveal the truth on request."""
from __future__ import annotations

import os
import threading
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any

from halfsight import eye
from halfsight.evidence.ledger import EvidenceBundle
from halfsight.pcap import read_pcap
from halfsight.pipeline import MODEL_ID, MODEL_VERSION, Pipeline

from .evidence import SENSOR_ID, EvidenceStore
from .where import folder

SAMPLES = Path(os.getenv("CYCLOPS_SAMPLES", str(folder("pcaps/real", "samples"))))
MAX_ROWS = 100
MAX_KEPT = 20                   # demos held in memory, oldest dropped first


def samples() -> list[str]:
    return sorted(p.name for p in SAMPLES.glob("*.pcap")) if SAMPLES.is_dir() else []


def sample_path(name: str) -> Path | None:
    """Only files we listed ourselves: the name is matched, never joined blindly."""
    return SAMPLES / name if name in samples() else None


class EyeDemo:
    def __init__(self, store: EvidenceStore) -> None:
        self._store = store
        self._lock = threading.Lock()
        self._kept: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _threats(self, flows: list[Any], now: float) -> list[dict[str, Any]]:
        alerts = Pipeline(sensor_id=SENSOR_ID).run_window(flows, now=now, window_s=1800.0)
        return [{"threat": a.threat, "title": a.title, "severity": a.severity, "flow_key": a.flow_key}
                for a in sorted(alerts, key=lambda a: -a.confidence)]

    def cover(self, path: str, source: str, keep: str) -> dict[str, Any]:
        halves = eye.cover(read_pcap(path), keep)
        visible = halves.visible.snapshot()
        if not visible:
            raise ValueError("no IP traffic in this capture")
        now = halves.clock + 1.0
        guess = eye.rebuild(visible)
        threats = self._threats(visible, now)
        total = sum(r["rebuilt"] or 0 for r in guess)
        claim = {"ts": round(now, 6), "detector": "ghostflow", "threat": "rebuild", "source": source,
                 "kept": keep, "connections": [[r["src"], r["sport"], r["dst"], r["dport"], r["proto"],
                                                r["rebuilt"]] for r in guess], "total": total}
        bundle = EvidenceBundle(alert=claim, flow_record={"packets": halves.packets[0]}, packet_hashes=[],
                                feature_vector={}, model_id=MODEL_ID, model_version=MODEL_VERSION)
        evidence_id = self._store.seal([bundle], now)[0]
        demo_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._kept[demo_id] = {"guess": guess, "halves": halves, "now": now, "threats": threats}
            while len(self._kept) > MAX_KEPT:
                self._kept.popitem(last=False)
        return {"id": demo_id, "source": source, "kept": keep, "packets_seen": halves.packets[0],
                "packets_hidden": halves.packets[1], "connections": guess[:MAX_ROWS],
                "total_connections": len(guess), "judged": sum(r["rebuilt"] is not None for r in guess),
                "rebuilt_bytes": total, "threats": threats, "evidence_id": evidence_id,
                "sealed_sha256": bundle.digest()}

    def truth(self, demo_id: str) -> dict[str, Any] | None:
        with self._lock:
            d = self._kept.get(demo_id)
        if d is None:
            return None
        halves = d["halves"]
        out = eye.grade(d["guess"], halves.hidden, halves.visible)
        out["connections"] = out["connections"][:MAX_ROWS]
        out["threats_both_eyes"] = self._threats(halves.visible.snapshot() + halves.hidden.snapshot(), d["now"])
        return out
