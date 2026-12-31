"""'That is our backup server, stop telling me.'

Every sensor needs a way to be told what is normal here, or people stop reading it. It is
also the first thing an intruder with console access would use. So:

    a rule covers one threat between two exact addresses, never a whole detector
    it hides nothing that is more serious than the alert it was made from
    it needs a reason, and making or dropping it is sealed into the evidence ledger
    the alerts it covers are still raised, sealed and listed, just not at the top
"""
from __future__ import annotations

import threading
import time
from typing import Any

from halfsight.evidence.ledger import EvidenceBundle
from halfsight.pipeline import MODEL_ID, MODEL_VERSION

from .evidence import EvidenceStore
from .storage import Storage

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Expected:
    def __init__(self, storage: Storage, store: EvidenceStore) -> None:
        self._storage, self._store = storage, store
        self._lock = threading.Lock()
        self._rules: dict[tuple[str, str], dict[str, Any]] = {}
        for r in sorted(storage.load_records("rules"), key=lambda r: r["made_at"]):
            self._apply(r)

    def _apply(self, r: dict[str, Any]) -> None:
        key = r["threat"], r["flow_key"]
        if r["action"] == "expected":
            self._rules[key] = r
        else:
            self._rules.pop(key, None)

    def _write(self, action: str, threat: str, flow_key: str, severity: str, reason: str, alert_id: str) -> dict[str, Any]:
        now = time.time()
        said = {"action": action, "threat": threat, "flow_key": flow_key, "severity": severity,
                "reason": reason, "alert_id": alert_id, "made_at": now}
        with self._lock:
            sealed = self._store.seal([EvidenceBundle(said, {}, [], {}, MODEL_ID, MODEL_VERSION)], now)[0]
            rule = {**said, "id": sealed.replace("EV", "RULE"), "evidence_id": sealed}
            self._storage.add_records("rules", [rule], "id")        # added to, never edited
            self._apply(rule)
        return rule

    def expect(self, alert: dict[str, Any], reason: str) -> dict[str, Any]:
        return self._write("expected", alert["threat"], alert["flow_key"], alert["severity"], reason, alert["id"])

    def drop(self, rule_id: str, reason: str) -> dict[str, Any] | None:
        rule = next((r for r in self.rules() if r["id"] == rule_id), None)
        return rule and self._write("dropped", rule["threat"], rule["flow_key"], rule["severity"], reason, rule["alert_id"])

    def rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return sorted(self._rules.values(), key=lambda r: -r["made_at"])

    def covers(self, alert: dict[str, Any]) -> dict[str, Any] | None:
        """The rule that explains this alert, unless the alert is worse than what was explained."""
        r = self._rules.get((alert["threat"], alert["flow_key"]))
        return r if r and RANK[alert["severity"]] <= RANK[r["severity"]] else None

    def mark(self, alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for a in alerts:
            r = self.covers(a)
            out.append({**a, "expected": {"rule": r["id"], "reason": r["reason"]}} if r else a)
        return out
