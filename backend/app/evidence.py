"""Evidence store: the ledger, kept on disk and re-checked from disk.

`verify` trusts nothing in memory. It reloads the sealed bundle, the block chain and
the alert the console shows, and recomputes every hash from their contents.
"""
from __future__ import annotations

import threading
import time
from typing import Any

from halfsight.evidence.keys import SigningKey
from halfsight.evidence.ledger import Block, EvidenceBundle, EvidenceLedger, Verdict, canonical

from .storage import STATE_DIR, Storage

SENSOR_ID = "cyclops-01"
AUDIT_EVERY_S = 5.0

EXPLAIN = {
    "contents_match": "the sealed evidence was edited",
    "alert_matches": "the alert on screen is not the alert that was sealed",
    "merkle_root": "the block's contents were swapped",
    "chain_link": "a block was inserted, removed or reordered",
    "signature": "the block was not signed by this sensor",
    "whole_chain": "another block in the chain is broken",
    "history_kept": "the ledger on disk is not the one this sensor has been writing",
    "exists": "the sealed evidence is missing",
}


class EvidenceStore:
    def __init__(self, storage: Storage, key: SigningKey | None = None) -> None:
        self._storage = storage
        self._lock = threading.Lock()
        self._reading = threading.Lock()
        self._read: tuple[float, dict[str, Any]] | None = None
        self._key = key or SigningKey.load_or_create(STATE_DIR / "sensor.key")
        self._ledger = self._from_disk()
        if len(self._ledger.blocks) == 1 and not storage.load_blocks():
            storage.append_evidence(self._ledger.blocks[0].to_dict(), [])

    def _from_disk(self) -> EvidenceLedger:
        # never batch on our own: one analysis run seals exactly one block
        return EvidenceLedger(SENSOR_ID, self._key, batch_size=2 ** 62,
                              blocks=[Block.from_dict(b) for b in self._storage.load_blocks()])

    def seal(self, bundles: list[EvidenceBundle], ts: float) -> list[str]:
        """Seal one run's bundles into one signed block; returns their evidence ids."""
        if not bundles:
            return []
        with self._lock:
            for b in bundles:
                self._ledger.add(b, ts)
            block = self._ledger.seal(ts)
            ids = [f"EV-{block.index}-{i}" for i in range(len(bundles))]
            self._storage.append_evidence(block.to_dict(), [
                {"evidence_id": ev, "block_index": block.index, "bundle_index": i,
                 "payload": b.to_dict()} for i, (ev, b) in enumerate(zip(ids, bundles))])
            return ids

    def verify(self, evidence_id: str, shown_alert: dict[str, Any] | None) -> dict[str, Any] | None:
        row = self._storage.load_bundle(evidence_id)
        if row is None:
            if shown_alert is None:
                return None
            verdict = Verdict({"exists": False})
            row = {}
        else:
            disk = self._from_disk()
            bundle = EvidenceBundle.from_dict(row["payload"])
            verdict = disk.verify_bundle(bundle, row["block_index"], row["bundle_index"])
            sealed = bundle.alert
            verdict.checks["alert_matches"] = shown_alert is not None and all(
                k in shown_alert and shown_alert[k] == v for k, v in sealed.items())
            verdict.checks["history_kept"] = disk.contains_head(self._ledger.head)
        return {"evidence_id": evidence_id, "verified": verdict.ok, "checks": verdict.checks,
                "problems": [EXPLAIN[name] for name in verdict.failed],
                "block": row.get("block_index")}

    def audit(self) -> dict[str, Any]:
        """Read every sealed record again and name the ones that no longer fit.

        The chain alone cannot tell: it holds the hashes of the records, so it still looks
        whole after somebody edits the record itself. Anyone may ask, so the answer is
        reused for a few seconds."""
        with self._reading:
            if self._read is None or time.monotonic() - self._read[0] > AUDIT_EVERY_S:
                self._read = (time.monotonic(), self._audit())
            return self._read[1]

    def _audit(self) -> dict[str, Any]:
        with self._lock:                                        # a block and its records land together
            head, disk = self._ledger.head, self._from_disk()
            rows = [(r["evidence_id"], (r["block_index"], r["bundle_index"]), EvidenceBundle.from_dict(r["payload"]))
                    for r in self._storage.each_bundle()]
        promised = {(b.index, i): d for b in disk.blocks for i, d in enumerate(b.bundle_digests)}
        wrong = {ev: "contents_match" for ev, spot, b in rows if promised.pop(spot, None) != b.digest()}
        wrong |= {f"EV-{block}-{i}": "exists" for block, i in promised}
        shown = {a["evidence_id"]: a for a in self._storage.load_records("alerts")}
        sealed = {ev: b.alert for ev, _, b in rows}
        for ev, alert in shown.items():
            if ev not in sealed:
                if self._storage.load_bundle(ev) is None:       # not merely sealed since we looked
                    wrong.setdefault(ev, "exists")
            elif any(alert.get(k, alert) != v for k, v in sealed[ev].items()):
                wrong.setdefault(ev, "alert_matches")
        if not disk.verify_chain()[0]:
            wrong["the chain"] = "whole_chain"
        elif not disk.contains_head(head):
            wrong["the chain"] = "history_kept"
        first = min(wrong, default=None)
        return {"records": len(rows), "altered": len(wrong), "first": first, "why": first and EXPLAIN[wrong[first]]}

    def proof(self, evidence_id: str) -> dict[str, Any] | None:
        """A self-contained proof. `payload` is the exact text that was hashed."""
        row = self._storage.load_bundle(evidence_id)
        if row is None:
            return None
        record = self._from_disk().bundle_proof(row["block_index"], row["bundle_index"])
        record["payload"] = canonical(EvidenceBundle.from_dict(row["payload"]).payload()).decode()
        return record

    def headers(self) -> list[dict[str, Any]]:
        """Every block header as the exact text that was hashed, for outside checkers."""
        return [{"text": canonical(b.header()).decode(), "signature": b.signature}
                for b in self._from_disk().blocks]

    def contains_head(self, head: str) -> bool:
        return self._from_disk().contains_head(head)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return self._ledger.summary()
