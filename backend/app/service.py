"""Queued application service adapting the HalfSight engine to API records."""
from __future__ import annotations

import heapq
import os
import sys
import tempfile
import threading
import time
import uuid
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

ENGINE_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ENGINE_ROOT))

from halfsight.analyzer import Analyzer  # noqa: E402
from halfsight.coverage import Coverage  # noqa: E402
from halfsight.triage import Triage  # noqa: E402
from halfsight.home import HomeNet  # noqa: E402
from halfsight.pcap import read_pcap  # noqa: E402
from halfsight.pipeline import MODEL_ID, MODEL_VERSION, Pipeline  # noqa: E402
from .correlation import correlate  # noqa: E402
from .evidence import SENSOR_ID, EvidenceStore  # noqa: E402
from .expected import Expected  # noqa: E402
from .storage import Storage  # noqa: E402


FILE_WINDOW_S = 1800.0          # uploads: long windows see slower beacons
MAX_FLOWS_SHOWN = 2000          # biggest flows kept for display, per run
MAX_ALERTS_SHOWN = 5000         # older ones stay in the database and the ledger

# name -> (detector label used on alerts, what it looks for)
DETECTORS = {
    "SPECTER": ("beaconing", "machines calling home on a clock"),
    "VEIL": ("veil", "malware inside encrypted sessions"),
    "BABEL": ("dga", "machine-made domain names"),
    "BURROW": ("dns_tunnel", "data smuggled through DNS"),
    "FLOODLIGHT": ("floods", "floods, reflection and Slowloris"),
    "SWEEP": ("recon", "port and host scans"),
    "GHOSTFLOW": ("ghostflow", "data leaving, measured from ACKs"),
}


class CyclopsService:
    """Run captures and live sources through the engine; keep what the console shows."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._storage = Storage()
        self._store = EvidenceStore(self._storage)
        self.expected = Expected(self._storage, self._store)
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="cyclops-pcap")
        self._jobs: dict[str, dict[str, Any]] = {
            job["job_id"]: job for job in self._storage.load_jobs()}
        self._events: deque[dict[str, Any]] = deque(maxlen=256)
        self._subscribers: set[Callable[[dict[str, Any]], None]] = set()
        self._alerts: list[dict[str, Any]] = []
        self._flows: list[dict[str, Any]] = []
        self._evidence: list[dict[str, Any]] = []
        self._incidents: list[dict[str, Any]] = sorted(
            self._storage.load_records("incidents"), key=lambda r: -float(r.get("last_ts", 0)))
        self._stats = {"packets": 0, "records": 0, "flows": 0, "span_s": 0.0, "source": "empty"}
        self._performance = {"processing_seconds": 0.0,
                             "packets_per_second": 0.0,
                             "flows_per_second": 0.0, "last_job_id": None}
        self._coverage: list[dict[str, Any]] = Coverage().report()
        self._triage = Triage()                 # our machines, most infected-looking first
        self._windows = 0                       # checked since this process started
        self._live: dict[str, Any] | None = None
        self._live_thread: threading.Thread | None = None
        self._live_source: Any = None
        self._updated_at = time.time()
        self._remembered: dict[str, Any] | None = None      # the ranking as it stood before a restart
        latest = self._storage.load_record("latest", "latest")
        if latest:
            self._stats, self._coverage = latest["stats"], latest["coverage"]
            self._remembered, self._windows = latest["triage"], latest["windows"]
        self._alerts = sorted(self._storage.load_records("alerts"), key=self._newest)[:MAX_ALERTS_SHOWN]
        self._flows = self._storage.load_records("flows")
        self._evidence = sorted(self._storage.load_records("evidence"), key=self._newest)[:MAX_ALERTS_SHOWN]

    @staticmethod
    def _newest(record: dict[str, Any]) -> tuple[int, int]:
        """Sort key: latest sealed first. Ids look like ALT-<block>-<i>."""
        block, i = record["id"].split("-")[-2:]
        return -int(block), int(i)

    @staticmethod
    def _flow_record(flow: Any) -> dict[str, Any]:
        return {"id": flow.key, "source": f"{flow.src_ip}:{flow.src_port}",
                "destination": f"{flow.dst_ip}:{flow.dst_port}",
                "protocol": flow.proto, "direction": "OBSERVED",
                "packets": flow.packets, "bytes": flow.bytes,
                "duration_s": round(flow.duration, 3),
                "start_ts": flow.start_ts, "end_ts": flow.last_ts}

    @staticmethod
    def _alert_record(alert: Any, evidence_id: str, capture: str) -> dict[str, Any]:
        record = alert.to_record()
        record.update({"id": evidence_id.replace("EV", "ALT"),
                       "evidence_id": evidence_id, "capture": capture,
                       "source": alert.flow_key.split("->", 1)[0],
                       "destination": alert.flow_key.split("->", 1)[-1]})
        return record

    def _emit(self, event: dict[str, Any]) -> None:
        event.setdefault("event", event.get("type", "event").upper())
        with self._lock:
            self._events.append(event)
            subscribers = tuple(self._subscribers)
        for subscriber in subscribers:
            try:
                subscriber(event)
            except Exception:
                self.unsubscribe(subscriber)

    def subscribe(self, subscriber: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._subscribers.add(subscriber)

    def unsubscribe(self, subscriber: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._subscribers.discard(subscriber)

    @property
    def store(self) -> EvidenceStore:
        return self._store

    def submit_file(self, path: str, source: str, keep: bool = False) -> str:
        """Queue a capture. The file is deleted afterwards unless `keep`."""
        job_id = f"pcap_{uuid.uuid4().hex[:10]}"
        with self._lock:
            self._jobs[job_id] = {"job_id": job_id, "status": "queued",
                                  "progress": 0, "source": source,
                                  "packets_processed": 0, "flows_detected": 0,
                                  "created_at": time.time(), "error": None}
            self._storage.upsert_job(self._jobs[job_id])
        self._emit({"type": "job_queued", "job_id": job_id, "status": "queued"})
        self._executor.submit(self._run_job, job_id, path, source, keep)
        return job_id

    def _set_job(self, job_id: str, **updates: Any) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id].update(updates)
                self._storage.upsert_job(self._jobs[job_id])

    def _run_job(self, job_id: str, path: str, source: str, keep: bool) -> None:
        self._set_job(job_id, status="processing", progress=5)
        try:
            result = self.analyze_file(path, source=source, job_id=job_id)
            self._set_job(job_id, status="completed", progress=100,
                          completed_at=time.time(), result={
                              "alerts": result["new_alerts"],
                              "flows": result["new_flows"],
                              "performance": result["performance"],
                          })
            self._emit({"type": "job_completed", "job_id": job_id,
                        "status": "completed", "alerts": result["new_alerts"]})
        except Exception as exc:
            self._set_job(job_id, status="failed", progress=100,
                          completed_at=time.time(), error=str(exc))
            self._emit({"type": "job_failed", "job_id": job_id,
                        "status": "failed", "error": str(exc)})
        finally:
            if not keep:
                Path(path).unlink(missing_ok=True)

    def job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            value = self._jobs.get(job_id)
            return dict(value) if value else None

    def _publish(self, alerts: list[Any], now: float, capture: str) -> list[dict[str, Any]]:
        """Seal alerts, then show them. Nothing reaches the console unsealed."""
        if not alerts:
            return []
        ids = self._store.seal([a.bundle for a in alerts], now)
        records = [self._alert_record(a, ev, capture) for a, ev in zip(alerts, ids)]
        evidence = [{"id": r["evidence_id"], "alert_id": r["id"], "threat": r["threat"],
                     "status": "SEALED", "ts": r["ts"], "sha256": a.bundle.digest()}
                    for r, a in zip(records, alerts)]
        incidents = correlate(records, evidence, capture)
        self._storage.add_records("alerts", records, "id")
        self._storage.add_records("evidence", evidence, "id")
        self._storage.add_records("incidents", incidents, "incident_id")
        with self._lock:
            self._alerts = (records + self._alerts)[:MAX_ALERTS_SHOWN]
            self._evidence = (evidence + self._evidence)[:MAX_ALERTS_SHOWN]
            self._incidents = (incidents + self._incidents)[:MAX_ALERTS_SHOWN]
            self._updated_at = time.time()
        news = [r for r in records if not self.expected.covers(r)]
        if news:
            self._emit({"type": "alerts_updated", "count": len(news), "capture": capture,
                        "top": max(news, key=lambda r: r["confidence"])["title"]})
        return records

    def _remember(self) -> None:
        """What the console shows besides alerts, so a restart does not blank it."""
        with self._lock:
            now = {"id": "latest", "stats": self._stats, "coverage": self._coverage,
                   "triage": self._triage.report(), "windows": self._windows}
        self._storage.replace_records("latest", [now], "id")

    def _keep_flows(self, flows: list[Any]) -> None:
        records: dict[str, dict[str, Any]] = {}
        for f in heapq.nlargest(MAX_FLOWS_SHOWN, flows, key=lambda f: f.bytes):
            new = self._flow_record(f)
            old = records.setdefault(new["id"], new)
            if old is not new:              # one connection seen in several windows
                old["packets"] += new["packets"]
                old["bytes"] += new["bytes"]
                old["start_ts"] = min(old["start_ts"], new["start_ts"])
                old["end_ts"] = max(old["end_ts"], new["end_ts"])
                old["duration_s"] = round(old["end_ts"] - old["start_ts"], 3)
        with self._lock:
            self._flows = list(records.values())

    def analyze_file(self, path: str, source: str | None = None,
                     job_id: str | None = None) -> dict[str, Any]:
        started = time.perf_counter()
        capture = source or os.path.basename(path)
        coverage, found, total, biggest = Coverage(), [], 0, []

        def window(flows: list[Any], now: float) -> None:
            nonlocal total, biggest
            coverage.add(flows)
            total += len(flows)
            biggest = heapq.nlargest(MAX_FLOWS_SHOWN, biggest + flows, key=lambda f: f.bytes)

        an = Analyzer(Pipeline(sensor_id=SENSOR_ID), window_s=FILE_WINDOW_S, on_window=window, triage=Triage(),
                      on_alerts=lambda alerts, now: found.extend(alerts))
        size, told = max(1, os.path.getsize(path)), 0.0
        for packet in read_pcap(path, backend="auto"):
            an.add_packet(packet)
            if job_id and an.packets % 20_000 == 0 and time.perf_counter() - told > 0.5:
                told = time.perf_counter()
                self._set_job(job_id, packets_processed=an.packets,
                              progress=min(85, 5 + int(80 * an.packets * 400 / size)))
        an.finish()
        if job_id:
            self._set_job(job_id, progress=90, packets_processed=an.packets, flows_detected=total)
        records = self._publish(found, an.clock + 1.0, capture)
        self._keep_flows(biggest)
        elapsed = max(time.perf_counter() - started, 0.000001)
        with self._lock:
            self._storage.replace_records("flows", self._flows, "id")
            self._windows += an.windows
            self._coverage = coverage.report()
            self._triage, self._remembered = an.triage, None
            self._stats = {"packets": an.packets, "records": an.records, "flows": total,
                           "span_s": round(an.clock - (an.first_ts or 0.0), 2), "source": capture}
            self._performance = {"processing_seconds": round(elapsed, 4),
                                 "packets_per_second": round(an.packets / elapsed, 2),
                                 "flows_per_second": round(total / elapsed, 2),
                                 "last_job_id": job_id}
            if job_id:
                self._jobs[job_id]["performance"] = dict(self._performance)
            self._updated_at = time.time()
        self._remember()
        return {**self.snapshot(), "new_alerts": len(records), "new_flows": total}

    # ---- live ----------------------------------------------------------------
    def start_live(self, source: Any, window_s: float = 300.0, peek_s: float = 10.0,
                   repeat_s: float = 3600.0) -> None:
        """Feed a halfsight.sources.Source into the console until it stops."""
        if self._live_thread and self._live_thread.is_alive():
            raise RuntimeError("a live source is already running")
        coverage = Coverage()

        def window(flows: list[Any], now: float) -> None:
            coverage.add(flows)
            self._keep_flows(flows)
            with self._lock:
                self._windows += 1
                self._coverage = coverage.report()
                self._stats.update(flows=self._stats["flows"] + len(flows), packets=an.packets, records=an.records)
            self._remember()

        an = Analyzer(Pipeline(sensor_id=SENSOR_ID), window_s=window_s, peek_s=peek_s, repeat_s=repeat_s,
                      on_window=window, triage=Triage(),
                      on_alerts=lambda alerts, now: self._publish(alerts, now, source.name))
        with self._lock:
            self._stats = {"packets": 0, "records": 0, "flows": 0, "span_s": 0.0, "source": source.name}
            self._triage, self._remembered = an.triage, None
            self._live = {"source": source.name, "running": True, "error": None,
                          "started_at": time.time(), "analyzer": an}

        def work() -> None:
            try:
                source.run(an)
            except Exception as exc:            # a dead sensor must not look like a quiet network
                source.error = f"{type(exc).__name__}: {exc}"
            with self._lock:
                self._live.update(running=False, error=source.error, stopped_at=time.time())
            self._emit({"type": "live_stopped", "status": source.error or "finished"})

        self._live_source = source
        self._live_thread = threading.Thread(target=work, daemon=True, name="cyclops-live")
        self._live_thread.start()

    def stop_live(self) -> None:
        if self._live_thread and self._live_thread.is_alive():
            self._live_source.stop()
            self._live_thread.join(10)

    def _live_status(self) -> dict[str, Any] | None:
        if self._live is None:
            return None
        an = self._live["analyzer"]
        return {**{k: v for k, v in self._live.items() if k != "analyzer"},
                "packets": an.packets, "records": an.records, "windows": an.windows,
                "windows_cut_short": an.cut_short, "flows_open": len(an.table.flows),
                "clock": an.clock}

    def analyze_bytes(self, filename: str, payload: bytes) -> dict[str, Any]:
        suffix = Path(filename).suffix.lower() or ".pcap"
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as capture:
            capture.write(payload)
            temp_path = capture.name
        try:
            return self.analyze_file(temp_path, source=filename)
        finally:
            os.unlink(temp_path)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {"updated_at": self._updated_at, "stats": dict(self._stats),
                    "alerts": list(self._alerts), "flows": list(self._flows),
                    "evidence": list(self._evidence),
                    "incidents": list(self._incidents),
                    "coverage": self._coverage, "live": self._live_status(),
                    "performance": dict(self._performance),
                    "ledger": self._store.summary()}

    def page(self, name: str, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        limit = max(1, min(limit, 200))
        with self._lock:
            values = list(getattr(self, f"_{name}"))
        if name == "alerts":
            values = self.expected.mark(values)
        return {"items": values[offset:offset + limit], "offset": offset,
                "limit": limit, "total": len(values),
                "next_offset": offset + limit if offset + limit < len(values) else None}

    def verify_evidence(self, evidence_id: str) -> dict[str, Any] | None:
        shown = self._storage.load_record("alerts", evidence_id.replace("EV", "ALT"))
        return self._store.verify(evidence_id, shown)

    def proof(self, evidence_id: str) -> dict[str, Any] | None:
        return self._store.proof(evidence_id)

    def ledger_headers(self) -> list[dict[str, Any]]:
        return self._store.headers()

    def audit(self) -> dict[str, Any]:
        return self._store.audit()

    def knows_head(self, head: str) -> bool:
        return self._store.contains_head(head)

    def job_counts(self) -> dict[str, int]:
        with self._lock:
            counts = {"queued": 0, "processing": 0, "completed": 0, "failed": 0}
            for job in self._jobs.values():
                counts[job["status"]] = counts.get(job["status"], 0) + 1
            return counts

    def _detectors(self) -> list[dict[str, Any]]:
        """What each detector has actually done, not a row of green lights."""
        with self._lock:
            raised = Counter(a["detector"] for a in self._alerts)
            return [{"name": name, "looks_for": what, "windows_checked": self._windows,
                     "alerts": raised[label]} for name, (label, what) in DETECTORS.items()]

    def status(self) -> dict[str, Any]:
        state = self.snapshot()
        stats, live = state["stats"], state["live"]
        if live and stats["source"] == live["source"]:
            stats.update(packets=live["packets"], records=live["records"])
        return {"service": "cyclops-api", "status": "online",
                "engine": MODEL_ID, "engine_version": MODEL_VERSION,
                "sensor_id": state["ledger"]["sensor_id"],
                "updated_at": state["updated_at"], "stats": stats,
                "performance": state["performance"], "jobs": self.job_counts(),
                "home": [str(n) for n in HomeNet().configured], "triage": self._remembered or self._triage.report(),
                "live": live, "coverage": state["coverage"], "detectors": self._detectors(),
                "metrics": {"packets_processed": stats["packets"],
                            "flows_created": stats["flows"],
                            "alerts_generated": len(state["alerts"]),
                            "incidents_created": len(state["incidents"]),
                            "processing": {"packets_per_second": state["performance"]["packets_per_second"],
                                            "flows_per_second": state["performance"]["flows_per_second"]}},
                "storage": {"backend": self._storage.backend, "persistent": True},
                "ledger": state["ledger"]}
