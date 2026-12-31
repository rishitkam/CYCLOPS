"""CYCLOPS REST and event WebSocket API."""
from __future__ import annotations

import asyncio
import os
import tempfile

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import eye, results
from .door import Door
from .service import CyclopsService

app = FastAPI(title="CYCLOPS API", version="0.5.0", docs_url=None, redoc_url=None,
              description="Queued passive one-way network detection API")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:3000",
                    "http://127.0.0.1:3000"], allow_credentials=False,
                    allow_methods=["GET", "POST"], allow_headers=["*"])
service = CyclopsService()
demo = eye.EyeDemo(service.store)
MAX_UPLOAD = int(os.getenv("CYCLOPS_MAX_UPLOAD_BYTES", str(1024 * 1024 * 1024)))

# Second lock on the same door: even if some markup slips past the escaping, the
# browser will not run inline scripts or talk to any other host.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; "
       "form-action 'none'; frame-ancestors 'none'")


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers.setdefault("Cache-Control", "no-cache")    # ask first, or an upgrade shows yesterday's page
    return response


app.add_middleware(Door, password=os.getenv("CYCLOPS_PASSWORD", ""))      # added last, so it stands outermost


@app.get("/api/status")
def get_status():
    return service.status()


@app.get("/api/alerts")
def get_alerts(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    return service.page("alerts", limit, offset)


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    alert = next((item for item in service.snapshot()["alerts"]
                  if item["id"] == alert_id), None)
    if alert is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return alert


class Reason(BaseModel):
    reason: str = Field(min_length=3, max_length=300)


@app.post("/api/alerts/{alert_id}/expect", status_code=201)
def expect_alert(alert_id: str, body: Reason):
    """This one is normal here. Needs a reason, and the reason goes into the ledger."""
    return service.expected.expect(get_alert(alert_id), body.reason.strip())


@app.get("/api/rules")
def get_rules():
    return {"rules": service.expected.rules()}


@app.post("/api/rules/{rule_id}/drop")
def drop_rule(rule_id: str, body: Reason):
    rule = service.expected.drop(rule_id, body.reason.strip())
    if rule is None:
        raise HTTPException(404, "no such rule in force")
    return rule


@app.get("/api/flows")
def get_flows(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    return service.page("flows", limit, offset)


@app.get("/api/flows/{flow_id:path}")
def get_flow(flow_id: str):
    flow = next((item for item in service.snapshot()["flows"]
                 if item["id"] == flow_id), None)
    if flow is None:
        raise HTTPException(status_code=404, detail="flow not found")
    return flow


@app.get("/api/evidence")
def get_evidence(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    return service.page("evidence", limit, offset)


@app.get("/api/evidence/{evidence_id}")
def get_evidence_item(evidence_id: str):
    evidence = next((item for item in service.snapshot()["evidence"]
                     if item["id"] == evidence_id), None)
    if evidence is None:
        raise HTTPException(status_code=404, detail="evidence not found")
    return evidence


@app.get("/api/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id: str):
    evidence = service.verify_evidence(evidence_id)
    if evidence is None:
        raise HTTPException(status_code=404, detail="evidence not found")
    return evidence


@app.get("/api/evidence/{evidence_id}/proof")
def get_proof(evidence_id: str):
    proof = service.proof(evidence_id)
    if proof is None:
        raise HTTPException(status_code=404, detail="evidence not found")
    return proof


@app.get("/api/ledger/headers")
def get_ledger_headers():
    """What a phone needs to recompute the chain, and what we find when we re-read the records behind it."""
    return {"headers": service.ledger_headers(), "audit": service.audit()}


@app.get("/api/ledger/check")
def check_ledger_head(head: str = Query(pattern="^[0-9a-f]{64}$")):
    """Was this fingerprint, noted earlier, ever the head of our ledger?"""
    return {"head": head, "known": service.knows_head(head)}


@app.get("/api/incidents")
def get_incidents(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    return service.page("incidents", limit, offset)


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str):
    incident = next((item for item in service.snapshot()["incidents"]
                     if item["incident_id"] == incident_id), None)
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    return incident


@app.get("/api/incidents/{incident_id}/explanation")
def get_incident_explanation(incident_id: str):
    incident = get_incident(incident_id)
    return {"incident_id": incident_id, **incident["explanation"]}


@app.get("/api/metrics")
def get_metrics():
    return service.status()["metrics"]


async def _save(file: UploadFile, limit: int) -> tuple[str, str]:
    """Upload to a temporary file. Returns (path, name); the caller deletes the file."""
    name = os.path.basename(file.filename or "capture.pcap")
    if not name.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(415, "only .pcap and .pcapng files are supported")
    with tempfile.NamedTemporaryFile(suffix=os.path.splitext(name)[1].lower(), delete=False) as out:
        try:
            total = 0
            while chunk := await file.read(1024 * 1024):
                total += len(chunk)
                if total > limit:
                    raise HTTPException(413, "capture exceeds upload limit")
                out.write(chunk)
            if not total:
                raise HTTPException(400, "uploaded capture is empty")
        except BaseException:
            os.unlink(out.name)
            raise
    return out.name, name


@app.post("/api/pcap/upload")
async def upload_pcap(file: UploadFile = File(...)):
    path, name = await _save(file, MAX_UPLOAD)
    return JSONResponse(status_code=202, content={"job_id": service.submit_file(path, name),
                                                  "status": "queued"})


@app.get("/api/results")
def get_results():
    """Measured numbers from eval/results, for the results page."""
    return results.summary()


@app.get("/api/samples")
def get_samples():
    return {"samples": eye.samples()}


@app.post("/api/samples/{name}/analyze", status_code=202)
def analyze_sample(name: str):
    path = eye.sample_path(name)
    if path is None:
        raise HTTPException(404, "no such sample")
    return {"job_id": service.submit_file(str(path), name, keep=True), "status": "queued"}


@app.post("/api/eye")
async def cover_one_eye(file: UploadFile | None = File(None), sample: str = Form(""),
                        keep: str = Form("caller", pattern="^(caller|server)$")):
    """Hide half of a two-way capture and rebuild it. The truth is a separate request."""
    if file is not None:
        path, name = await _save(file, min(MAX_UPLOAD, 200 * 1024 * 1024))
    else:
        found = eye.sample_path(sample)
        if found is None:
            raise HTTPException(404, "no such sample")
        path, name = str(found), sample
    try:
        return await run_in_threadpool(demo.cover, path, name, keep)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    finally:
        if file is not None:
            os.unlink(path)


@app.get("/api/eye/{demo_id}/truth")
def uncover(demo_id: str):
    truth = demo.truth(demo_id)
    if truth is None:
        raise HTTPException(404, "that demo is no longer in memory, run it again")
    return truth


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    job = service.job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="job not found")
    return job


@app.websocket("/api/live")
async def live(websocket: WebSocket):
    await websocket.accept()
    loop = asyncio.get_running_loop()
    events: asyncio.Queue[dict[str, object]] = asyncio.Queue()

    def receive_event(event: dict[str, object]) -> None:
        loop.call_soon_threadsafe(events.put_nowait, event)

    service.subscribe(receive_event)
    await websocket.send_json({"type": "ready", "event": "READY",
                               "data": {"status": "connected"}})
    try:
        while True:
            receive_task = asyncio.create_task(websocket.receive_text())
            event_task = asyncio.create_task(events.get())
            done, pending = await asyncio.wait({receive_task, event_task},
                                               return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            finished = done.pop().result()
            if isinstance(finished, dict):
                await websocket.send_json(finished)
            elif finished.lower() in {"ping", "snapshot"}:
                await websocket.send_json({"type": "health", "event": "HEALTH",
                                           "data": service.status()})
    except Exception:
        await websocket.close()
    finally:
        service.unsubscribe(receive_event)


# --- Static frontend (served at / so the whole app is one container) -----------
# Mounted LAST so it never shadows the /api/* routes above.
from pathlib import Path  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402

_FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
if _FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(_FRONTEND_DIR), html=True), name="frontend")
