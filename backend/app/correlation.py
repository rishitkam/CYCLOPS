"""Correlate detector alerts into explainable incident records."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .scoring import score_incident


def _host(alert: dict[str, Any]) -> str:
    source = str(alert.get("source", "unknown"))
    if source in {"", "*"}:                     # many senders: the story is about the target
        return str(alert.get("destination") or "unknown")
    if source.startswith("["):                  # [2001:db8::1]:443
        return source[1:].split("]", 1)[0]
    return source if source.count(":") > 1 else source.split(":", 1)[0]


def _timestamp(value: Any) -> str:
    return datetime.fromtimestamp(float(value), timezone.utc).isoformat()


REASONS = {
    "c2_beaconing": "Calls one outside address on a clock",
    "encrypted_c2": "Encrypted sessions that behave like an implant",
    "dga_domain": "Looks up machine-made domain names",
    "dns_tunnelling": "Moves data through DNS names",
    "port_scan": "Probes ports or hosts",
    "data_exfiltration": "Sends out far more than it gets back",
    "syn_flood": "Connection flood that never completes",
    "udp_flood": "UDP flood", "icmp_flood": "Ping flood",
    "reflection_amplification": "Flood bounced off other people's servers",
    "slowloris": "Holds a web server's connections open",
}


def correlate(alerts: list[dict[str, Any]], evidence: list[dict[str, Any]],
              capture: str = "") -> list[dict[str, Any]]:
    """Group alerts by observed source and a five-minute analysis window."""
    groups: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for alert in alerts:
        bucket = int(float(alert.get("ts", 0)) // 300)
        groups.setdefault((_host(alert), bucket), []).append(alert)

    evidence_ids = {item["id"] for item in evidence}
    incidents = []
    for index, ((host, _bucket), detections) in enumerate(sorted(groups.items()), 1):
        detections.sort(key=lambda item: float(item.get("ts", 0)))
        compact = [{"alert_id": item["id"], "detector": item["detector"],
                    "type": item["threat"], "confidence": item["confidence"],
                    "evidence_id": item.get("evidence_id")} for item in detections]
        scoring = score_incident(compact)
        timeline = [{"timestamp": _timestamp(item["ts"]), "type": item["threat"].upper(),
                     "detector": item["detector"], "alert_id": item["id"]}
                    for item in detections]
        detector_names = {item["detector"] for item in detections}
        reasons = [text for threat, text in REASONS.items()
                   if any(item["threat"] == threat for item in detections)]
        first = str(detections[0]["id"]).replace("ALT-", "").rsplit("-", 1)[0]
        incident_id = f"INC-{first}-{index}"
        incidents.append({
            "incident_id": incident_id,
            "host": host, "capture": capture, "last_ts": float(detections[-1]["ts"]),
            **scoring,
            "confidence": round(max(item["confidence"] for item in compact), 4),
            "detections": compact,
            "timeline": timeline,
            "recommendation": "Isolate this host and look at it" if scoring["severity"] in {"high", "critical"} else "Keep watching",
            "explanation": {"summary": "; ".join(reasons),
                            "reasons": reasons,
                            "supporting_detectors": sorted(detector_names)},
            "chain": ["PCAP", "FLOW", *sorted(detector_names),
                      "CORRELATION", "WIRESEAL"],
            "evidence_verified": all(item.get("evidence_id") in evidence_ids for item in compact),
        })
    return incidents
