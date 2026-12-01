"""Zero-dependency HTTP client for streaming OTLP spans, CAS snapshots, and Memory WAL
records to a live `dfir-replay serve` collector daemon.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import urllib.request
from typing import Any, Dict, List, Optional


def _normalize_canonical(obj: Any) -> Any:
    """Recursively normalize integral floats to ints to match Go store.CanonicalJSON."""
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"non-finite float not permitted in canonical JSON: {obj!r}")
        if obj.is_integer():
            return int(obj)
        return obj
    if isinstance(obj, dict):
        return {k: _normalize_canonical(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize_canonical(v) for v in obj]
    return obj


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj into deterministic canonical UTF-8 JSON matching Go store.CanonicalJSON."""
    normalized = _normalize_canonical(obj)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def snapshot_sha256(snapshot: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(snapshot)).hexdigest()


def _to_otlp_attr(key: str, val: Any) -> Dict[str, Any]:
    if isinstance(val, bool):
        return {"key": key, "value": {"boolValue": val}}
    if isinstance(val, int):
        return {"key": key, "value": {"intValue": str(val)}}
    if isinstance(val, float):
        return {"key": key, "value": {"doubleValue": val}}
    if isinstance(val, dict):
        return {
            "key": key,
            "value": {
                "kvlistValue": {
                    "values": [_to_otlp_attr(str(k), v) for k, v in val.items()]
                }
            },
        }
    if isinstance(val, list):
        return {
            "key": key,
            "value": {
                "arrayValue": {
                    "values": [_to_otlp_attr("", item)["value"] for item in val]
                }
            },
        }
    return {"key": key, "value": {"stringValue": str(val)}}


class DFIRClient:
    """Streams live OpenTelemetry traces, ContextSnapshots, and Memory WAL records to dfir-replay serve."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:4318",
        auth_token: Optional[str] = None,
        service_name: str = "python-ai-agent",
        timeout: float = 10.0,
        drop_on_error: bool = False,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.auth_token = auth_token
        self.service_name = service_name
        self.timeout = timeout
        self.drop_on_error = drop_on_error
        self.dropped_events: int = 0

    def _post_json(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        req = urllib.request.Request(
            f"{self.endpoint}{path}",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                return json.loads(resp.read().decode("utf-8"))
        except Exception:
            if self.drop_on_error:
                self.dropped_events += 1
                return {}
            raise

    def record_snapshot(self, snapshot: Dict[str, Any]) -> str:
        """Upload a dfir.cas.v1 ContextSnapshot and return its signed cas://sha256/<hex> reference."""
        snap = dict(snapshot)
        snap.setdefault("schema_version", "dfir.cas.v1")
        snap.setdefault(
            "captured_at",
            datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        res = self._post_json("/v1/snapshots", snap)
        return str(res.get("snapshot_ref", ""))

    def record_spans(self, spans: List[Dict[str, Any]]) -> int:
        """Export one or more spans in OTLP/HTTP JSON format to /v1/traces."""
        otlp_spans = []
        now_ns = int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1e9)
        for sp in spans:
            status = sp.get("status")
            if isinstance(status, dict):
                otlp_status = status
            else:
                otlp_status = {"code": 1}
            otlp_spans.append(
                {
                    "traceId": sp["trace_id"],
                    "spanId": sp["span_id"],
                    "parentSpanId": sp.get("parent_span_id", ""),
                    "name": sp["name"],
                    "startTimeUnixNano": str(sp.get("start_time_ns", now_ns)),
                    "endTimeUnixNano": str(sp.get("end_time_ns", now_ns + 1_000_000)),
                    "attributes": [
                        _to_otlp_attr(k, v) for k, v in (sp.get("attributes") or {}).items()
                    ],
                    "status": otlp_status,
                }
            )
        payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [_to_otlp_attr("service.name", self.service_name)]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "agent-dfir-python", "version": "0.2.0"},
                            "spans": otlp_spans,
                        }
                    ],
                }
            ]
        }
        res = self._post_json("/v1/traces", payload)
        if not res:
            return 0
        return int(res.get("ingested", len(spans)))

    def record_memory_wal(
        self,
        memory_id: str,
        content: str,
        origin_trace_id: str,
        origin_span_id: str,
        source_uri: str,
        trust_level: str = "untrusted_external",
        principal: str = "",
        operation: str = "INSERT",
    ) -> Dict[str, Any]:
        """Append a signed provenance entry to the collector's Memory WAL."""
        return self._post_json(
            "/v1/memory-wal",
            {
                "memory_id": memory_id,
                "operation": operation,
                "origin_trace_id": origin_trace_id,
                "origin_span_id": origin_span_id,
                "principal": principal,
                "source_uri": source_uri,
                "trust_level": trust_level,
                "content": content,
            },
        )
