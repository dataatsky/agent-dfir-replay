"""W3C Trace Context + HMAC-SHA256 authenticated DFIR taint propagation.

Byte-for-byte compatible with Go's internal/telemetry/w3c.go.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import os
import re
import secrets
from typing import Any, Dict, List, Mapping, MutableMapping, Optional, Tuple

_HEX2_RE = re.compile(r"^[0-9a-fA-F]{2}$")
_HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")

TRUST_UNTRUSTED_EXTERNAL = "untrusted_external"
TRUST_INTERNAL_TRUSTED = "internal_trusted"
TRUST_PRIVILEGED_EGRESS = "privileged_egress"


@dataclasses.dataclass
class SpanContext:
    trace_id: str
    span_id: str
    principal: str = ""
    trust_level: str = TRUST_INTERNAL_TRUSTED
    taint_inherited: bool = False
    oauth_scopes: List[str] = dataclasses.field(default_factory=list)

    @classmethod
    def new_root(
        cls,
        principal: str = "",
        trust_level: str = TRUST_INTERNAL_TRUSTED,
        taint_inherited: bool = False,
        oauth_scopes: Optional[List[str]] = None,
    ) -> "SpanContext":
        return cls(
            trace_id=secrets.token_hex(16),
            span_id=secrets.token_hex(8),
            principal=principal,
            trust_level=trust_level,
            taint_inherited=taint_inherited,
            oauth_scopes=list(oauth_scopes or []),
        )


def _normalize_hex(val: str, target_len: int) -> str:
    clean = "".join(c for c in val.lower() if c in "0123456789abcdef")
    if len(clean) > target_len:
        return clean[-target_len:]
    return clean.zfill(target_len)


def _compute_mac(traceparent: str, body: str, secret: str) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        f"{traceparent}|{body}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest[:32]


def format_traceparent(sc: SpanContext) -> str:
    return f"00-{_normalize_hex(sc.trace_id, 32)}-{_normalize_hex(sc.span_id, 16)}-01"


def format_tracestate(sc: SpanContext, secret: Optional[str] = None) -> str:
    if secret is None:
        secret = os.environ.get("DFIR_TRACESTATE_SECRET", "")
    taint = "1" if sc.taint_inherited else "0"
    trust = sc.trust_level or TRUST_INTERNAL_TRUSTED
    p_hex = sc.principal.encode("utf-8").hex()
    s_hex = ",".join(sc.oauth_scopes).encode("utf-8").hex()
    body = f"taint:{taint};trust:{trust};p:{p_hex};s:{s_hex}"
    if secret:
        tp = format_traceparent(sc)
        mac = _compute_mac(tp, body, secret)
        return f"dfir={body};mac:{mac}"
    return f"dfir={body}"


def parse_trace_context(
    traceparent: str,
    tracestate: str = "",
    secret: Optional[str] = None,
) -> Optional[SpanContext]:
    if secret is None:
        secret = os.environ.get("DFIR_TRACESTATE_SECRET", "")
    tp = traceparent.strip()
    parts = tp.split("-")
    if len(parts) != 4:
        return None
    if not _HEX2_RE.match(parts[0]) or parts[0].lower() == "ff":
        return None
    if not _HEX32_RE.match(parts[1]) or not _HEX16_RE.match(parts[2]) or not _HEX2_RE.match(parts[3]):
        return None
    if parts[1] == "0" * 32 or parts[2] == "0" * 16:
        return None

    sc = SpanContext(
        trace_id=parts[1].lower(),
        span_id=parts[2].lower(),
        trust_level=TRUST_INTERNAL_TRUSTED,
    )

    dfir_val = ""
    for entry in tracestate.split(","):
        entry = entry.strip()
        if entry.startswith("dfir="):
            dfir_val = entry[len("dfir=") :]
            break

    if secret:
        idx = dfir_val.rfind(";mac:")
        body, got_mac = (dfir_val[:idx], dfir_val[idx + 5 :]) if idx >= 0 else (dfir_val, "")
        expected = _compute_mac(tp, body, secret)
        if not got_mac or not hmac.compare_digest(got_mac.lower(), expected):
            sc.trust_level = TRUST_UNTRUSTED_EXTERNAL
            sc.taint_inherited = True
            return sc
        dfir_val = body

    if not dfir_val:
        return sc

    for pair in dfir_val.split(";"):
        if ":" not in pair:
            continue
        k, v = pair.split(":", 1)
        if k == "taint":
            sc.taint_inherited = v == "1" or v.lower() == "true"
        elif k == "trust":
            sc.trust_level = v
        elif k == "p" and v:
            try:
                sc.principal = bytes.fromhex(v).decode("utf-8")
            except ValueError:
                pass
        elif k == "s" and v:
            try:
                decoded = bytes.fromhex(v).decode("utf-8")
                if decoded:
                    sc.oauth_scopes = decoded.split(",")
            except ValueError:
                pass
    return sc


def inject_http_headers(
    sc: SpanContext,
    headers: MutableMapping[str, str],
    secret: Optional[str] = None,
) -> MutableMapping[str, str]:
    headers["Traceparent"] = format_traceparent(sc)
    headers["Tracestate"] = format_tracestate(sc, secret=secret)
    return headers


def extract_http_headers(
    headers: Mapping[str, str],
    secret: Optional[str] = None,
) -> Optional[SpanContext]:
    lower = {k.lower(): v for k, v in headers.items()}
    tp = lower.get("traceparent", "")
    ts = lower.get("tracestate", "")
    if not tp:
        return None
    return parse_trace_context(tp, ts, secret=secret)


def inject_mcp_meta(
    sc: SpanContext,
    meta: Optional[Dict[str, Any]] = None,
    secret: Optional[str] = None,
) -> Dict[str, Any]:
    out = dict(meta or {})
    out["traceparent"] = format_traceparent(sc)
    out["tracestate"] = format_tracestate(sc, secret=secret)
    return out


def extract_mcp_meta(
    meta: Mapping[str, Any],
    secret: Optional[str] = None,
) -> Optional[SpanContext]:
    tp = str(meta.get("traceparent", ""))
    ts = str(meta.get("tracestate", ""))
    if not tp:
        return None
    return parse_trace_context(tp, ts, secret=secret)
