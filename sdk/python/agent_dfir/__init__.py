"""agent-dfir: Zero-dependency forensic telemetry & W3C taint propagation SDK."""

from .w3c import (
    SpanContext,
    format_traceparent,
    format_tracestate,
    parse_trace_context,
    inject_http_headers,
    extract_http_headers,
    inject_mcp_meta,
    extract_mcp_meta,
)
from .client import DFIRClient, canonical_json_bytes, snapshot_sha256
from .callbacks import AsyncLangChainDFIRCallback, LangChainDFIRCallback, OpenAIAgentsDFIRHook

__all__ = [
    "SpanContext",
    "format_traceparent",
    "format_tracestate",
    "parse_trace_context",
    "inject_http_headers",
    "extract_http_headers",
    "inject_mcp_meta",
    "extract_mcp_meta",
    "DFIRClient",
    "canonical_json_bytes",
    "snapshot_sha256",
    "LangChainDFIRCallback",
    "AsyncLangChainDFIRCallback",
    "OpenAIAgentsDFIRHook",
]
__version__ = "0.2.0"
