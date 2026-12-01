"""Drop-in callback handlers for LangChain / LangGraph and OpenAI Agents SDK."""

from __future__ import annotations

import asyncio
import secrets
import time
from typing import Any, Dict, List, Optional

from .client import DFIRClient
from .w3c import SpanContext, TRUST_INTERNAL_TRUSTED, TRUST_UNTRUSTED_EXTERNAL


class LangChainDFIRCallback:
    """Duck-typed LangChain/LangGraph BaseCallbackHandler capturing CAS snapshots and OTLP spans."""

    def __init__(
        self,
        client: DFIRClient,
        span_ctx: Optional[SpanContext] = None,
        system_prompt: str = "",
        model: str = "unknown-model",
    ) -> None:
        self.client = client
        self.ctx = span_ctx or SpanContext.new_root(principal="langgraph-agent")
        self.system_prompt = system_prompt
        self.model = model
        self._retrieved_chunks: List[Dict[str, Any]] = []
        self._pending_span_id: str = ""
        self._pending_snapshot_ref: str = ""
        self._pending_start_ns: int = 0

    def on_retriever_end(self, documents: List[Any], **kwargs: Any) -> None:
        span_id = secrets.token_hex(8)
        ids: List[str] = []
        for idx, doc in enumerate(documents):
            meta = getattr(doc, "metadata", {}) or (doc.get("metadata", {}) if isinstance(doc, dict) else {})
            content = getattr(doc, "page_content", "") or (doc.get("content", "") if isinstance(doc, dict) else str(doc))
            cid = str(meta.get("chunk_id") or f"doc_{idx}")
            trust = str(meta.get("trust_level") or TRUST_UNTRUSTED_EXTERNAL)
            if trust == TRUST_UNTRUSTED_EXTERNAL:
                self.ctx.taint_inherited = True
            ids.append(cid)
            self._retrieved_chunks.append(
                {
                    "chunk_id": cid,
                    "source_uri": str(meta.get("source_uri") or "retriever://unknown"),
                    "document_version": str(meta.get("version") or "v1"),
                    "similarity_score": float(meta.get("score") or 0.9),
                    "trust_level": trust,
                    "content": content,
                }
            )
        self.client.record_spans(
            [
                {
                    "trace_id": self.ctx.trace_id,
                    "span_id": span_id,
                    "parent_span_id": self.ctx.span_id,
                    "name": "gen_ai.retrieval",
                    "attributes": {
                        "dfir.trust.level": TRUST_UNTRUSTED_EXTERNAL if self.ctx.taint_inherited else TRUST_INTERNAL_TRUSTED,
                        "dfir.taint.inherited": self.ctx.taint_inherited,
                        "dfir.memory.retrieved_ids": ids,
                    },
                }
            ]
        )

    def on_llm_start(self, serialized: Dict[str, Any], prompts: List[str], **kwargs: Any) -> None:
        self._pending_span_id = secrets.token_hex(8)
        self._pending_start_ns = time.time_ns()
        model = str(kwargs.get("invocation_params", {}).get("model") or serialized.get("name") or self.model)
        snap = {
            "schema_version": "dfir.cas.v1",
            "system_provider": "langchain",
            "model": model,
            "inference_params": {
                "temperature": float(kwargs.get("invocation_params", {}).get("temperature", 0.7)),
                "top_p": 1,
            },
            "system_prompt": self.system_prompt,
            "messages": [{"role": "user", "content": p} for p in prompts],
            "tools": kwargs.get("tools", []),
            "retrieved_chunks": list(self._retrieved_chunks),
        }
        self._pending_snapshot_ref = self.client.record_snapshot(snap)

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        if not self._pending_span_id:
            return
        self.client.record_spans(
            [
                {
                    "trace_id": self.ctx.trace_id,
                    "span_id": self._pending_span_id,
                    "parent_span_id": self.ctx.span_id,
                    "name": "gen_ai.chat",
                    "start_time_ns": self._pending_start_ns,
                    "end_time_ns": time.time_ns(),
                    "attributes": {
                        "dfir.context.snapshot_ref": self._pending_snapshot_ref,
                        "dfir.trust.level": self.ctx.trust_level,
                        "dfir.taint.inherited": self.ctx.taint_inherited,
                        "dfir.delegation.principal": self.ctx.principal,
                    },
                }
            ]
        )
        self._pending_span_id = ""

    def on_tool_start(self, serialized: Dict[str, Any], input_str: str, **kwargs: Any) -> None:
        tool_name = str(serialized.get("name") or "unknown_tool")
        self.client.record_spans(
            [
                {
                    "trace_id": self.ctx.trace_id,
                    "span_id": secrets.token_hex(8),
                    "parent_span_id": self.ctx.span_id,
                    "name": "tool.call",
                    "attributes": {
                        "dfir.tool.name": tool_name,
                        "dfir.tool.arguments": input_str,
                        "dfir.trust.level": self.ctx.trust_level,
                        "dfir.taint.inherited": self.ctx.taint_inherited,
                        "dfir.delegation.principal": self.ctx.principal,
                    },
                }
            ]
        )


class OpenAIAgentsDFIRHook:
    """Lightweight lifecycle hook for OpenAI Agents SDK / custom agent loops."""

    def __init__(self, client: DFIRClient, span_ctx: Optional[SpanContext] = None) -> None:
        self.client = client
        self.ctx = span_ctx or SpanContext.new_root(principal="openai-agent")

    def on_handoff(self, from_agent: str, to_agent: str, scopes: Optional[List[str]] = None) -> SpanContext:
        child = SpanContext(
            trace_id=self.ctx.trace_id,
            span_id=secrets.token_hex(8),
            principal=f"{from_agent}->{to_agent}",
            trust_level=self.ctx.trust_level,
            taint_inherited=self.ctx.taint_inherited,
            oauth_scopes=list(scopes or self.ctx.oauth_scopes),
        )
        self.client.record_spans(
            [
                {
                    "trace_id": child.trace_id,
                    "span_id": child.span_id,
                    "parent_span_id": self.ctx.span_id,
                    "name": "agent.handoff",
                    "attributes": {
                        "dfir.delegation.principal": child.principal,
                        "dfir.delegation.oauth_scopes": child.oauth_scopes,
                        "dfir.trust.level": child.trust_level,
                        "dfir.taint.inherited": child.taint_inherited,
                    },
                }
            ]
        )
        return child


class AsyncLangChainDFIRCallback:
    """Asyncio-friendly LangChain/LangGraph callback offloading forensic HTTP I/O off the event loop."""

    def __init__(
        self,
        client: DFIRClient,
        span_ctx: Optional[SpanContext] = None,
        system_prompt: str = "",
        model: str = "unknown-model",
    ) -> None:
        self._sync = LangChainDFIRCallback(client, span_ctx=span_ctx, system_prompt=system_prompt, model=model)

    @property
    def ctx(self) -> SpanContext:
        return self._sync.ctx

    async def on_retriever_end(self, documents: List[Any], **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_retriever_end, documents, **kwargs)

    async def on_llm_start(self, serialized: Dict[str, Any], prompts: List[str], **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_llm_start, serialized, prompts, **kwargs)

    async def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_llm_end, response, **kwargs)

    async def on_tool_start(self, serialized: Dict[str, Any], input_str: str, **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_tool_start, serialized, input_str, **kwargs)
