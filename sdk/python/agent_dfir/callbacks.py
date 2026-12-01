"""Drop-in callback handlers for LangChain / LangGraph and OpenAI Agents SDK."""

from __future__ import annotations

import asyncio
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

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
        max_chunks: int = 256,
    ) -> None:
        self.client = client
        self.ctx = span_ctx or SpanContext.new_root(principal="langgraph-agent")
        self.system_prompt = system_prompt
        self.model = model
        self._lock = threading.Lock()
        self._max_chunks = max(1, int(max_chunks))
        self._retrieved_chunks: List[Dict[str, Any]] = []
        self._pending: Dict[str, Tuple[str, str, int]] = {}

    @staticmethod
    def _run_key(kwargs: Dict[str, Any]) -> str:
        run_id = kwargs.get("run_id")
        return str(run_id) if run_id is not None else "__default__"

    def on_retriever_end(self, documents: List[Any], **kwargs: Any) -> None:
        span_id = secrets.token_hex(8)
        ids: List[str] = []
        new_chunks: List[Dict[str, Any]] = []
        tainted_doc = False
        for idx, doc in enumerate(documents):
            meta = getattr(doc, "metadata", {}) or (doc.get("metadata", {}) if isinstance(doc, dict) else {})
            content = getattr(doc, "page_content", "") or (doc.get("content", "") if isinstance(doc, dict) else str(doc))
            cid = str(meta.get("chunk_id") or f"doc_{idx}")
            trust = str(meta.get("trust_level") or TRUST_UNTRUSTED_EXTERNAL)
            if trust == TRUST_UNTRUSTED_EXTERNAL:
                tainted_doc = True
            ids.append(cid)
            new_chunks.append(
                {
                    "chunk_id": cid,
                    "source_uri": str(meta.get("source_uri") or "retriever://unknown"),
                    "document_version": str(meta.get("version") or "v1"),
                    "similarity_score": float(meta.get("score") or 0.9),
                    "trust_level": trust,
                    "content": content,
                }
            )
        with self._lock:
            if tainted_doc:
                self.ctx.taint_inherited = True
            self._retrieved_chunks.extend(new_chunks)
            if len(self._retrieved_chunks) > self._max_chunks:
                self._retrieved_chunks = self._retrieved_chunks[-self._max_chunks :]
            trace_id = self.ctx.trace_id
            parent_span_id = self.ctx.span_id
            taint_inherited = self.ctx.taint_inherited

        self.client.record_spans(
            [
                {
                    "trace_id": trace_id,
                    "span_id": span_id,
                    "parent_span_id": parent_span_id,
                    "name": "gen_ai.retrieval",
                    "attributes": {
                        "dfir.trust.level": TRUST_UNTRUSTED_EXTERNAL if taint_inherited else TRUST_INTERNAL_TRUSTED,
                        "dfir.taint.inherited": taint_inherited,
                        "dfir.memory.retrieved_ids": ids,
                    },
                }
            ]
        )

    def on_llm_start(self, serialized: Dict[str, Any], prompts: List[str], **kwargs: Any) -> None:
        span_id = secrets.token_hex(8)
        start_ns = time.time_ns()
        run_key = self._run_key(kwargs)
        model = str(kwargs.get("invocation_params", {}).get("model") or serialized.get("name") or self.model)
        with self._lock:
            chunks_snapshot = list(self._retrieved_chunks)
            self._retrieved_chunks.clear()
            self._pending[run_key] = (span_id, "", start_ns)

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
            "retrieved_chunks": chunks_snapshot,
        }
        snapshot_ref = self.client.record_snapshot(snap)
        with self._lock:
            if run_key in self._pending and self._pending[run_key][0] == span_id:
                self._pending[run_key] = (span_id, snapshot_ref, start_ns)

    def _pop_pending(self, kwargs: Dict[str, Any]) -> Optional[Tuple[str, str, int]]:
        run_key = self._run_key(kwargs)
        with self._lock:
            entry = self._pending.pop(run_key, None)
            if entry is None and run_key == "__default__" and self._pending:
                first_key = next(iter(self._pending))
                entry = self._pending.pop(first_key)
            return entry

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        pending = self._pop_pending(kwargs)
        if not pending:
            return
        span_id, snapshot_ref, start_ns = pending
        with self._lock:
            trace_id = self.ctx.trace_id
            parent_span_id = self.ctx.span_id
            trust_level = self.ctx.trust_level
            taint_inherited = self.ctx.taint_inherited
            principal = self.ctx.principal

        self.client.record_spans(
            [
                {
                    "trace_id": trace_id,
                    "span_id": span_id,
                    "parent_span_id": parent_span_id,
                    "name": "gen_ai.chat",
                    "start_time_ns": start_ns,
                    "end_time_ns": time.time_ns(),
                    "attributes": {
                        "dfir.context.snapshot_ref": snapshot_ref,
                        "dfir.trust.level": trust_level,
                        "dfir.taint.inherited": taint_inherited,
                        "dfir.delegation.principal": principal,
                    },
                }
            ]
        )

    def on_llm_error(self, error: BaseException, **kwargs: Any) -> None:
        pending = self._pop_pending(kwargs)
        if not pending:
            return
        span_id, snapshot_ref, start_ns = pending
        with self._lock:
            trace_id = self.ctx.trace_id
            parent_span_id = self.ctx.span_id
            trust_level = self.ctx.trust_level
            taint_inherited = self.ctx.taint_inherited
            principal = self.ctx.principal

        self.client.record_spans(
            [
                {
                    "trace_id": trace_id,
                    "span_id": span_id,
                    "parent_span_id": parent_span_id,
                    "name": "gen_ai.chat",
                    "start_time_ns": start_ns,
                    "end_time_ns": time.time_ns(),
                    "status": {"code": 2, "message": str(error)},
                    "attributes": {
                        "dfir.context.snapshot_ref": snapshot_ref,
                        "dfir.trust.level": trust_level,
                        "dfir.taint.inherited": taint_inherited,
                        "dfir.delegation.principal": principal,
                        "error": str(error),
                    },
                }
            ]
        )

    def on_tool_start(self, serialized: Dict[str, Any], input_str: str, **kwargs: Any) -> None:
        tool_name = str(serialized.get("name") or "unknown_tool")
        with self._lock:
            trace_id = self.ctx.trace_id
            parent_span_id = self.ctx.span_id
            trust_level = self.ctx.trust_level
            taint_inherited = self.ctx.taint_inherited
            principal = self.ctx.principal

        self.client.record_spans(
            [
                {
                    "trace_id": trace_id,
                    "span_id": secrets.token_hex(8),
                    "parent_span_id": parent_span_id,
                    "name": "tool.call",
                    "attributes": {
                        "dfir.tool.name": tool_name,
                        "dfir.tool.arguments": input_str,
                        "dfir.trust.level": trust_level,
                        "dfir.taint.inherited": taint_inherited,
                        "dfir.delegation.principal": principal,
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
        if self.ctx.principal:
            principal = f"{self.ctx.principal} -> {to_agent}"
        else:
            principal = f"{from_agent} -> {to_agent}"
        child = SpanContext(
            trace_id=self.ctx.trace_id,
            span_id=secrets.token_hex(8),
            principal=principal,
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
        max_chunks: int = 256,
    ) -> None:
        self._sync = LangChainDFIRCallback(
            client,
            span_ctx=span_ctx,
            system_prompt=system_prompt,
            model=model,
            max_chunks=max_chunks,
        )

    @property
    def ctx(self) -> SpanContext:
        return self._sync.ctx

    async def on_retriever_end(self, documents: List[Any], **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_retriever_end, documents, **kwargs)

    async def on_llm_start(self, serialized: Dict[str, Any], prompts: List[str], **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_llm_start, serialized, prompts, **kwargs)

    async def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_llm_end, response, **kwargs)

    async def on_llm_error(self, error: BaseException, **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_llm_error, error, **kwargs)

    async def on_tool_start(self, serialized: Dict[str, Any], input_str: str, **kwargs: Any) -> None:
        await asyncio.to_thread(self._sync.on_tool_start, serialized, input_str, **kwargs)
