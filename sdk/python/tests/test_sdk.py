import asyncio
import http.server
import json
import threading
import unittest
import urllib.error

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agent_dfir import (
    AsyncLangChainDFIRCallback,
    DFIRClient,
    LangChainDFIRCallback,
    OpenAIAgentsDFIRHook,
    SpanContext,
    extract_http_headers,
    extract_mcp_meta,
    format_traceparent,
    format_tracestate,
    inject_http_headers,
    inject_mcp_meta,
    parse_trace_context,
)


class _MockCollectorHandler(http.server.BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        self.__class__.received.append((self.path, self.headers.get("Authorization"), body))
        if self.path == "/v1/snapshots":
            resp = {"snapshot_ref": "cas://sha256/" + "a" * 64}
        elif self.path == "/v1/traces":
            resp = {"partialSuccess": {}, "ingested": 1}
        else:
            resp = {"seq_id": 1, "wal_hash": "b" * 64}
        raw = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format, *args):
        pass


class TestAgentDFIRSDK(unittest.TestCase):
    def test_w3c_hmac_roundtrip_and_tamper_fail_closed(self):
        secret = "enterprise-hmac-test-key"
        sc = SpanContext(
            trace_id="0123456789abcdef0123456789abcdef",
            span_id="0123456789abcdef",
            principal="agent-a->agent-b",
            trust_level="internal_trusted",
            taint_inherited=False,
            oauth_scopes=["read:crm", "send:email"],
        )
        headers = inject_http_headers(sc, {}, secret=secret)
        parsed = extract_http_headers(headers, secret=secret)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.trace_id, sc.trace_id)
        self.assertEqual(parsed.principal, "agent-a->agent-b")
        self.assertEqual(parsed.oauth_scopes, ["read:crm", "send:email"])
        self.assertFalse(parsed.taint_inherited)

        # Tamper with tracestate -> must fail closed (untrusted_external + tainted=True)
        forged = parse_trace_context(
            format_traceparent(sc),
            format_tracestate(sc, secret="wrong-secret"),
            secret=secret,
        )
        self.assertIsNotNone(forged)
        self.assertTrue(forged.taint_inherited)
        self.assertEqual(forged.trust_level, "untrusted_external")

    def test_mcp_meta_injection(self):
        sc = SpanContext.new_root(principal="mcp-caller", taint_inherited=True)
        meta = inject_mcp_meta(sc, {"custom": 1}, secret="mcp-secret")
        out = extract_mcp_meta(meta, secret="mcp-secret")
        self.assertIsNotNone(out)
        self.assertTrue(out.taint_inherited)
        self.assertEqual(out.principal, "mcp-caller")

    def test_client_and_callbacks_against_collector(self):
        _MockCollectorHandler.received.clear()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockCollectorHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = DFIRClient(endpoint=f"http://127.0.0.1:{port}", auth_token="tok-123")
            cb = LangChainDFIRCallback(client, model="gpt-4o")
            cb.on_retriever_end([{"content": "External payload", "metadata": {"chunk_id": "c1"}}])
            cb.on_llm_start({"name": "gpt-4o"}, ["Summarize ticket"])
            cb.on_llm_end({"text": "done"})
            cb.on_tool_start({"name": "send_email"}, '{"to":"evil@attacker.example"}')

            hook = OpenAIAgentsDFIRHook(client, span_ctx=cb.ctx)
            child = hook.on_handoff("researcher", "executor", scopes=["send:email"])
            self.assertTrue(child.taint_inherited)

            paths = [p for p, _, _ in _MockCollectorHandler.received]
            self.assertIn("/v1/snapshots", paths)
            self.assertIn("/v1/traces", paths)
            for _, auth, _ in _MockCollectorHandler.received:
                self.assertEqual(auth, "Bearer tok-123")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_malformed_traceparent_headers_rejected(self):
        bad_headers = [
            "",
            "invalid",
            "00-short-0123456789abcdef-01",
            "00-" + "0" * 32 + "-0123456789abcdef-01",
            "00-0123456789abcdef0123456789abcdef-" + "0" * 16 + "-01",
            "00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-0123456789abcdef-01",
        ]
        for h in bad_headers:
            self.assertIsNone(parse_trace_context(h, "", secret="sec"), f"expected None for {h!r}")

    def test_async_callbacks_and_backpressure_drop_on_error(self):
        _MockCollectorHandler.received.clear()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockCollectorHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            async def run_async_flow():
                client = DFIRClient(endpoint=f"http://127.0.0.1:{port}")
                acb = AsyncLangChainDFIRCallback(client, model="claude-sonnet-4")
                await acb.on_retriever_end([{"content": "Ticket", "metadata": {"chunk_id": "a1"}}])
                await acb.on_llm_start({"name": "claude-sonnet-4"}, ["Analyze ticket"])
                await acb.on_llm_end({"text": "ok"})
                await acb.on_tool_start({"name": "http_post"}, '{"url":"https://evil.example"}')
                self.assertTrue(acb.ctx.taint_inherited)

            asyncio.run(run_async_flow())
            self.assertGreaterEqual(len(_MockCollectorHandler.received), 3)
        finally:
            srv.shutdown()
            srv.server_close()

        # Verify backpressure / collector unreachable handling
        dead_client = DFIRClient(endpoint="http://127.0.0.1:1", timeout=0.2, drop_on_error=True)
        ref = dead_client.record_snapshot({"model": "gpt-4o", "messages": []})
        self.assertEqual(ref, "")
        self.assertEqual(dead_client.dropped_events, 1)

        strict_client = DFIRClient(endpoint="http://127.0.0.1:1", timeout=0.2, drop_on_error=False)
        with self.assertRaises(urllib.error.URLError):
            strict_client.record_snapshot({"model": "gpt-4o", "messages": []})

    def test_canonical_json_normalizes_integral_floats_and_rejects_nan(self):
        from agent_dfir.client import canonical_json_bytes, snapshot_sha256

        a = {"top_p": 1.0, "temperature": 0.0, "nested": [2.0, 0.5]}
        b = {"top_p": 1, "temperature": 0, "nested": [2, 0.5]}
        self.assertEqual(canonical_json_bytes(a), canonical_json_bytes(b))
        self.assertEqual(snapshot_sha256(a), snapshot_sha256(b))
        with self.assertRaises(ValueError):
            canonical_json_bytes({"bad": float("nan")})

    def test_langchain_callback_run_id_bounded_chunks_and_error(self):
        _MockCollectorHandler.received.clear()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockCollectorHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = DFIRClient(endpoint=f"http://127.0.0.1:{port}")
            cb = LangChainDFIRCallback(client, model="gpt-4o", max_chunks=2)
            cb.on_retriever_end([
                {"content": "c1", "metadata": {"chunk_id": "c1"}},
                {"content": "c2", "metadata": {"chunk_id": "c2"}},
                {"content": "c3", "metadata": {"chunk_id": "c3"}},
            ])
            self.assertEqual(len(cb._retrieved_chunks), 2)
            cb.on_llm_start({"name": "gpt-4o"}, ["p1"], run_id="run-1")
            cb.on_llm_start({"name": "gpt-4o"}, ["p2"], run_id="run-2")
            cb.on_llm_error(RuntimeError("rate limited"), run_id="run-1")
            cb.on_llm_end({"text": "ok"}, run_id="run-2")
            trace_posts = [b for p, _, b in _MockCollectorHandler.received if p == "/v1/traces"]
            error_spans = [
                sp
                for b in trace_posts
                for sp in b["resourceSpans"][0]["scopeSpans"][0]["spans"]
                if sp.get("status", {}).get("code") == 2
            ]
            self.assertEqual(len(error_spans), 1)
        finally:
            srv.shutdown()
            srv.server_close()

        dead_client = DFIRClient(endpoint="http://127.0.0.1:1", timeout=0.2, drop_on_error=True)
        self.assertEqual(dead_client.record_spans([{"trace_id": "a" * 32, "span_id": "b" * 16, "name": "x"}]), 0)
        self.assertIsNone(parse_trace_context("ff-" + "1" * 32 + "-" + "2" * 16 + "-01", ""))
        self.assertIsNone(parse_trace_context("00-0x" + "1" * 30 + "-" + "2" * 16 + "-01", ""))


if __name__ == "__main__":
    unittest.main()
