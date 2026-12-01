import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as sdk from "../src/index.mjs";
import {
  DFIRClient,
  createRootContext,
  extractHTTPHeaders,
  extractMCPMeta,
  formatTraceParent,
  formatTraceState,
  injectHTTPHeaders,
  injectMCPMeta,
  parseTraceContext,
  withDFIRMiddleware,
} from "../src/index.mjs";

test("W3C HMAC-SHA256 roundtrip and fail-closed tamper detection", () => {
  const secret = "ts-enterprise-hmac-key";
  const sc = createRootContext({
    traceId: "abcdef0123456789abcdef0123456789",
    spanId: "1122334455667788",
    principal: "router->executor",
    trustLevel: "internal_trusted",
    taintInherited: false,
    oauthScopes: ["read:docs", "send:email"],
  });

  const headers = injectHTTPHeaders(sc, {}, secret);
  const parsed = extractHTTPHeaders(headers, secret);
  assert.ok(parsed);
  assert.equal(parsed.traceId, sc.traceId);
  assert.equal(parsed.principal, "router->executor");
  assert.deepEqual(parsed.oauthScopes, ["read:docs", "send:email"]);
  assert.equal(parsed.taintInherited, false);

  // Forged signature must fail closed
  const forged = parseTraceContext(
    formatTraceParent(sc),
    formatTraceState(sc, "wrong-secret"),
    secret
  );
  assert.ok(forged);
  assert.equal(forged.taintInherited, true);
  assert.equal(forged.trustLevel, "untrusted_external");
});

test("MCP _meta injection and extraction", () => {
  const sc = createRootContext({ principal: "mcp-agent", taintInherited: true });
  const meta = injectMCPMeta(sc, { toolVersion: 2 }, "mcp-hmac");
  const out = extractMCPMeta(meta, "mcp-hmac");
  assert.ok(out);
  assert.equal(out.taintInherited, true);
  assert.equal(out.principal, "mcp-agent");
});

test("DFIRClient and withDFIRMiddleware stream to collector", async () => {
  const received = [];
  const srv = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      received.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(raw) });
      res.writeHead(200, { "Content-Type": "application/json" });
      if (req.url === "/v1/snapshots") {
        res.end(JSON.stringify({ snapshot_ref: "cas://sha256/" + "f".repeat(64) }));
      } else {
        res.end(JSON.stringify({ partialSuccess: {}, ingested: 1 }));
      }
    });
  });

  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();

  try {
    const client = new DFIRClient({
      endpoint: `http://127.0.0.1:${port}`,
      authToken: "secret-bearer",
    });
    const ctx = createRootContext({ principal: "vercel-agent", taintInherited: true });
    const wrapped = withDFIRMiddleware(client, ctx, async () => ({ ok: true }));
    const res = await wrapped({
      model: "gpt-4o",
      messages: [{ role: "user", content: "hello" }],
    });

    assert.equal(res.result.ok, true);
    assert.ok(res.snapshotRef.startsWith("cas://sha256/"));
    assert.equal(received.length, 2);
    assert.equal(received[0].url, "/v1/snapshots");
    assert.equal(received[1].url, "/v1/traces");
    assert.equal(received[0].auth, "Bearer secret-bearer");
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test("malformed W3C traceparent headers return null", () => {
  const bad = [
    "",
    "invalid",
    "00-" + "0".repeat(32) + "-1122334455667788-01",
    "00-abcdef0123456789abcdef0123456789-" + "0".repeat(16) + "-01",
    "00-gggggggggggggggggggggggggggggggg-1122334455667788-01",
  ];
  for (const h of bad) {
    assert.equal(parseTraceContext(h, "", "sec"), null);
  }
});

test("runtime exports match src/index.d.ts declarations (zero drift)", () => {
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const dts = fs.readFileSync(path.join(dir, "..", "src", "index.d.ts"), "utf8");
  for (const name of Object.keys(sdk)) {
    const pattern = new RegExp(`export\\s+(const|function|class)\\s+${name}\\b`);
    assert.match(dts, pattern, `Exported runtime symbol "${name}" is missing from src/index.d.ts`);
  }
});

test("withDFIRMiddleware records ERROR span when wrapped fn throws", async () => {
  const received = [];
  const srv = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      received.push({ url: req.url, body: JSON.parse(raw) });
      res.writeHead(200, { "Content-Type": "application/json" });
      if (req.url === "/v1/snapshots") {
        res.end(JSON.stringify({ snapshot_ref: "cas://sha256/" + "a".repeat(64) }));
      } else {
        res.end(JSON.stringify({ partialSuccess: {}, ingested: 1 }));
      }
    });
  });

  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  try {
    const client = new DFIRClient({ endpoint: `http://127.0.0.1:${port}`, timeoutMs: 2000 });
    const ctx = createRootContext({ principal: "ts-err-agent" });
    const wrapped = withDFIRMiddleware(client, ctx, async () => {
      throw new Error("provider failure");
    });
    await assert.rejects(() => wrapped({ model: "gpt-4o", messages: [] }), /provider failure/);
    assert.equal(received.length, 2);
    const span = received[1].body.resourceSpans[0].scopeSpans[0].spans[0];
    assert.equal(span.status.code, 2);
    assert.equal(span.status.message, "provider failure");
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test("extractHTTPHeaders ignores undefined values and parseTraceContext validates version/flags", () => {
  const sc = createRootContext({ principal: "hdr-agent", taintInherited: true });
  const headers = {
    traceparent: formatTraceParent(sc),
    tracestate: ["vendor=1", formatTraceState(sc, "")],
    "x-optional": undefined,
  };
  const parsed = extractHTTPHeaders(headers, "");
  assert.ok(parsed);
  assert.equal(parsed.taintInherited, true);
  assert.equal(parseTraceContext("ff-" + "1".repeat(32) + "-" + "2".repeat(16) + "-01"), null);
  assert.equal(parseTraceContext("00-" + "1".repeat(32) + "-" + "2".repeat(16) + "-zz"), null);
});
