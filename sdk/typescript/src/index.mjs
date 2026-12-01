import crypto from "node:crypto";

export const TRUST_UNTRUSTED_EXTERNAL = "untrusted_external";
export const TRUST_INTERNAL_TRUSTED = "internal_trusted";
export const TRUST_PRIVILEGED_EGRESS = "privileged_egress";

function normalizeHex(val, targetLen) {
  const clean = String(val || "").toLowerCase().replace(/[^0-9a-f]/g, "");
  if (clean.length > targetLen) return clean.slice(-targetLen);
  return clean.padStart(targetLen, "0");
}

function computeMac(traceparent, body, secret) {
  return crypto
    .createHmac("sha256", secret)
    .update(`${traceparent}|${body}`)
    .digest("hex")
    .slice(0, 32);
}

export function createRootContext(opts = {}) {
  return {
    traceId: opts.traceId || crypto.randomBytes(16).toString("hex"),
    spanId: opts.spanId || crypto.randomBytes(8).toString("hex"),
    principal: opts.principal || "",
    trustLevel: opts.trustLevel || TRUST_INTERNAL_TRUSTED,
    taintInherited: Boolean(opts.taintInherited),
    oauthScopes: Array.isArray(opts.oauthScopes) ? [...opts.oauthScopes] : [],
  };
}

export function formatTraceParent(sc) {
  return `00-${normalizeHex(sc.traceId, 32)}-${normalizeHex(sc.spanId, 16)}-01`;
}

export function formatTraceState(sc, secret = process.env.DFIR_TRACESTATE_SECRET || "") {
  const taint = sc.taintInherited ? "1" : "0";
  const trust = sc.trustLevel || TRUST_INTERNAL_TRUSTED;
  const pHex = Buffer.from(sc.principal || "", "utf8").toString("hex");
  const sHex = Buffer.from((sc.oauthScopes || []).join(","), "utf8").toString("hex");
  const body = `taint:${taint};trust:${trust};p:${pHex};s:${sHex}`;
  if (secret) {
    const tp = formatTraceParent(sc);
    const mac = computeMac(tp, body, secret);
    return `dfir=${body};mac:${mac}`;
  }
  return `dfir=${body}`;
}

export function parseTraceContext(traceParent, traceState = "", secret = process.env.DFIR_TRACESTATE_SECRET || "") {
  const tp = String(traceParent || "").trim();
  const parts = tp.split("-");
  if (parts.length !== 4) return null;
  if (!/^[0-9a-fA-F]{2}$/.test(parts[0]) || parts[0].toLowerCase() === "ff") return null;
  if (!/^[0-9a-fA-F]{32}$/.test(parts[1]) || !/^[0-9a-fA-F]{16}$/.test(parts[2])) return null;
  if (!/^[0-9a-fA-F]{2}$/.test(parts[3])) return null;
  if (/^0+$/.test(parts[1]) || /^0+$/.test(parts[2])) return null;

  const sc = {
    traceId: parts[1].toLowerCase(),
    spanId: parts[2].toLowerCase(),
    principal: "",
    trustLevel: TRUST_INTERNAL_TRUSTED,
    taintInherited: false,
    oauthScopes: [],
  };

  let dfirVal = "";
  for (const entry of String(traceState || "").split(",")) {
    const trimmed = entry.trim();
    if (trimmed.startsWith("dfir=")) {
      dfirVal = trimmed.slice(5);
      break;
    }
  }

  if (secret) {
    const idx = dfirVal.lastIndexOf(";mac:");
    const body = idx >= 0 ? dfirVal.slice(0, idx) : dfirVal;
    const gotMac = idx >= 0 ? dfirVal.slice(idx + 5).toLowerCase() : "";
    const expected = computeMac(tp, body, secret);
    const gotBuf = Buffer.from(gotMac, "utf8");
    const expBuf = Buffer.from(expected, "utf8");
    if (!gotMac || gotBuf.length !== expBuf.length || !crypto.timingSafeEqual(gotBuf, expBuf)) {
      sc.trustLevel = TRUST_UNTRUSTED_EXTERNAL;
      sc.taintInherited = true;
      return sc;
    }
    dfirVal = body;
  }

  if (!dfirVal) return sc;

  for (const pair of dfirVal.split(";")) {
    const sep = pair.indexOf(":");
    if (sep < 0) continue;
    const k = pair.slice(0, sep);
    const v = pair.slice(sep + 1);
    if (k === "taint") {
      sc.taintInherited = v === "1" || v.toLowerCase() === "true";
    } else if (k === "trust") {
      sc.trustLevel = v;
    } else if (k === "p" && v) {
      sc.principal = Buffer.from(v, "hex").toString("utf8");
    } else if (k === "s" && v) {
      const decoded = Buffer.from(v, "hex").toString("utf8");
      if (decoded) sc.oauthScopes = decoded.split(",");
    }
  }
  return sc;
}

export function injectHTTPHeaders(sc, headers = {}, secret) {
  return {
    ...headers,
    Traceparent: formatTraceParent(sc),
    Tracestate: formatTraceState(sc, secret),
  };
}

export function extractHTTPHeaders(headers = {}, secret) {
  const lower = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (v === undefined || v === null) continue;
    lower[k.toLowerCase()] = Array.isArray(v) ? v.join(",") : String(v);
  }
  if (!lower.traceparent) return null;
  return parseTraceContext(lower.traceparent, lower.tracestate || "", secret);
}

export function injectMCPMeta(sc, meta = {}, secret) {
  return {
    ...meta,
    traceparent: formatTraceParent(sc),
    tracestate: formatTraceState(sc, secret),
  };
}

export function extractMCPMeta(meta = {}, secret) {
  if (!meta || !meta.traceparent) return null;
  return parseTraceContext(meta.traceparent, meta.tracestate || "", secret);
}

function toOTLPAttr(key, val) {
  if (typeof val === "boolean") return { key, value: { boolValue: val } };
  if (typeof val === "number") {
    return Number.isInteger(val)
      ? { key, value: { intValue: String(val) } }
      : { key, value: { doubleValue: val } };
  }
  if (Array.isArray(val)) {
    return {
      key,
      value: { arrayValue: { values: val.map((item) => toOTLPAttr("", item).value) } },
    };
  }
  if (val !== null && typeof val === "object") {
    return {
      key,
      value: {
        kvlistValue: {
          values: Object.entries(val).map(([k, v]) => toOTLPAttr(k, v)),
        },
      },
    };
  }
  return { key, value: { stringValue: String(val) } };
}

export class DFIRClient {
  constructor(opts = {}) {
    this.endpoint = (opts.endpoint || "http://127.0.0.1:4318").replace(/\/+$/, "");
    this.authToken = opts.authToken || "";
    this.serviceName = opts.serviceName || "ts-ai-agent";
    this.timeoutMs = typeof opts.timeoutMs === "number" && opts.timeoutMs > 0 ? opts.timeoutMs : 10000;
    this.dropOnError = Boolean(opts.dropOnError);
    this.droppedEvents = 0;
  }

  async _postJSON(path, payload) {
    const headers = { "Content-Type": "application/json" };
    if (this.authToken) headers.Authorization = `Bearer ${this.authToken}`;
    try {
      const resp = await fetch(`${this.endpoint}${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!resp.ok) {
        throw new Error(`DFIR collector ${path} HTTP ${resp.status}: ${await resp.text()}`);
      }
      return resp.json();
    } catch (err) {
      if (this.dropOnError) {
        this.droppedEvents += 1;
        return null;
      }
      throw err;
    }
  }

  async recordSnapshot(snapshot) {
    const payload = {
      schema_version: "dfir.cas.v1",
      captured_at: new Date().toISOString(),
      ...snapshot,
    };
    const res = await this._postJSON("/v1/snapshots", payload);
    return res ? res.snapshot_ref || "" : "";
  }

  async recordSpans(spans) {
    const nowNs = BigInt(Date.now()) * 1_000_000n;
    const otlpSpans = spans.map((sp) => ({
      traceId: sp.traceId,
      spanId: sp.spanId,
      parentSpanId: sp.parentSpanId || "",
      name: sp.name,
      startTimeUnixNano: String(sp.startTimeUnixNano || nowNs),
      endTimeUnixNano: String(sp.endTimeUnixNano || nowNs + 1_000_000n),
      attributes: Object.entries(sp.attributes || {}).map(([k, v]) => toOTLPAttr(k, v)),
      status: sp.status && typeof sp.status === "object" ? sp.status : { code: 1 },
    }));
    const res = await this._postJSON("/v1/traces", {
      resourceSpans: [
        {
          resource: { attributes: [toOTLPAttr("service.name", this.serviceName)] },
          scopeSpans: [
            {
              scope: { name: "@agent-dfir/otel", version: "0.2.0" },
              spans: otlpSpans,
            },
          ],
        },
      ],
    });
    if (!res) return 0;
    return res.ingested ?? spans.length;
  }

  async recordMemoryWAL(entry) {
    return this._postJSON("/v1/memory-wal", entry);
  }
}

/**
 * Wraps any async LLM invocation function (e.g. Vercel AI SDK generateText / OpenAI chat)
 * to automatically capture a canonical dfir.cas.v1 snapshot and record a signed gen_ai.chat span
 * (including ERROR spans when fn throws).
 */
export function withDFIRMiddleware(client, spanCtx, fn) {
  return async (request) => {
    const spanId = crypto.randomBytes(8).toString("hex");
    const startNs = BigInt(Date.now()) * 1_000_000n;
    const snapRef = await client.recordSnapshot({
      system_provider: request.provider || "typescript-sdk",
      model: request.model || "unknown-model",
      inference_params: {
        temperature: request.temperature ?? 0.7,
        top_p: request.topP ?? 1,
      },
      system_prompt: request.systemPrompt || "",
      messages: request.messages || [],
      tools: request.tools || [],
      retrieved_chunks: request.retrievedChunks || [],
    });

    let result;
    let caughtErr = null;
    try {
      result = await fn(request);
    } catch (err) {
      caughtErr = err;
    }
    const endNs = BigInt(Date.now()) * 1_000_000n;
    const attrs = {
      "dfir.context.snapshot_ref": snapRef,
      "dfir.trust.level": spanCtx.trustLevel,
      "dfir.taint.inherited": spanCtx.taintInherited,
      "dfir.delegation.principal": spanCtx.principal,
    };
    const spanInput = {
      traceId: spanCtx.traceId,
      spanId,
      parentSpanId: spanCtx.spanId,
      name: "gen_ai.chat",
      startTimeUnixNano: startNs,
      endTimeUnixNano: endNs,
      attributes: attrs,
    };
    if (caughtErr) {
      const errMsg = caughtErr instanceof Error ? caughtErr.message : String(caughtErr);
      attrs.error = errMsg;
      spanInput.status = { code: 2, message: errMsg };
    }
    await client.recordSpans([spanInput]);
    if (caughtErr) {
      throw caughtErr;
    }
    return { result, snapshotRef: snapRef, spanId };
  };
}
