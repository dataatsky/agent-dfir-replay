# `@agent-dfir/otel` TypeScript / Node.js SDK

Zero-dependency OpenTelemetry DFIR, W3C HMAC taint propagation, and MCP `_meta` instrumentation for Node.js & TypeScript AI agents (Vercel AI SDK, OpenAI JS, LangChain.js, MCP servers).

## Quick Example

```ts
import { DFIRClient, createRootContext, withDFIRMiddleware } from "@agent-dfir/otel";

const client = new DFIRClient({ endpoint: "http://127.0.0.1:4318" });
const ctx = createRootContext({ principal: "support-agent" });

const callLLM = withDFIRMiddleware(client, ctx, async (req) => {
  return { text: "response" };
});
```

## Run Tests

```bash
npm test --prefix sdk/typescript
```
