# `agent-dfir` Python SDK

Zero-dependency OpenTelemetry DFIR & W3C taint propagation SDK for Python AI agents (LangGraph, LangChain, CrewAI, OpenAI Agents SDK).

## Install

```bash
pip install -e ./sdk/python
```

## Quick Example

```python
from agent_dfir import DFIRClient, LangChainDFIRCallback, SpanContext

client = DFIRClient(endpoint="http://127.0.0.1:4318")
ctx = SpanContext.new_root(principal="researcher-agent")
cb = LangChainDFIRCallback(client, span_ctx=ctx, model="gpt-4o-2024-11-20")
```

## Run Tests

```bash
python3 -m unittest discover -s sdk/python/tests -v
```
