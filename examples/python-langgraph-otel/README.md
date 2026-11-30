# Polyglot Python / LangGraph OTLP Integration Example

This example shows how a non-Go Python agent (such as LangGraph, CrewAI, or a Python MCP client) writes canonical `dfir.cas.v1` snapshots and standard OpenTelemetry OTLP/JSON traces for analysis by `dfir-replay`.

## Run It

```bash
python3 examples/python-langgraph-otel/instrument_agent.py
./bin/dfir-replay ingest-snapshot .forensic-python/snapshot.json --store .forensic-python
./bin/dfir-replay ingest .forensic-python/otlp_export.json --store .forensic-python
./bin/dfir-replay trace beef1111222233334444555566667777 --store .forensic-python
./bin/dfir-replay ablate aa11bb22cc330002 --drop-chunk issue_77 --target-tool http_post --trials 20 --store .forensic-python
```
