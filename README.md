# PentrAI

PentrAI is an application security assessment product for small and medium-sized
companies that lack a dedicated security team. The first release focuses on
assessing authorized software and producing evidence-backed reports. Help
fixing vulnerabilities is a later phase.

PentrAI is the agentic assessment harness around the HexStrike engine. Starting
an authorized assessment launches the full HexStrike MCP catalog in an isolated
job sandbox. The agent chooses its investigation and calls `publish_report` with
its own Markdown and evidence-linked findings; PentrAI validates and persists
that report and serves Markdown, PDF, and DOCX downloads. Website-only and
combined source-and-website jobs use the same harness after DNS TXT proof and
public target admission.

The renamed upstream server and MCP bridge are `pentrai_server.py` and
`pentrai_mcp.py` in this repository. See the [current architecture](architecture.MD)
for product paths, [target behavior](ideal.md) for the roadmap, and the
[local testing guide](docs/LOCAL_PRODUCT_TESTING.md) for the mock-provider
workflow.

## Running it

```bash
python3 -m venv pentrai-env
source pentrai-env/bin/activate
pip install -r requirements.txt
python3 pentrai_server.py            # serves on 127.0.0.1:8888 by default
```

Point an MCP-capable client at the server using `pentrai-mcp.json` as a template
(set the script path and the server address). Override the bind address with the
`PENTRAI_HOST` environment variable.

The server shells out to external security tools; install the ones you need from
their official sources, alongside the Python libraries in `requirements.txt`.

## Status

Early stage. This README is intentionally short; fuller documentation will follow
as the product develops.

## License

MIT. See `LICENSE`.
