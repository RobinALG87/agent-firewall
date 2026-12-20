# Client compatibility

Which MCP clients have been run against `agent-firewall proxy`, on what, and what was observed. A row is added only with a captured transcript. A documented incompatibility is a valid result.

## Method

1. Synthetic data only: the bundled demo notes server (`python -m agent_firewall.demo_server --mode notes`, 40 advertised tools) behind `examples/policy.json` (`read_only` preset, two reviewed tools), a lock written by `inspect` in a fresh directory, and a fresh supervised run.
2. The client is launched against the proxy through `tests/compat/stdio_recorder.py`, which copies stdin and stdout byte for byte and records every line. Nothing on the wire is changed.
3. The demo child writes its own call counters (`--counter-file`), independent of the proxy's bookkeeping. `agent-firewall verify` is run on the journal, trace and supervisor state afterwards.
4. The capture is refused if any recorded frame contains a local path. The stored fixture under `tests/fixtures/transcripts/` is replayed offline by `tests/test_proxy.py::test_real_client_transcript_replays_offline` on every CI platform: the proxy must return exactly the recorded frames, the child counters must match, and the journal must verify.

For the MCP Python SDK the capture script is `tests/compat/capture_mcp_sdk_transcript.py`. `tests/test_client_compat_live.py` re-captures with the installed SDK and requires an exact wire match; it is skipped where the SDK is not installed (including CI, which installs no SDK).

## Matrix

| Client | Version | Host | First method | Protocol (client → proxy → client) | Listing | Allowed call | Denied call | Interrupt | Close | Result |
|---|---|---|---|---|---|---|---|---|---|---|
| MCP Python SDK (`mcp.client.stdio.stdio_client` + `ClientSession`) | `mcp` 1.28.1 | Windows 11, CPython 3.12.10, captured 2026-12-20 | `initialize` (empty client capabilities), then `notifications/initialized` | offers `2025-11-25`, proxy answers `2025-11-25` | `tools/list` sent without `params`; 2 of 40 tools visible (`read`, `search`) | `search` and `read` dispatched; child counters `{read: 1, search: 1}` | hidden `send` and `read` with `../outside.txt` refused with `-32001` before dispatch (`McpError` in the client) | not exercised | client closes stdin; proxy closes cleanly, run sealed; `verify`: integrity verified, 13 records, 4 trace rows, tainted, `POLICY_REJECTED` (because the run contains denials) | **Compatible** for this scenario |
| Claude Code | — | — | — | — | — | — | — | — | — | **UNVERIFIED** (not captured) |
| Codex CLI | — | — | — | — | — | — | — | — | — | **UNVERIFIED** (not captured) |
| Cursor | — | — | — | — | — | — | — | — | — | **UNVERIFIED** (not captured) |

Observations from the SDK capture that matter for other clients:

- The proxy refuses `tools/list` with any `params`, including a cursor (`-32602`). The SDK 1.28.1 sends `tools/list` without `params`, so it is unaffected; a client that always sends `params: {}` or a `_meta` object would not be.
- Results carry only `content` with text blocks and no `isError` field when the call succeeded; the SDK accepts this.
- Denials arrive as JSON-RPC errors (`-32001 Policy denied`), which the SDK raises as `McpError` rather than returning a tool result with `isError`.
- Only protocol `2025-11-25` is accepted. An `initialize` that offers another revision is answered with `-32602` and the session closes (`UNSUPPORTED_PROTOCOL_VERSION`, covered by `tests/test_proxy.py`). The 2025-11-25 lifecycle says a server that does not support the requested version MUST answer with a version it does support and leave the decision to the client; such a client could not continue either way, but the proxy's answer is less informative than the specification's. Changing it would alter the frozen v1 wire profile, so it is recorded as a roadmap item rather than changed here. A client that speaks only the 2026-07-28 revision (no `initialize`) is refused as well; see the roadmap item on MCP 2026-07-28.

## Not covered yet

- Proprietary clients (Claude Code, Codex CLI, Cursor). Capturing them needs a separate test configuration that does not touch the user's own client settings, and may invoke an LLM API; each needs its own transcript.
- Client cancellation (`notifications/cancelled`), reconnects within one run, pagination, resources (policy v2) and Linux/macOS client hosts for the live capture. The offline replay itself runs on all CI platforms.
