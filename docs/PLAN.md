# Product decisions and release gates

Choose **RobinALG87/agent-firewall**, command agent-firewall and import agent_firewall. The agent-* prefix pairs with agent-evidence and leaves room for other transports. The broad name may imply OS isolation. Put “stdio MCP proxy” in the GitHub description and PyPI summary and use topics mcp, stdio, python, agent-security. **mcp-guard** has a better literal MCP query match and a narrower scope, but loses the suite prefix. These are discoverability hypotheses. No search rankings measured.

On 2026-12-17 PyPI JSON lookups for [agent-firewall](https://pypi.org/pypi/agent-firewall/json), [mcp-guard](https://pypi.org/pypi/mcp-guard/json) and [agent-firewall-core](https://pypi.org/pypi/agent-firewall-core/json) returned 404. Recheck normalized names, project restrictions and confusingly similar projects before release. A 404 reserves nothing. Fallback distribution agent-firewall-core, same CLI. Keep public identity RobinALG87 only.

Target a developer configuring one local MCP command. Compare against direct stdio on startup cost, tool visibility and denied dispatches. Enterprise identity, remote gateways, general compression and multi-server orchestration are outside v1. Avoid uniqueness, star-count or savings claims without reproducible data.

| Release | Scope in dependency order | Exit condition |
|---|---|---|
| 0.1 | One child, NDJSON, strict handshake, read_only, pinned tools, path checks, credential filter, bounds, trace and decision journal | Search succeeds, hidden direct call never reaches child, drift stops discovery, no synthetic secret on any sink |
| 0.2 | Externally checkpointed journal, review-only discovery diff, multi-page lists, deterministic offline demo and evidence 1.0.0 integration | Golden transcript, missing commitment and modified trace all produce expected outcomes |
| 0.3 | Restricted profile, supervisor-backed run taint, budgets and optional entropy detector | Replay adversarial matrix on Windows and POSIX, no bypass via cancellation |
| 0.5 | Opt-in literal resources, Python API, offline GitHub Action for policy and lock checks | Action uses no server execution on untrusted PRs, no secrets, read-only permissions, pinned actions |
| 0.9 | Freeze v1 wire profile, schema, reason codes and migration docs | Independently reproduce benchmarks, test real client transcripts, external security review and resolve blockers |
| 1.0 | MIT release, CLI + library + stdio proxy + Action, signed release provenance | Clean install in empty venv, wheel metadata has zero runtime requirements, compatibility and rollback documented |

Reject every unavailable feature at startup. No silently ignored keys. One stdio proxy is the MCP interface. No additional admin tools exposed to the model. Python callers supply immutable policy, lock, frame and clock snapshot to a decision function returning disposition, reason and next state. The runner owns I/O. Reviewers approve policy changes offline. No conversational approval override in v1.

Launch only with published raw data. Show HN gets a one-command wrapper and a bypass limitation. r/ClaudeAI gets a tested client configuration and revocation walkthrough. r/MCP gets protocol transcripts and cross-platform framing failures. Include a short recording with synthetic data, version pins, and a negative demo. No automated posting.
