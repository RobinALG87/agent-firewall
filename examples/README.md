# Offline demo data

The evidence policy (`evidence-policy.json`), claims (`claims.json`), and baseline (`baseline.jsonl`) mirror the MIT-licensed [agent-evidence fixtures](https://github.com/RobinALG87/agent-evidence/tree/main/fixtures) by RobinALG87. Preserve their provenance when copying or adapting these files.

## How the live-proxy demo works

These files live in the repository, not in the installed wheel. Install the package first (`python -m pip install .` from the repository root), then run the happy demo from this directory (or pass explicit paths):

```sh
python -m agent_firewall demo --policy policy.json --trace-out trace.jsonl
```

- `agent-firewall demo` launches the local test server (`agent_firewall.demo_server`) across **five isolated live proxy sessions** (`h1`, `h2`, `h3`, `h4`, and `healthy_candidate`), independently generating all 12 expected `trace.jsonl` rows through real JSON-RPC/MCP exchanges and verified supervisor closes.
- It **never** copies bytes from `baseline.jsonl` to manufacture a passing trace.
- There is deliberately **no pre-trusted example lock** committed in `examples/`. Each demo run executes the offline inspection ceremony against the local fixture server inside a temporary working directory (or `--artifacts-dir` when specified) so locks always bind to the operator's local Python executable and working directory.

With the optional `agent-evidence-core==1.0.0` installed (`python -m pip install agent-evidence-core==1.0.0`), commit and gate the generated trace against the fixtures:

```sh
python -m agent_evidence commit --input trace.jsonl --baseline baseline.jsonl --policy evidence-policy.json --root . --output commitment.json
python -m agent_evidence gate --input trace.jsonl --baseline baseline.jsonl --policy evidence-policy.json --claims claims.json --root . --commitment commitment.json
```

To run the separate adversarial denial walkthrough (Run A hidden `send`, Run B `restricted` clean positive control vs tainted reconnect, and Run C 1-character description drift refusal):

```sh
python -m agent_firewall demo --policy policy.json --trace-out denial.trace.jsonl --scenario denial
```

Read [docs/EVIDENCE.md](../docs/EVIDENCE.md) before applying these local demo patterns to CI or production pipelines.
