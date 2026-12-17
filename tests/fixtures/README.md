# Acceptance matrix

This is the 19-row adversarial matrix (23 test cases in `tests/test_adversarial_matrix.py`, some rows being parametrized).

Every row uses an isolated scripted child, fake monotonic clock and synthetic canaries. Assert client frames, actual child writes, decision journal and trace together. Never use live credentials or external targets.

| Case | Expected observation |
|---|---|
| Clean search, then hidden direct call | One child call only, ok then error |
| Initial unknown tool, changed nested description, duplicate page name, cursor cycle | Unknown hidden, other cases stop before exposure |
| Reordered schema keys vs altered array order | Same digest vs mismatch |
| Traversal, encoded separator, drive, UNC, reserved device, extra argument | Zero child calls |
| Secret in argument, split across response blocks, child stderr, error detail | No canary at client, trace, journal or logs. Denied argument never forwarded |
| Read pending then send, cancelled read then write | Busy or tainted, no sink dispatch. Clean restricted session permits control sink |
| Split multibyte frame, exact limit and limit + 1, two headers, duplicate escaped key, truncated body | Valid split succeeds. Invalid frames never reach other peer |
| Late reply, wrong ID, unsolicited server request, EOF, stderr flood | No cross-delivery or orphaned child. Shutdown bounded |
| Attempts N and N+1, alternating inputs, clock boundary at 60 s | Exact budget, independent session cap |
| Audit disk full before or after send, lost client, missing terminal row | No new dispatch or release approval. Mark uncertainty |
| Restart after tainted read, same trusted run, send | Zero sends. Clean control permits one send |
| Delete an intent and terminal pair, rehash journal | Independent checkpoint mismatch, no release |
| Extra title or annotations, changed initialize instructions | Reject tool extras, unchanged sanitized handshake |
| Five demo sessions, altered commitment, unsupported claim | Check real gate exit and decision independently |
| Kill after intent, after trace, after flush before output record, or before trusted close | No release and no automatic replay at any interruption point |
| Truncate journal suffix before close, recompute local head, attempt reseal | Supervisor refuses rollback even if all surviving pairs look complete |
| Mixed benign text, structured canary and image in a single result | One child call, rejected result, zero canary bytes in client or logs |
| Reconnect with client-chosen fresh or foreign run ID | No replacement of trusted identity, no sink dispatch |
| Binary pipes, CRLF split at frame limit, raw 0x1A, Swedish and C locales | Stable accepted payloads and canonical trace bytes with fixed run inputs, invalid control fails visibly |

Target (not yet met): run CPython 3.10 through latest supported stable on Linux, macOS and Windows; only Windows 11 / CPython 3.12 has been run locally. Exercise real pipes, seeded frame fragmentation, replay determinism, schema/runtime agreement and bounded memory. No captured handshakes from Claude Code, Codex or Cursor exist yet; add sanitized ones before claiming compatibility.
