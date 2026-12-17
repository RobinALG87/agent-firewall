# Versioned Opt-In Literal Resources Extension (Policy v2 & Lock v2)

## Rationale

`contracts/policy.schema.json` (version 1) and `contracts/mcp-tools.lock.schema.json` (version 1) are permanently closed: `resources/list` and `resources/read` are disabled in v1, and adding a `resources` key to a v1 policy fails closed at startup.

To support read-only literal MCP resources without weakening v1 guarantees, `agent-firewall` provides an explicit, opt-in versioned extension:

- **Policy v2**: `contracts/policy.v2.schema.json` (`"version": 2`)
- **Lock v2**: `contracts/mcp-tools.lock.v2.schema.json` (`"version": 2`)

## Invariants

1. **Exact Literal URI Allowlist Only**:
   - Declared resource URIs must be exact ASCII literal URIs (<= 512 bytes) with an explicit scheme (`scheme://...`).
   - URI templates (`{...}`), wildcards (`*`), fragments (`#`), embedded credentials (`user:pass@`), backslashes, path or query dot-traversal segments (`..`), percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`), nested encodings of those sequences (up to four bounded unfolding rounds), and whitespace/control characters are rejected fail-closed. Exact operator-pinned URI matching is unchanged.
   - Resource subscriptions (`resources/subscribe`, `resources/unsubscribe`) and resource templates (`resources/templates/list`) remain permanently disabled.
2. **Reviewed Lock Pinning**:
   - Every declared resource in a v2 policy must be pinned in the corresponding v2 lock (`resources` array of `{"uri", "sha256"}`).
   - Upstream `resources/list` descriptors for approved resources must contain only the exact reviewed projection (`uri`, `name`, `description`, `mimeType`), with a text-only `mimeType` (`text/*` or `application/json`), no unsafe Unicode/bidi controls, and no secret matches.
   - Unknown upstream resources are hidden from the client. Any missing or modified approved resource fails discovery closed before `READY`.
3. **Runtime Read Enforcement**:
   - `resources/read` requires an exact hit in the verified resource snapshot.
   - The returned `contents` array must contain a single text-only item (`text` string, no `blob` binary field, no extra fields) whose returned `uri` matches the exact requested URI (no redirects!).
   - Every `resources/read` is classified as `untrusted_read`: run taint is durably recorded and acknowledged by the supervisor **before** dispatching upstream, blocking subsequent `write` and `network_egress` sinks.
   - Returned text containing C0 controls other than TAB/LF/CR, DEL or C1 controls is denied (`UNSAFE_RESOURCE_TEXT`). Remaining text is scanned with the configured `secrets.rules`, redacted to `[REDACTED]` on any hit, and capped against both the resource's `max_bytes` and `limits.result_bytes` / `limits.frame_bytes`.
4. **Capability Advertisement**:
   - `capabilities.resources` is advertised in the sanitized `initialize` response **only** when using a validated v2 policy with at least one declared literal resource. In v1 (or v2 with empty `resources`), `capabilities.resources` is omitted and `resources/*` methods return `-32601`.
