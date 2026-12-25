# CLAUDE.md — Project Rules for `mcp-guard` (Deterministic MCP Firewall & PII Proxy)

## Mission
Build `mcp-guard`, a zero-LLM, deterministic security proxy and PII/secret firewall that wraps any stdio-based Model Context Protocol (MCP) server in a single command (`npx -y mcp-guard -- <upstream-cmd>`).

## Default Stack (Do Not Change Without Explicit Approval)
- Language: TypeScript (strict mode, Node.js 20+, ESM)
- Runtime packaging: Single CLI binary via `npx` with minimal dependencies
- SQL Parsing: Deterministic AST parser (`node-sql-parser` or equivalent) — NEVER regex-only SQL validation
- Policy Format: Strict YAML validated at startup via `zod`
- Audit Log: Local append-only JSONL (`~/.mcp-guard/audit.jsonl`)

## Non-Negotiable Engineering & Security Invariants

### 1. MCP `stdio` Hygiene (CRITICAL)
- `stdout` is EXCLUSIVELY for newline-delimited JSON-RPC 2.0 messages between the proxy and MCP client.
- NEVER write `console.log`, debug output, banners, or prompts to `stdout`.
- ALL diagnostics, errors, and CLI logs MUST go to `stderr`.

### 2. Fail-Closed Always
- If the policy YAML is invalid, missing, or fails schema validation: refuse to start (exit non-zero).
- If a SQL AST parser throws an error or encounters unparseable/multi-statement syntax: DENY the tool call.
- If an approval gate times out or has no interactive approval channel available: DENY the tool call.
- Never silently pass through an uninspected message on exception.

### 3. Bidirectional Inspection
- **Ingress (Client to Upstream MCP Server):** Intercept `tools/call` and `resources/read`. Enforce tool allow/deny lists, argument rules, SQL read-only AST checks, path-jail validation, and approval gates.
- **Egress (Upstream MCP Server to Client):** Inspect all text/JSON payloads in tool responses BEFORE forwarding to the LLM. Deterministically redact PII (emails, SSNs, phone numbers, Luhn-valid credit cards) and secrets (AWS, GitHub, Stripe, OpenAI/Anthropic keys, private key blocks, JWTs, high-entropy strings) using stable labels like `[REDACTED:EMAIL]` or `[REDACTED:AWS_KEY]`.

### 4. Non-TTY Approval Gate Architecture
- When spawned by Claude Desktop, Cursor, or Claude Code, the proxy's `stdin` is occupied by JSON-RPC frames—there is NO interactive terminal TTY on `stdin`.
- NEVER read `y/n` from `stdin`.
- For `require_approval` rules, support a clean local approval mechanism: local ephemeral loopback approval prompt / CLI companion (`mcp-guard approve`) or OS-safe TTY fallback when explicitly invoked interactively, with a strict configurable timeout (default 30s) that fails closed.

### 5. Zero-Slop Testing Policy
- NEVER mock the proxy transport, JSON-RPC framing, or security matchers in integration tests.
- Every security rule MUST have:
  1. Positive tests (blocked/redacted as expected).
  2. Negative tests (safe inputs pass uncorrupted).
  3. Adversarial bypass tests (SQL comments `/* */`, stacked queries `;`, CTE mutations `WITH ... DELETE`, mixed casing, URL/Unicode tricks, partial JSON chunks across stdio buffers).
- Always test against a real spawned child-process mock MCP server and a real SQLite database file.

### 6. Scope Discipline (v0.1 Anti-Bloat)
- STRICTLY OUT OF SCOPE for v0.1: Web dashboards, user authentication, cloud sync, Docker Compose requirements, LLM-as-a-judge calls, or database hosting.
- Every feature must preserve the 60-second install-to-protection rule.

## Working Style Per Session
- Before writing code, state the exact files you will create or edit and the acceptance test that proves the task works.
- Keep diffs tight and focused on the current day's milestone only.
- Update `PROGRESS.md` at the end of every completed milestone.
- Never claim a test passed without actually running it and inspecting the output.
