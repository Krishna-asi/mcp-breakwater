# mcp-breakwater v0.1 specification

Status: **approved 2026-12-25.**

mcp-breakwater is a local proxy that sits between an MCP client and one stdio MCP server. It checks each tool call against a policy before the server sees it, and masks PII and secrets in what the server sends back before the client sees it. Every decision comes from parsers, patterns and rules. It makes no LLM calls and no network calls of its own.

```
 MCP client                    mcp-breakwater                     MCP server
 (Claude, Cursor)                                                 (child process)
      | -- stdin --> framer -> ingress policy -> [approval] -- stdin --> |
      | <- stdout -- framer <- egress redaction <------------ stdout --- |
                                   |
                                   +--> audit.jsonl      diagnostics --> stderr
```

## 1. Decisions

| # | Decision | Reason |
|---|---|---|
| D1 | The package is named `mcp-breakwater` | `mcp-airlock` and `mcp-guard` are taken on npm |
| D2 | Error codes are `-31001` and `-31002` | The MCP 2026-07-28 spec says implementations MUST NOT emit `-32002`, new ones SHOULD NOT use `-32000` to `-32019`, and new codes belong outside `-32768` to `-32000` |
| D3 | `args_sha256` is HMAC-SHA-256 with a random per-install key | A plain hash of a short argument such as an SSN can be reversed by trying every value |
| D4 | The log is append-only, not "tamper-evident" | Anyone who can write the file can rewrite it |

## 2. Scope

### In v0.1

- One stdio MCP server per proxy process.
- MCP `2026-07-28` (no handshake, stateless) and earlier versions that use `initialize`. The proxy forwards both and negotiates neither.
- `enforce` and `observe` modes.
- Ingress policy, egress redaction, approval gate, audit log.
- Commands: `init`, `wrap`, `audit`, `approve`, `doctor`.
- Node.js 20+ on macOS, Linux and Windows.

### Not in v0.1

HTTP transports, a hosted service or dashboard, LLM-based detection, prompt-injection detection, tool-description scanning, sandboxing the server process, multi-user approval, and names, addresses or other PII that has no reliable pattern.

## 3. Proxy behavior

```
npx -y mcp-breakwater --policy policy.yaml -- <cmd> [args...]
```

**Framing.** Messages are UTF-8 JSON, one per line. The framer buffers bytes and splits on `\n`, so a chunk boundary inside a multi-byte character is harmless.

**stdout is JSON-RPC only.** All diagnostics go to stderr. The other commands print only their requested output to stdout, such as the `audit` table, and send everything else to stderr. The server's stderr is passed through **unredacted**, because it is not MCP traffic. Some clients save it to log files.

**Statelessness.** Every security decision uses only the current message and the policy. The proxy keeps an in-flight map from request ID to tool name and start time, used only for audit fields. `serverInfo`, `clientInfo` and tool annotations such as `readOnlyHint` are self-reported and never affect a decision.

**No parser disagreement.** If the proxy and server read the same JSON differently, a call could be approved as one thing and run as another. In client-to-server messages, duplicate object keys are therefore rejected. So are keys that differ only by letter case in the envelope, `params` and its direct children, because some servers, including those using Go's standard JSON library, treat `name` and `Name` as the same key. Invalid UTF-8 is rejected too. Accepted messages are forwarded byte for byte.

**Number safety.** Redaction edits only the matching values in the original text. It does not re-serialize the message, which would corrupt integers above 2^53.

**Shutdown.** When the client closes stdin, the proxy closes the server's stdin, waits, then terminates it. The proxy exits with the server's exit code. SIGINT and SIGTERM follow the same path.

### Failure handling in enforce mode

| Condition | Result |
|---|---|
| No `--policy` or `--preset`, or the policy file is missing, invalid, or containing unknown keys | Exit 2 before the server starts |
| Audit log cannot be opened | Exit 2 before the server starts |
| Audit write fails while running | Deny later tool calls |
| Client message is malformed, a batch array, or has duplicate or ambiguous keys | Not forwarded; `-32600` or `-32700` |
| `tools/call` sent without an `id` | Dropped and audited |
| Error inside a policy check | Call denied |
| Error inside redaction | Response replaced with an error |
| Server prints a non-JSON line on stdout | Line dropped; its length is noted on stderr |
| Message exceeds `max_message_bytes` | Server terminated, proxy exits 1 |

## 4. Modes

| | `enforce` (default) | `observe` |
|---|---|---|
| Policy violation | Blocked | Forwarded, logged as `would_deny` |
| Approval rule | Held | Forwarded, logged as `would_require_approval` |
| PII or secret in a response | Masked | **Passed through unmasked**, counted in the log |
| Invalid policy | Exit 2 | Exit 2 |

Observe mode does not protect anything. It prints a warning to stderr at startup. `--mode` overrides the policy file.

## 5. Policy file

```yaml
version: 1
mode: enforce
default: deny              # when no rule matches; "deny" if omitted

rules:
  - id: db-read-only
    tools: ["query", "*_sql"]
    action: allow
    sql: { args: [sql, query], dialect: postgresql }

  - id: workspace-files
    tools: ["read_file", "write_file"]
    action: allow
    paths:
      args: [path]
      roots: ["."]
      deny: ["**/.env*", "**/.ssh/**", "**/.aws/**", "**/*.pem", "**/*.key"]

  - id: workspace-resources
    resources: ["file://**"]   # matches resources/read by URI
    action: allow
    paths: { roots: ["."], deny: ["**/.env*"] }

  - id: fetch-allowlist
    tools: ["fetch"]
    action: allow
    urls: { args: [url], domains: ["api.github.com", "*.example.com"] }
    block_secrets: true    # deny if any argument matches a secret detector

  - id: no-prod-deploys
    tools: ["deploy"]
    action: deny
    when: { environment: "^prod" }

  - id: destructive
    tools: ["delete_*", "merge_pull_request"]
    action: require_approval

redact:
  detectors: [email, phone, ssn, credit_card, private_key, jwt, aws, github, stripe, anthropic, openai, high_entropy]
  custom:
    - { id: EMPLOYEE_ID, pattern: "EMP-[0-9]{6}" }

approval: { timeout_seconds: 30 }
audit: { path: "~/.mcp-breakwater/audit.jsonl" }
limits: { max_message_bytes: 10485760 }
```

**What rules cover.** Each rule lists `tools` (for `tools/call`) or `resources` (URI patterns for `resources/read`), not both. On a resource rule, `paths` checks the decoded path of the `file://` URI and denies any other scheme.

**Evaluation.** All matching rules are checked, and rule order never matters. The strictest result wins: `deny`, then `require_approval`, then `allow`. A failed `sql`, `paths`, `urls` or `block_secrets` check is a deny. If no rule matches, `default` applies.

**Missing arguments.** If a rule has a `sql`, `paths` or `urls` check and the call has none of the listed arguments, or one is not a string or list of strings, the call is denied.

**`when`.** Limits a rule to calls whose arguments match the given patterns.

**Presets** (`--preset <name>`, or `extends: <name>` in the file):

| Preset | Unmatched tools | Purpose |
|---|---|---|
| `strict-readonly` | deny | Allows common read-style tool names; SQL is read-only; resources are denied |
| `dev-safe` | allow | Blocks SQL writes and secret file paths, requires approval for `delete_*`-style tools, masks all detectors. Used by `init` |
| `pii-only` | allow | Masks responses only |

Presets match common tool and argument names. A server with unusual names needs its own rules.

### 5.1 SQL read-only check

- Parses the statement for the configured dialect (`postgresql`, `mysql`, `sqlite`) and allows only a single `SELECT`, including `WITH ... SELECT`.
- **Anything that does not parse is denied.** Some valid but unusual queries will be blocked.
- Denies stacked statements, mutations anywhere in the tree including CTEs, `SELECT ... INTO`, locking reads, `EXPLAIN ANALYZE`, `PRAGMA`, `ATTACH` and `COPY`.
- Denies a built-in list of functions with side effects, such as `pg_read_file`, `lo_export`, `setval`, `dblink` and `load_extension`. The list cannot cover user-defined functions, so a read-only database role is still recommended.

### 5.2 Path jail

- Resolves `..` and symlinks with `fs.realpath`. For a file that does not exist yet, it resolves the nearest existing parent.
- Relative paths resolve against the proxy's working directory, which the server inherits.
- `deny` patterns are checked against both the requested and the resolved path.
- Rejects null bytes and, on Windows, UNC paths, device names and alternate data streams. Windows comparisons ignore case.

### 5.3 URL allowlist

- Parses with the WHATWG URL parser and compares exact hostnames. `*.example.com` matches subdomains but not `example.com`.
- Only `http` and `https`. URLs with embedded credentials are denied, as are IP addresses unless listed.

## 6. Egress redaction

Applies to **every** server-to-client message: tool results, `structuredContent`, resources, prompts, errors and notifications.

- Matches become `[REDACTED:TYPE]`, for example `[REDACTED:EMAIL]`.
- String values and object keys are scanned. Strings that contain JSON are parsed and scanned inside, so the inner JSON stays valid.
- `high_entropy` catches long random-looking tokens that no specific detector names. It skips UUIDs and common hex hash lengths such as Git commit IDs. It is the detector most likely to mask something harmless, and can be left out of `detectors`.
- Card numbers must pass the Luhn check. A card number stored as a JSON number is replaced with a string.
- Overlapping matches are merged, and the earliest, longest match names the tag.
- Not scanned: `jsonrpc`, `id`, `method`, and the top-level `requestState` and `nextCursor` of a result. The client must return those last two unchanged.

Masking can make a value stop matching a tool's `outputSchema`, for example a field declared as an email. A strict client may then reject the result.

## 7. Approval gate

stdin carries JSON-RPC, so the proxy never prompts there.

1. A held call opens an HTTP listener on `127.0.0.1` with a random port. The port and a random 256-bit token go in a user-only file under `~/.mcp-breakwater/run/`.
2. `mcp-breakwater approve`, in another terminal, shows the tool, rule and redacted arguments, then asks for a decision.
3. Rejection, timeout, a lost channel or a cancelled request all deny the call. The default timeout is 30 seconds.

Each approval covers one call. Under MCP 2026-07-28, a tool that asks for more input is called again, and that second call needs its own approval.

## 8. Errors returned to the client

| Code | Meaning |
|---|---|
| `-31001` | Denied by policy |
| `-31002` | Approval rejected or timed out |

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-31001,"message":"Blocked by mcp-breakwater rule 'db-read-only': DELETE is not allowed, only SELECT.","data":{"rule_id":"db-read-only","reason":"sql_not_read_only"}}}
```

Messages name the rule and reason and never repeat argument values. MCP clients may, but do not have to, show protocol errors to the model.

## 9. Audit log

One JSON object per line, one line per tool call or resource read, plus one for any other message that was blocked or redacted.

| Field | Content |
|---|---|
| `timestamp` | ISO 8601, UTC |
| `mode` | `enforce` or `observe` |
| `tool` | Tool name after redaction, or the method name if not a tool call |
| `action` | `allow`, `deny`, `approved`, `rejected`, `timeout`, `would_deny`, `would_require_approval` |
| `rule_id` | Deciding rule, or `default` |
| `redactions_count` | Values masked, or in observe mode, values that would be masked |
| `latency_ms` | Time spent in the proxy, excluding the server and approval wait |
| `args_sha256` | HMAC-SHA-256 of the arguments as sent. The key is created on first run in `~/.mcp-breakwater/audit.key` |

Raw arguments, response content and matched values are never written.

## 10. Threat matrix

| Threat | v0.1 | Boundary |
|---|---|---|
| Model sees PII or secrets in a tool response | **Enforced** for listed detectors | Misses other formats, encoded or encrypted values, images, binary blobs, and secrets split across values |
| SQL writes through a query tool | **Enforced** when the SQL argument is configured | User-defined functions with side effects; use a read-only role too |
| Reading files outside the workspace | **Enforced** for configured path arguments | A symlink swapped between check and use; paths hidden inside other arguments, such as shell commands |
| Reading files through `resources/read` | **Enforced** by URI rules and the path jail | Custom URI schemes that map to files can only be allowed or denied by pattern |
| Sending data to unapproved domains | **Enforced** for configured URL arguments | Redirects, DNS changes, and data sent to an allowed domain |
| Destructive calls without a human | **Enforced** by the approval gate | See the next row |
| Agent approves its own call | **Not prevented** | An agent with shell access as the same user can read the token and approve. Do not rely on the gate against such an agent |
| Agent edits the policy or client config | **Not prevented** | Same-user file access; protect the files with OS permissions |
| Malicious MCP server | **Not prevented** | The server runs with your privileges and can use the network or files directly. Tool names are trusted to mean what they say |
| Prompt injection | **Not detected** | Limits what an injected instruction can do through this server only |
| Servers or built-in tools not wrapped | **Not covered** | Each server must be wrapped |
| Slow custom regex | **Not prevented** | Policy authors are trusted; patterns have a length limit |

## 11. CLI

First run, target under 60 seconds:

```
$ npx -y mcp-breakwater init

Found 2 MCP servers in Claude Code (.mcp.json)
  postgres   stdio   will wrap
  linear     http    skipped: only stdio servers are supported in v0.1

Will create  ./policy.yaml  (preset: dev-safe)
Will edit    ./.mcp.json    (backup: .mcp.json.breakwater-backup)

Apply? [Y/n] y

Wrapped 1 server. Checking...
  postgres   ok   test secret masked, blocked call stopped
Restart Claude Code to start using it.
```

| Command | Does | Main flags |
|---|---|---|
| `init` | Creates `policy.yaml`, then runs `wrap` and `doctor` | `--preset`, `--yes` |
| `wrap [server...]` | Backs up and edits client configs | `--client claude-desktop\|claude-code\|cursor`, `--config <path>`, `--dry-run`, `--undo`, `--yes` |
| `audit` | Prints the audit log as a table | `--tail`, `--blocked`, `--redacted`, `--json` |
| `approve` | Waits for held calls and asks for a decision; needs a terminal | |
| `doctor` | Validates the policy and configs, and tests interception | `--policy`, `--json` |
| *(none)* `-- <cmd>` | Runs the proxy | `--policy`, `--preset`, `--mode` |

- `wrap` never wraps a server twice and writes absolute policy paths, because clients start servers from varying folders.
- `wrap --undo` unwraps the entries in place, so later edits to the config survive.
- `doctor` tests the policy against a built-in test server. It starts your own servers only to list their tools and never calls those tools.
- Each error states the field, the reason and a one-line fix:

```
policy.yaml:7  rules[0].sql.dialect: "postgres" is not supported.
Fix: use one of postgresql, mysql, sqlite.
```

Exit codes: `0` success, `1` runtime failure, `2` invalid policy, config or usage. In proxy mode, the server's own exit code is passed through.

## 12. Technical choices

| Choice | Reason | Trade-off |
|---|---|---|
| Bundle all dependencies into the published file | `node-sql-parser` is 92 MB unpacked, too slow for a first `npx`. The three dialects we need are under 1 MB in total | Third-party license notices must ship with the bundle |
| Node 20 minimum | Requested, and still widely installed | Node 20 reached end of life on 2026-04-30. Vitest stays on 4.x, since 5.x needs Node 22.12+ |
| `require_approval` over local HTTP | Works on all three platforms with no dependencies | Same-user processes are trusted |
| Rules are order-independent | Reordering a file cannot open a hole | Exceptions to a deny must be written into its patterns or `when` |

Performance target: under 5 ms added per tool call at p99, measured in M8.

## 13. Testing rules

- Integration tests spawn a real MCP server process and use a real SQLite file. Transport, framing and matchers are never mocked.
- Every security rule has tests that it blocks or masks, tests that safe input passes unchanged, and bypass tests: SQL comments, stacked statements, CTE mutations, mixed case, URL and Unicode tricks, and messages split across chunks.

## 14. Source layout

One folder per area:

```
src/
  types.ts     shared type contracts
  cli/         commands and argument parsing
  proxy/       framing, child process, message routing   (M1)
  policy/      schema, loading, presets, rule engine     (M2, M4)
  redact/      JSON scanner and detectors                (M3)
  guards/      sql, paths, urls                          (M4)
  approval/    local channel and watcher                 (M5)
  audit/       writer and viewer                         (M6)
  config/      client config discovery and wrapping      (M7)
tests/
  unit/  integration/  fixtures/
```

Revisit after v0.1: HTTP transport and stronger separation between the agent and the approver.
