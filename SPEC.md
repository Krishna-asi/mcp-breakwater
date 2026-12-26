# mcp-breakwater v0.1 specification

Status: **approved 2026-12-25**, including the policy layout in section 5. M3 added detail to section 6, M4 to sections 5 and 8, M5 to section 7, M6 to section 9, and M7 to section 11.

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
| D5 | A policy file adds rules to the preset it extends, and replaces a preset rule only by naming its ID | The strictest result wins, so an added rule cannot weaken a preset by accident |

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

In a client config, the proxy goes in front of the server's own command, which does not change:

```json
{
  "mcpServers": {
    "prod-postgres": {
      "command": "npx",
      "args": [
        "-y", "mcp-breakwater",
        "--preset", "strict-readonly",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres",
        "postgresql://readonly@staging.internal/app"
      ]
    }
  }
}
```

**Framing.** Messages are UTF-8 JSON, one per line. The framer buffers bytes and splits on `\n`, so a chunk boundary inside a multi-byte character is harmless.

**stdout is JSON-RPC only.** All diagnostics go to stderr. The other commands print only their requested output to stdout, such as the `audit` table, and send everything else to stderr. The server's stderr is passed through **unredacted**, because it is not MCP traffic. Some clients save it to log files.

**Statelessness.** Every security decision uses only the current message and the policy. The proxy keeps an in-flight map from request ID to the unfinished audit line, used only for audit fields. `serverInfo`, `clientInfo` and tool annotations such as `readOnlyHint` are self-reported and never affect a decision.

**No parser disagreement.** If the proxy and server read the same JSON differently, a call could be approved as one thing and run as another. In client-to-server messages, duplicate object keys are therefore rejected. So are keys that differ only by letter case in the envelope, `params` and its direct children, because some servers, including those using Go's standard JSON library, treat `name` and `Name` as the same key. Invalid UTF-8 is rejected too. Accepted messages are forwarded byte for byte.

**Number safety.** Redaction edits only the matching values in the original text. It does not re-serialize the message, which would corrupt integers above 2^53.

**Starting the server.** A command without a slash is looked up only on PATH, also on Windows, where programs are usually looked up in the current folder first. That folder is often a project, whose `npx.cmd` or `node.exe` could then replace the server. Relative folders on PATH are skipped. A file in the current folder needs `./` before its name. On Windows, the server also gets `NoDefaultCurrentDirectoryInExePath=1`, which sets the same rule for `cmd.exe`.

**Shutdown.** When the client closes stdin, the proxy closes the server's stdin, waits, then terminates it. The proxy exits with the server's exit code. SIGINT and SIGTERM follow the same path. On Windows, a server that does not stop is ended with `taskkill`, started from the system folder by its full path. Windows looks for programs in the current folder first, so a project could otherwise supply its own.

### Failure handling in enforce mode

| Condition | Result |
|---|---|
| No `--policy` or `--preset`, or the policy file is missing, invalid, or containing unknown keys | Exit 2 before the server starts |
| Audit log or its key cannot be opened | Exit 2 before the server starts, also in observe mode |
| Audit write fails while running | Deny later tool calls |
| Client message is malformed, a batch array, or has duplicate or ambiguous keys | Not forwarded; `-32600` or `-32700` |
| `tools/call` sent without an `id` | Dropped and audited |
| Error inside a policy check, or a check that takes over 2 seconds | Call denied |
| A server message cannot be checked for PII and secrets | Never forwarded. Whichever side waits for an answer gets error `-32603`. A notification is dropped |
| Server prints a non-JSON line on stdout | Line dropped; its length is noted on stderr |
| Message exceeds `max_message_bytes` | Server terminated, proxy exits 1 |

## 4. Modes

| | `enforce` (default) | `observe` |
|---|---|---|
| Policy violation | Blocked | Forwarded, logged as `would_deny` |
| Approval rule | Held | Forwarded, logged as `would_require_approval` |
| PII or secret in a response | Masked | **Passed through unmasked**, counted in the log |
| Malformed client message | Rejected | Rejected |
| Invalid policy | Exit 2 | Exit 2 |

Observe mode does not protect anything. It prints a warning to stderr at startup. `--mode` overrides the policy file.

## 5. Policy file

```yaml
version: "1"
defaults:
  action: deny               # for tools and resources that no rule matches
  on_error: deny
  approval_timeout_seconds: 30
  audit_log: "~/.mcp-breakwater/audit.jsonl"

egress_redaction:
  enabled: true
  detectors:
    - email
    - phone
    - ssn
    - credit_card_luhn
    - aws_access_key
    - github_token
    - stripe_key
    - anthropic_key
    - openai_key
    - private_key_pem
    - jwt
    - high_entropy
  custom_patterns:
    - id: internal_customer_id
      regex: "\\bCUST-[0-9]{8}\\b"
      replacement: "[REDACTED:INTERNAL_CUST_ID]"

rules:
  # Use Case 1: Read-only DB queries via SQL AST parsing
  - id: db-readonly-ast
    match:
      tools: ["query", "execute_sql", "postgres_query"]
    constraints:
      sql_readonly_ast:
        arg_field: ["sql", "query"]
        dialect: postgresql
        allow_statements: ["select"]
        block_multi_statement: true
        block_write_ctes: true
    action: allow

  # Use Case 2: Filesystem workspace jail + secret file blocklist
  - id: fs-deny-secrets
    match:
      tools: ["read_file", "read_text_file", "read_multiple_files", "write_file", "list_directory"]
    constraints:
      path_jail:
        arg_field: ["path", "paths"]
        allowed_roots: ["./"]
        deny_globs: ["**/.env*", "**/*.pem", "**/*.key", "**/.ssh/**", "**/.aws/**"]
    action: allow

  - id: fs-deny-secrets-resources
    match:
      resources: ["file://**"]   # matches resources/read by URI
    constraints:
      path_jail:
        allowed_roots: ["./"]
        deny_globs: ["**/.env*", "**/*.pem", "**/*.key", "**/.ssh/**", "**/.aws/**"]
    action: allow

  # Use Case 3: Human approval gate for mutating GitHub/Slack actions
  - id: saas-write-approval
    match:
      tools: ["create_pull_request", "merge_pull_request", "delete_*", "slack_post_message"]
    action: require_approval

  # Use Case 4: Domain allowlist on outbound HTTP fetch
  - id: fetch-allowlist
    match:
      tools: ["fetch", "http_request"]
    constraints:
      url_allowlist:
        arg_field: "url"
        allowed_domains: ["docs.github.com", "api.github.com", "registry.npmjs.org"]
    action: allow
```

**What rules cover.** `match` lists `tools` (names for `tools/call`, ignoring case, where `*` matches any characters) or `resources` (URI patterns for `resources/read`), not both. Adding `args` limits the rule to calls whose arguments match the given regular expressions, such as `args: { environment: "^prod" }`. On a resource rule, `path_jail` takes no `arg_field`: it checks the decoded path of the `file://` URI and denies any other scheme.

**How names match.**

- In a URI pattern, `*` stays between two slashes and `**` crosses them. Case is ignored. A URI is matched as written and as the URL parser reads it, so `file:/x` and `FILE:///x` count as `file:///x`. If only one of the two matches, the rule can deny the request but not allow it.
- Argument names ignore case, because some servers do too.
- An argument in `match.args` that is missing or null means that the rule does not match. Numbers, `true` and `false` are compared as text. A list or object there denies the call, because the server might still read it as the value that the rule is about.
- If the policy has rules, a call without a proper tool name or URI is denied. So is a name with invisible characters or with spaces around it, and a call whose `arguments` are not an object.

**Evaluation.** All matching rules are checked, and rule order never matters. The strictest result wins: `deny`, then `require_approval`, then `allow`. A failed constraint is a deny, also on a rule with `require_approval`. The first rule in the file that denies is the one that the error names. If no rule matches, `defaults.action` applies.

**Constraints.** `sql_readonly_ast`, `path_jail` and `url_allowlist` are described below. `block_secrets: true` denies a call if any argument, at any depth, contains a secret with a known format: the detectors from `aws_access_key` to `jwt` in section 6. It does not use `high_entropy`, which would block harmless IDs, or look for PII, and it does not depend on the `detectors` list. `arg_field` is one argument name or a list, because servers name the same argument differently. If a call has none of the listed arguments, or one is not a string or list of strings, the call is denied. Every listed argument that is present is checked. Text that is itself a JSON list, object or string is denied too, because some servers would unpack it. `arg_field` cannot name a value inside another argument yet.

**Fixed protections.** Some keys state a protection but cannot turn it off. `on_error` accepts only `deny`, `block_multi_statement` and `block_write_ctes` accept only `true`, and `allow_statements` accepts only `["select"]`. Any other value stops the proxy from starting.

**Strict parsing.** The file must be a single YAML 1.2 document. Unknown keys, duplicate keys and custom tags stop the proxy from starting. So does text with invisible characters: in double quotes, YAML turns `"\b"` into a backspace, and a pattern written that way would never match. Write `"\\b"` or `'\b'`. Patterns are JavaScript regular expressions with the `u` flag, up to 1,000 characters long.

**Optional keys:**

| Key | If omitted | Allowed values |
|---|---|---|
| `mode` | `enforce` | `enforce`, `observe` |
| `extends` | No preset | A preset name |
| `defaults.action` | `deny` | `allow`, `deny`, `require_approval` |
| `defaults.approval_timeout_seconds` | 30 | 1 to 3600 |
| `defaults.audit_log` | `~/.mcp-breakwater/audit.jsonl` | A path. Relative paths start at the policy file's folder |
| `defaults.max_message_bytes` | 10485760 | 1024 to 268435456 |
| `egress_redaction`, or its `detectors` | Every built-in detector is on | See the example above |
| `replacement` in a custom pattern | `[REDACTED:<ID>]`, with the pattern's `id` in capitals | `[REDACTED:NAME]` |

`enabled: false` forwards responses unmasked and prints a warning at startup.

**Presets** (`--preset <name>`, or `extends: <name>` in the file):

| Preset | Unmatched tools | Purpose |
|---|---|---|
| `strict-readonly` | deny | Allows tools named like `get*`, `list*` or `search*`, unless the name also says it writes. SQL is read-only, common file tools can only read inside the project folder, and resources are denied |
| `dev-safe` | allow | Blocks SQL writes, keeps common file tools inside the project folder and away from secret files, and requires approval for tools named like `delete_*`, and for `write_pdf`, which can name more files where no rule sees them. Used by `init` |
| `pii-only` | allow | Masks responses only |

All three mask with every detector. Presets match common tool and argument names. A server with unusual names needs its own rules.

**Extending a preset.** With `extends`, the preset's rules and the file's rules all apply. Preset rule IDs start with the preset's name, as in `dev-safe/sql`, and a rule in the file with the same ID replaces that rule. An ID with a `/` that names no rule of the preset stops the proxy from starting. Settings in the file replace the preset's one key at a time, so a `detectors` list replaces the whole list.

```yaml
version: "1"
extends: strict-readonly
rules:
  - id: strict-readonly/sql   # replaces the preset's rule, which has to work for every database
    match:
      tools: ["query"]
    constraints:
      sql_readonly_ast:
        arg_field: sql
        dialect: postgresql
    action: allow
```

### 5.1 SQL read-only check (`sql_readonly_ast`)

- `dialect` is required: `postgresql`, `mysql` or `sqlite`. Databases disagree on where comments and strings end, so checking against the wrong one can let a write through.
- `dialect` can also be a list. SQL must then pass the check for every database in it. Presets cannot know the database, so they list all three. This blocks some harmless queries, such as those with PostgreSQL's `ILIKE`, until a rule names the database.
- **Before parsing,** denies SQL with a `;` anywhere but the end, a comment, or a backslash directly before a quote, even inside a string value. The parser misreads some of these. In all three dialects it takes `SELECT '\'; DELETE FROM users; --'` for a single `SELECT`, but SQLite runs the `DELETE`.
- **A lexer comes first.** It splits the text by the database's own quoting rules and denies the words `INSERT`, `UPDATE`, `DELETE`, `MERGE` and `INTO` outside quotes, because a single `SELECT` or `WITH` cannot write without one of them. This does not depend on the parser, which takes some statements that delete rows for a `SELECT`. A column with such a name has to be quoted.
- It also denies what databases read differently: PostgreSQL's `$$text$$` and `U&"name"`, numbers that run into a word, and brackets without a partner.
- Parses the statement for each configured dialect and allows only a single `SELECT`, including `WITH ... SELECT`.
- **Anything that does not parse is denied.** Some valid but unusual queries will be blocked.
- Denies stacked statements, mutations anywhere in the tree including CTEs, `SELECT ... INTO`, locking reads, `EXPLAIN ANALYZE`, `PRAGMA`, `ATTACH` and `COPY`.
- Denies a built-in list of functions with side effects, such as `pg_read_file`, `lo_export`, `setval`, `dblink` and `load_extension`. Function names that start with a verb such as `delete_` or `create_` are denied too, and so is every `pg_` function and SQLite `pragma_` table that is not on a list of harmless ones. The list cannot cover all user-defined functions, so a read-only database role is still recommended.

### 5.2 Path jail (`path_jail`)

- `allowed_roots` are relative to the policy file's folder, not the working directory, because a client can start a server in `/`. With a preset and no file, the working directory is used.
- A root in the file that is a whole drive or file system stops the proxy from starting.
- A preset allows only the project folder. If that would be a whole drive, the home folder or a folder above it, the preset allows no files and prints a warning at startup. Servers without file tools still work.
- Resolves `..`, symlinks and Windows short names with `fs.realpath.native`. Plain `fs.realpath` keeps short names, and `ENV~1` opens `.env`. For a file that does not exist yet, it resolves the nearest existing parent.
- `allowed_roots` are resolved again on every call. A root that has become a link to a whole drive allows nothing.
- Relative paths in a call resolve against the proxy's working directory, which the server inherits.
- A path must pass in every way a server could read it: with `%2e` and similar codes decoded, with `~/` as the home folder, and on Linux and macOS with a link followed before the `..` after it. Links to nothing are denied, because writing through one creates its target.
- `deny_globs` are checked against both the requested and the resolved path, and always ignore case. In them, `*` stays inside one name and `**` stands for any number of folders. Other wildcards, such as `?` or `{pem,key}`, stop the proxy from starting.
- A glob that matches a folder covers everything in it. One without a slash, such as `.env`, matches in every folder. Other globs start at the allowed root, unless they begin with `/`, a drive or `~/`.
- The policy file, the audit log and `~/.mcp-breakwater` are always denied, even inside an allowed root. A tool that moves or deletes the whole folder around them can still reach them.
- Rejects control characters, URLs and paths over 4,096 characters. On Windows, also UNC paths, device names, alternate data streams, and names that end in a dot or space, because most programs ignore those. Windows comparisons ignore case.
- `file://` URIs must start with `file:///` and have no `?` or `#`.

### 5.3 URL allowlist (`url_allowlist`)

- Parses with the WHATWG URL parser and compares exact hostnames, so `npmjs.org` does not cover `registry.npmjs.org`. `*.example.com` matches subdomains but not `example.com`.
- Only `http` and `https`. URLs with embedded credentials are denied, as are IP addresses unless listed.
- The host must be written the way the parser returns it, apart from capitals. `%64ocs.github.com`, `0x7f.1`, full-width letters and names in other scripts are denied. Write `xn--...` for those.
- Spaces, backslashes and invisible characters are denied.
- Ports are not checked.

## 6. Egress redaction

Applies to **every** server-to-client message: tool results, `structuredContent`, resources, prompts, errors, notifications and the server's own requests. Each match is replaced with a fixed tag:

| Detector | Tag | Finds |
|---|---|---|
| `email` | `[REDACTED:EMAIL]` | Addresses with a domain name. Not the user in a URL without a password, such as `postgres://readonly@staging.internal` |
| `phone` | `[REDACTED:PHONE]` | US numbers written like `415-555-0123` or `(415) 555-0123`, numbers that start with `+`, and other numbers under a label such as `phone`, `mobile` or `fax` |
| `ssn` | `[REDACTED:SSN]` | `123-45-6789`, and nine digits written in other ways under a label such as `ssn` |
| `credit_card_luhn` | `[REDACTED:CREDIT_CARD]` | 14 to 19 digits that start like a known card brand and pass the Luhn check |
| `aws_access_key` | `[REDACTED:AWS_KEY]` | Access key IDs, Bedrock API keys, and secret keys and session tokens under their usual names |
| `github_token` | `[REDACTED:GITHUB_TOKEN]` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and `github_pat_` tokens |
| `stripe_key` | `[REDACTED:STRIPE_KEY]` | Secret keys, restricted keys and webhook secrets |
| `anthropic_key` | `[REDACTED:ANTHROPIC_KEY]` | `sk-ant-` keys |
| `openai_key` | `[REDACTED:OPENAI_KEY]` | Other `sk-` keys, including those of OpenRouter |
| `private_key_pem` | `[REDACTED:PRIVATE_KEY]` | PEM and PGP private key blocks, also with one end cut off |
| `jwt` | `[REDACTED:JWT]` | Signed, unsigned and encrypted tokens |
| `high_entropy` | `[REDACTED:HIGH_ENTROPY]` | Random-looking tokens of 32 characters or more, with letters and digits. In a full path to a file, such as `/var/folders/...` or `C:/...`, each name counts on its own |

**What is scanned.** All string values, numbers and object keys. Strings that contain JSON or JSON Lines are parsed and scanned inside, so the inner JSON stays valid.

**What changes.** Only the matches, and `outputSchema` as described below. A message without either is forwarded byte for byte. A masked number becomes a string. If masking makes two keys of an object equal, the later one is numbered, as in `[REDACTED:EMAIL] (2)`, because clients keep only one of two equal keys.

**Labels.** An object key counts as the label of its value, so `{"ssn": 123456789}` is masked and `{"order": 123456789}` is not.

**Disguises.** Before the search, JSON, URL and HTML codes are decoded, full-width characters, long dashes and the digits of other scripts become ASCII, and invisible characters and terminal colors are ignored. So `jane%40example.com` is masked too.

**Overlaps.** Overlapping matches are merged, and the earliest, longest match names the tag. Secrets with a known format are searched for first, so the token in `https://<token>@github.com` is not taken for an email.

**Custom patterns** replace the whole match. They search the text as it is, without undoing disguises.

**Not scanned.** The client has to return, compare or open these unchanged. Each is skipped only in the place where the protocol defines it:

- `jsonrpc`, `id` and `method`, and the `requestState` and `nextCursor` of a result.
- Names of tools and prompts, progress tokens, the keys of `inputRequests`, and the IDs of requests, tasks, subscriptions, elicitations and sampling tool calls.
- The `url` that an elicitation asks the user to open.
- Images, audio and binary resources in base64. Any other text in their place is scanned, without `high_entropy`.

**`outputSchema` is hidden.** The official SDK client checks results against it, and would reject one in which an email or a number was masked. While masking is on, `tools/list` therefore names it `x-outputSchema`. Clients lose the type information.

**What `high_entropy` skips.** It is the detector most likely to mask something harmless, and can be left out of `detectors`. It skips:

- UUIDs, and hex as long as a common hash (32, 40, 56, 64, 96 or 128 digits), such as Git commit IDs.
- Fingerprints such as `sha512-...`, `data:` URIs, certificates, public keys and Stripe's publishable keys.
- Google Docs and Drive links, and values named as an ID, URI, parent, cursor or page token. Without these, a model could not open the files it found. Session IDs are masked.
- Tokens longer than 4,096 characters, which are files.

**What is missed:**

- Passwords, and other secrets without a known format. In `postgres://admin:hunter2@db.example.com` the password is masked, because it looks like an email address. With an IP address or `localhost` it is not.
- Phone numbers and SSNs written as bare digits or with spaces, if no label names them.
- Secrets that look like a hash, and random tokens without a digit.

**What is masked but should not be:** the login in `scp file jane@host.example.com:/tmp`, which looks like an email address. A resource whose URI holds an email address cannot be opened, because the client only gets the masked URI.

## 7. Approval gate

stdin carries JSON-RPC, so the proxy never prompts there.

1. A held call opens an HTTP listener on `127.0.0.1` with a random port. The port and a random 256-bit token go in a user-only file under `~/.mcp-breakwater/run/`. Each held call has its own port, token and file, and all three end with the decision.
2. `mcp-breakwater approve`, in another terminal, shows the tool, rule, folder and masked arguments, then asks for a decision. It shows waiting calls one at a time, oldest first. Only `y` or `yes` approves.
3. Rejection, timeout, a lost channel or a cancelled request all deny the call. The default timeout is 30 seconds.

Each approval covers one call. Under MCP 2026-07-28, a tool that asks for more input is called again, and that second call needs its own approval.

**While a call is held**

- Other messages pass, so a later call can reach the server first.
- A cancelled call is dropped without a reply, as MCP asks, and the server hears of neither the call nor the cancellation.
- Another message with the ID of a held call is refused with `-32600`.
- At most 20 calls are held. Further ones are denied, and so is a `resources/read` without an ID, because nobody would hear of its result.
- If the client closes stdin, all held calls are denied.
- An approved call is checked against the policy again before it is forwarded, because a folder may have become a link in the meantime. It is then forwarded byte for byte.

**The channel** answers only requests with the right token and `Host`, and none with an `Origin`, so web pages cannot use it.

**What the user sees** is masked with every detector and the policy's custom patterns. Invisible characters are written out, such as `\u{202e}`, so that a call cannot rearrange the terminal. Arguments over 4,000 characters are cut, and whole numbers above 2^53 are rounded. Both are marked.

**Stray keys** cannot approve a call. `approve` drops what was typed before the question, pauses for two seconds after a call has expired, and takes answers only from a terminal, not from a pipe.

## 8. Errors returned to the client

| Code | Meaning |
|---|---|
| `-31001` | Denied by policy |
| `-31002` | Approval rejected or timed out |
| `-32603` | A response could not be checked for PII and secrets, so it was withheld |

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-31001,"message":"Blocked by mcp-breakwater rule 'db-readonly-ast': sql: DELETE is not allowed, only SELECT. Fix: send one SELECT statement, or ask the user to make the change.","data":{"rule_id":"db-readonly-ast","reason":"sql_not_read_only"}}}
```

| `reason` | Meaning |
|---|---|
| `no_matching_rule` | No rule matches, and the default is not `allow`. `rule_id` is `default` |
| `denied_by_rule` | A rule with `action: deny` |
| `sql_not_read_only`, `sql_not_parsed` | `sql_readonly_ast` failed |
| `path_not_allowed`, `url_not_allowed`, `secret_in_arguments` | `path_jail`, `url_allowlist` or `block_secrets` failed |
| `missing_argument`, `invalid_argument` | A rule has to check an argument that is not there, or is not text |
| `invalid_request` | No proper tool name, URI or `arguments`. `rule_id` is `default` |
| `check_failed` | A check had an error or took too long |
| `approval_rejected`, `approval_timeout` | With `-31002`: the user said no, or nobody answered in time |
| `audit_unavailable` | The audit log cannot be written |
| `approval_unavailable` | With `-31002`: the call could not be held |

Each message is one line that names the rule, the argument, the reason and a fix. It never repeats argument values, and names arguments as the policy does, not as the call does. The model reads it, so the fix is something that the model can do, or says to ask the user. It never tells the model to change the policy.

Messages that are not valid JSON-RPC get the standard codes, such as `-32700`, also with a reason and a fix. MCP clients may, but do not have to, show protocol errors to the model.

## 9. Audit log

One JSON object per line, one line per tool call or resource read, plus one for any other message that was blocked or redacted.

| Field | Content |
|---|---|
| `timestamp` | When the message arrived. ISO 8601, UTC |
| `mode` | `enforce` or `observe` |
| `tool` | Tool name after redaction, up to 200 characters, or the method name if not a tool call. `(invalid message)` and `(unknown request)` stand for messages that have neither |
| `action` | See below |
| `rule_id` | Deciding rule, or `default` |
| `redactions_count` | Values masked, or in observe mode, values that would be masked |
| `latency_ms` | Time spent in the proxy, excluding the server, the approval wait and the write to this log |
| `args_sha256` | HMAC-SHA-256 of the arguments, or of a resource's URI, exactly as sent. `null` if there are none. The key is created on first run in `~/.mcp-breakwater/audit.key` |

| Action | Meaning |
|---|---|
| `allow` | Forwarded. For a message that is not a call: forwarded after masking |
| `deny` | Blocked by a rule, a failed check or an invalid message, or because it could not be held for approval |
| `approved`, `rejected`, `timeout` | What became of a call that needed approval |
| `cancelled` | The client cancelled a call while it waited for approval |
| `withheld` | The call ran, but its response could not be checked and was not forwarded |
| `would_deny`, `would_require_approval` | Observe mode only |

Raw arguments, response content and matched values are never written.

- **When a line is written.** At the server's answer, because only then is `redactions_count` known. So lines are not always in order of time. A call that the client cancels, or that was never answered when the proxy ends, gets its line then, with a count of 0.
- **What can be missing.** If the proxy is killed, calls that were still running have no line. Lines that the server prints to stdout and that are not JSON-RPC are noted on stderr only.
- **If a write fails** in enforce mode, tool calls and resource reads are denied with `audit_unavailable`. The proxy tries to log each denied call, and allows calls again after the first line that works. The call whose line failed has already run. In observe mode, calls go on and a warning is printed.
- **The file** is opened for each line, so it can be moved or deleted at any time. Several proxies can share it. It is never shortened or rotated. On Linux and macOS, only the user can read it.

## 10. Threat matrix

| Threat | v0.1 | Boundary |
|---|---|---|
| Model sees PII or secrets in a tool response | **Enforced** for listed detectors | Misses the formats listed at the end of section 6, encoded or encrypted values, images, binary blobs, and secrets split across values |
| SQL writes through a query tool | **Enforced** when the SQL argument is configured | User-defined functions with side effects; use a read-only role too |
| Reading files outside the workspace | **Enforced** for configured path arguments | A symlink swapped between check and use; servers that resolve relative paths against another folder; hard links; paths hidden inside other arguments, such as shell commands; a search through file contents, which can return lines from secret files inside the workspace |
| Reading files through `resources/read` | **Enforced** by URI rules and the path jail | Custom URI schemes that map to files can only be allowed or denied by pattern |
| Sending data to unapproved domains | **Enforced** for configured URL arguments | Redirects, DNS changes, and data sent to an allowed domain |
| Destructive calls without a human | **Enforced** by the approval gate | See the next row |
| Agent approves its own call | **Not prevented** | An agent with shell access as the same user can read the token and approve. Do not rely on the gate against such an agent |
| Agent edits the policy or client config | **Not prevented** | Same-user file access; protect the files with OS permissions |
| Malicious MCP server | **Not prevented** | The server runs with your privileges and can use the network or files directly. Tool names are trusted to mean what they say |
| A project that brings its own programs | **Not prevented** | On Windows, `npx.cmd`, `node.exe` and similar files in the folder that the client starts the proxy in run in place of the real programs. On every system, `npx` prefers a package in the project's `node_modules`, even with a pinned version, so a planted copy can replace the server or mcp-breakwater |
| A project replaces the server or mcp-breakwater | **Prevented** for programs in the project folder | `npx` prefers a package in the project's `node_modules`, even with a pinned version, and adds its `node_modules/.bin` to PATH. This happens before the proxy can act. For a project you do not trust, use full paths to installed files |
| Prompt injection | **Not detected** | Limits what an injected instruction can do through this server only |
| Servers or built-in tools not wrapped | **Not covered** | Each server must be wrapped |
| Slow custom regex | **Limited** in `match.args`, where a check may take 2 seconds | Not limited in `custom_patterns`. Policy authors are trusted; patterns have a length limit |

## 11. CLI

First run, target under 60 seconds from an empty npm cache to the first protected call. `npm run test:install` checks it, also in CI:

```
$ npx -y mcp-breakwater init

Found 2 MCP servers in Claude Code (.mcp.json)
  postgres  npx @modelcontextprotocol/server-postgres  will wrap
  linear    -                                          skipped: only stdio servers are supported in v0.1

Will create  /home/me/app/policy.yaml  (preset: dev-safe)
Will edit    /home/me/app/.mcp.json  (backup: .mcp.json.breakwater-backup)
Will start   each protected server once, to list its tools

Apply? [Y/n] y
Wrapped 1 server in Claude Code (.mcp.json).
Checking...
  ok    policy /home/me/app/policy.yaml
        valid, test secrets masked, blocked call stopped
  warn  linear, Claude Code (.mcp.json)
        not protected: only stdio servers are supported in v0.1
  ok    postgres, Claude Code (.mcp.json)
        protected, started, 1 tool
Restart Claude Code to use the change.
```

| Command | Does | Main flags |
|---|---|---|
| `init` | Creates `policy.yaml`, then runs `wrap` and `doctor` | `--preset`, `--client`, `--config`, `--yes` |
| `wrap [server...]` | Backs up and edits client configs | `--client claude-desktop\|claude-code\|cursor`, `--config <path>`, `--policy` or `--preset`, `--dry-run`, `--undo`, `--yes` |
| `audit` | Prints the audit log as a table | `--tail <n>`, `--blocked`, `--redacted`, `--json`, `--policy` |
| `approve` | Waits for held calls and asks for a decision; needs a terminal | |
| `doctor` | Validates the policy and configs, and tests interception | `--policy`, `--client`, `--config`, `--json`, `--yes` |
| *(none)* `-- <cmd>` | Runs the proxy | `--policy` or `--preset` (one is required), `--mode` |

**Client configs.** Without `--client` or `--config`, `init`, `wrap` and `doctor` use each of these files that exists:

| Client | Files |
|---|---|
| Claude Desktop | `claude_desktop_config.json` in `~/Library/Application Support/Claude`, `%APPDATA%\Claude` or `~/.config/Claude`. On Windows, also the private copy of an app from the Store or an MSIX installer |
| Claude Code | `.mcp.json` in this folder |
| Cursor | `.cursor/mcp.json` in this folder and in the home folder |

`~/.claude.json` is only mentioned, because Claude Code keeps other state there and rewrites it while it runs. `--config` changes it, but only the servers for all projects.

- **What `wrap` changes.** Only `command` and `args` of an entry. The rest of the file stays byte for byte. The file is replaced in one step, and only if nobody changed it while the user was asked. If any config cannot be read, none is changed.
- `wrap` needs `./policy.yaml`, `--policy` or `--preset`. It never wraps a server twice and writes absolute policy paths, because clients start servers from varying folders.
- **How the proxy is started.** A run through `npx` writes `npx -y mcp-breakwater@<version>`, so that an update is the user's choice. Any other run writes the paths of Node and of the CLI that is running.
- **Updates.** A newer version that runs through `npx` replaces only an older version number in a wrapped entry. The entry keeps its policy and options, so no policy is needed. It never goes back to an older version, and leaves tags and ranges such as `latest` alone. `doctor` warns about older versions.
- Each `wrap` makes a new backup and never overwrites one. A backup can hold the same tokens as the config.
- `wrap --undo` unwraps the entries in place, so later edits to the config survive.
- **What `init` allows.** Its policy extends the preset. For the reference file server, it adds the folders in that server's arguments, because a desktop app has no project folder. It leaves out a whole drive, the home folder and folders above it, and says so. It never changes a policy that exists.
- **Asking.** `init` and `wrap` ask before they change anything. Without a terminal they need `--yes`.
- `doctor` tests the policy against a built-in test server, behind the real proxy: every active detector gets a value to mask, and a call that the policy denies must not arrive. These calls are not in the audit log.
- `doctor` starts your own servers only to list their tools and never calls those tools. It asks first, because a config that came with a project can name any command. Without a terminal, or with `--json`, it needs `--yes`. Servers whose config has `${...}` variables are not started.
- `init` and `wrap` write to stderr, and `doctor` writes its report to stdout.
- `doctor` exits with 0 if there are only warnings, such as a server that is not protected.
- `audit` prints every line unless filtered. `--blocked` and `--redacted` together show both kinds, and `--blocked` includes what observe mode would have stopped. `--policy` finds the log of a policy that sets `audit_log`. Damaged lines are skipped and counted on stderr.
- If the server stops by itself with an error, the proxy says so on stderr, because clients only show that the connection closed.
- Before Node 20, the CLI stops with exit code 2 and says which version it needs. `npx` only warns.
- Each error states the field, the reason and a one-line fix:

```
policy.yaml:36  rules[0].constraints.sql_readonly_ast.dialect: "postgres" is not supported.
Fix: use one of postgresql, mysql, sqlite.
```

Exit codes: `0` success, `1` runtime failure, `2` invalid policy, config or usage. In proxy mode, the server's own exit code is passed through.

## 12. Technical choices

| Choice | Reason | Trade-off |
|---|---|---|
| Bundle all dependencies into the published file | `node-sql-parser` is 92 MB unpacked, too slow for a first `npx`. The three dialects we need are under 1 MB in total (1.4 MB once bundled) | Third-party license notices must ship with the bundle |
| Node 20 minimum | Requested, and still widely installed | Node 20 reached end of life on 2026-04-30. Vitest stays on 4.x, since 5.x needs Node 22.12+ |
| `require_approval` over local HTTP | Works on all three platforms with no dependencies | Same-user processes are trusted |
| Rules are order-independent | Reordering a file cannot open a hole | Exceptions to a deny must be written into its patterns or `match.args` |

Performance target: under 5 ms added per tool call at p99, for responses up to 10 KB. `npm run bench` measures it with real processes and calls made one right after another. The target does not cover:

- **Larger responses.** Masking has to read all of the text, which takes 60 to 90 ms per MB.
- **Computers that save power between calls.** On the test laptop, an SQL call after a pause took up to 12 ms, because the processor had slowed down.
- **The start.** The proxy adds about 0.2 s until the first answer.

## 13. Testing rules

- Integration tests spawn a real MCP server process and use a real SQLite file. Transport, framing and matchers are never mocked.
- Every security rule has tests that it blocks or masks, tests that safe input passes unchanged, and bypass tests: SQL comments, stacked statements, CTE mutations, mixed case, URL and Unicode tricks, and messages split across chunks.

## 14. Source layout

One folder per area:

```
src/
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
examples/
  demo-sandbox/  a server with made-up data to try      (M9)
```

Revisit after v0.1: HTTP transport and stronger separation between the agent and the approver.
