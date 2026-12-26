# mcp-breakwater

A local proxy that sits between an AI client, such as Claude or Cursor, and an MCP server. It checks every tool call before the server sees it, and masks personal data and secrets in what comes back before the model sees it.

- **Blocks risky calls.** SQL that writes, files outside your project, secret files, and web addresses you have not allowed.
- **Asks you first.** Calls such as `delete_*` can wait until you approve them in a terminal.
- **Masks responses.** Emails, phone numbers, SSNs, card numbers, API keys, private keys and more become tags such as `[REDACTED:EMAIL]`.
- **Keeps a log.** Every call and what happened to it, without its arguments or response.
- **Predictable.** Decisions come from parsers, patterns and your rules. It makes no LLM calls and no network calls of its own.
- **Denies when in doubt.** If a check fails or nobody answers, the call is blocked.

```
AI client  -->  mcp-breakwater: check, ask  -->  MCP server
AI client  <--  mcp-breakwater: mask        <--  MCP server
```

> **Status: in development.** It is not on npm yet, so you run it from source. See [PROGRESS.md](PROGRESS.md).

## Install

You need Node.js 20 or later, on Windows, macOS or Linux.

```sh
git clone https://github.com/Krishna-asi/mcp-breakwater.git
cd mcp-breakwater
npm ci
npm run build
node dist/cli.js --help
```

## Try the demo

```sh
npm run demo
```

This sets up a small shop database with made-up customers, and shows the same calls with and without mcp-breakwater. You can then open it in Claude Code or Cursor: see [the demo's guide](examples/demo-sandbox/README.md). It does not change your own configs.

## Set up

In your project folder, run:

```sh
node /path/to/mcp-breakwater/dist/cli.js init
```

It finds the MCP servers of Claude Desktop, Claude Code (`.mcp.json`) and Cursor, creates `policy.yaml`, puts the proxy in front of each server, and checks that it works. It shows what it will change and asks first. It also makes a backup of each config. Then restart your client.

| Command | What it does |
|---|---|
| `init --client cursor` | Sets up only one client: `claude-desktop`, `claude-code` or `cursor` |
| `wrap --dry-run` | Shows what would change |
| `wrap my-server` | Protects one server, with the `policy.yaml` in this folder |
| `wrap --undo` | Puts your servers' own commands back |
| `doctor` | Checks the policy, the configs and the protected servers |

Keep the mcp-breakwater folder where it is, because your configs point to it. Servers in `~/.claude.json` are not changed unless you close Claude Code and add `--config ~/.claude.json`.

## Use

### 1. Or set it up by hand

In your client's MCP config, put mcp-breakwater before the server's own command. Everything after `--` is that command, unchanged.

Before:

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"]
    }
  }
}
```

After:

```json
{
  "mcpServers": {
    "files": {
      "command": "node",
      "args": [
        "/path/to/mcp-breakwater/dist/cli.js",
        "--policy", "/path/to/project/policy.yaml",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

Use full paths. On Windows, write them with `/`, as in `C:/code/project`. Wrap each server separately, then restart the client.

### 2. Choose a policy

The config above expects this file at `/path/to/project/policy.yaml`:

```yaml
version: "1"
extends: dev-safe
```

It builds on one of three presets:

| Preset | What it does |
|---|---|
| `strict-readonly` | Allows only tools that look read-only, read-only SQL, and reading files in the project folder. Blocks the rest |
| `dev-safe` | Allows most tools. Blocks SQL writes, keeps file tools in the project folder and away from secret files, and asks before tools named like `delete_*` |
| `pii-only` | Allows every call and only masks responses |

All three mask responses. They recognize common tool names, so a server with unusual names needs rules of its own.

Without a file, use `--preset dev-safe` in place of `--policy <file>`. The project folder is then the folder the client starts the server in. Many desktop apps do not start it in your project, so a file is safer for servers that work with files.

### 3. Approve calls

Keep this open in a terminal:

```sh
node /path/to/mcp-breakwater/dist/cli.js approve
```

It shows each waiting call, with secrets masked:

```
Call:   delete_branch
Rule:   dev-safe/destructive
Folder: /path/to/project
{
  "branch": "old-feature"
}
Expires in 30 s.
Approve this call? [y/N]
```

Only `y` or `yes` approves, and only that one call. After 30 seconds without an answer, the call is denied.

### 4. See what happened

```sh
node /path/to/mcp-breakwater/dist/cli.js audit --tail 20
```

```
TIME (UTC)           ACTION    TOOL            RULE                  MASKED   MS
2026-12-25 10:00:03  allow     read_text_file  dev-safe/files             1  2.1
2026-12-25 10:00:09  deny      query           dev-safe/sql               0  1.4
2026-12-25 10:01:30  approved  delete_branch   dev-safe/destructive       0  0.6
```

Add `--blocked` or `--redacted` to see only those calls, or `--json` for every field. The log is in `~/.mcp-breakwater/audit.jsonl`. It has no arguments or responses, only a keyed hash of the arguments. It grows until you move or delete it, which you can do at any time.

**To try a policy without blocking anything,** add `--mode observe` before the `--`. Nothing is blocked or masked, and the log shows what would have been, as `would_deny`. Do not leave it on, because it protects nothing.

## Write your own rules

Add rules to the policy file:

```yaml
version: "1"
extends: dev-safe

defaults:
  approval_timeout_seconds: 60

rules:
  # Ask before anything that others will see
  - id: ask-before-posting
    match:
      tools: ["create_pull_request", "merge_pull_request", "slack_post_message"]
    action: require_approval

  # Fetch only from these sites
  - id: fetch-allowlist
    match:
      tools: ["fetch"]
    constraints:
      url_allowlist:
        arg_field: url
        allowed_domains: ["docs.github.com", "*.npmjs.org"]
    action: allow

  # Never use this tool
  - id: no-shell
    match:
      tools: ["run_command"]
    action: deny

  # Name your database, so that fewer harmless queries are blocked
  - id: dev-safe/sql
    match:
      tools: ["query", "execute_sql"]
    constraints:
      sql_readonly_ast:
        arg_field: ["sql", "query"]
        dialect: postgresql # or mysql, sqlite
    action: allow

egress_redaction:
  custom_patterns:
    - id: customer_id
      regex: '\bCUST-[0-9]{8}\b'
```

- All matching rules count, in any order. The strictest result wins: `deny`, then `require_approval`, then `allow`.
- Your rules are added to the preset's. An ID such as `dev-safe/sql` replaces that preset rule, so list every tool it should cover.
- A mistake in the file stops the proxy from starting. The message names the line and the fix.

[SPEC.md](SPEC.md#5-policy-file) describes every option.

## When something is blocked

The model gets an error that names the rule, the argument, the reason and what to do about it. The same message goes to stderr, which most clients keep in their MCP logs.

| Code | Meaning | What to do |
|---|---|---|
| `-31001` | A rule denied the call | Change the rule, if the call should be allowed |
| `-31002` | The call was not approved | Run `approve`, then try again |

Run `audit --blocked` to see all of them.

## Limits

- **It is not a sandbox.** It checks calls from the client. It cannot stop what the server program does by itself.
- **Use a read-only database user too.** The SQL check cannot know every function in your database.
- **It blocks some harmless SQL.** With a preset alone, a query must be valid and read-only in PostgreSQL, MySQL and SQLite. Naming your database helps.
- **It does not mask everything.** Names, street addresses and most passwords have no reliable pattern.
- **It does not detect prompt injection.**
- **Only local servers.** It works with servers that the client starts with a command (stdio), not with remote ones over HTTP.
- It adds a few milliseconds to each call, and more to large responses: 60 to 90 ms per MB on a laptop. `npm run bench` measures it.

## Development

```sh
npm run typecheck
npm test
npm run test:install # Checks a fresh install through npx. Needs the network
```

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
