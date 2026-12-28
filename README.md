# mcp-breakwater

**An MCP firewall that runs on your computer. It blocks dangerous tool calls, and redacts PII and API keys before the model sees them.** For Claude Code, Claude Desktop, Cursor and other MCP clients.

[![CI](https://github.com/Krishna-asi/mcp-breakwater/actions/workflows/ci.yml/badge.svg)](https://github.com/Krishna-asi/mcp-breakwater/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node.js 20 or later](https://img.shields.io/badge/node-%E2%89%A5%2020-brightgreen.svg)](#run-from-source)
[![Open source](https://img.shields.io/badge/open-source-orange.svg)](CONTRIBUTING.md)

![A terminal: a query returns customers with emails, SSNs and Stripe keys masked, a DELETE is blocked, and the audit log lists both calls](demo/demo.gif)

A script plays the agent here, with made-up customers. The calls and answers are real: [record-demo.tape](demo/record-demo.tape) makes this recording. Try it yourself, with Node.js 20 or later:

```sh
git clone https://github.com/Krishna-asi/mcp-breakwater.git
cd mcp-breakwater
npm ci
npm run demo
```

The demo does not change your own configs. To protect your own servers, see [Run from source](#run-from-source).

> **Early version, not on npm yet.** The `npx -y mcp-breakwater` commands on this page will work once it is. A project can replace servers that start with `npx`, so use it only in projects you trust: see [the limits](#what-it-blocks-and-what-it-does-not).

- **No LLM and no cloud.** Parsers, patterns and your rules decide, on your computer.
- **Any local MCP server.** One line in your client's config. The server does not change.
- **Denies when in doubt.** If a check fails or nobody answers, the call is blocked.

**Contents:** [Before and after](#before-and-after) · [Use cases](#use-cases) · [What it blocks](#what-it-blocks-and-what-it-does-not) · [Speed](#speed) · [Use](#use) · [Your own rules](#write-your-own-rules) · [When something is blocked](#when-something-is-blocked) · [Contributing](#contributing)

## Before and after

```diff
 "db": {
   "command": "npx",
-  "args": ["-y", "@bytebase/dbhub@latest", "--dsn", "postgresql://localhost/mydb"]
+  "args": ["-y", "mcp-breakwater", "--policy", "/path/to/database.yaml", "--",
+           "npx", "-y", "@bytebase/dbhub@latest", "--dsn", "postgresql://localhost/mydb"]
 }
```

Everything after `--` is the server's own command. `init` makes this change for you, and `wrap --undo` takes it back.

## Use cases

Each policy below is a file in [examples/policies](examples/policies), and [tests](tests/integration/examples.test.ts) run it in front of a real server. Copy one, adjust the names, and pass it with `--policy`. All of them mask personal data and keys in responses.

### 1. Let an agent query your database, but not change it

For Postgres, MySQL and SQLite servers, such as DBHub. A SQL parser lets only a single `SELECT` through, so comments, stacked statements and `WITH ... DELETE` do not get past it. Emails, phone numbers and SSNs in the rows are masked. [database.yaml](examples/policies/database.yaml):

```yaml
version: "1"
defaults:
  action: deny # for every tool that is not listed here
rules:
  - id: read-only-sql
    match:
      tools: [execute_sql, query, read_query]
    constraints:
      sql_readonly_ast:
        arg_field: [sql, query]
        dialect: postgresql # or mysql, sqlite
    action: allow
  - id: schema
    match:
      tools: [search_objects, list_tables, describe_table]
    action: allow
```

### 2. Keep file access in the project, and away from secrets

For the filesystem server. Paths are resolved first, so `../`, links and `%2e` do not help. If a key was copied into a log or a source file, it is masked. Put the policy in your project folder. [files.yaml](examples/policies/files.yaml):

```yaml
version: "1"
defaults:
  action: deny
rules:
  - id: project-only
    match:
      tools:
        [read_file, read_text_file, read_media_file, read_multiple_files, get_file_info, search_files,
         list_directory, list_directory_with_sizes, directory_tree,
         write_file, append_file, edit_file, create_directory, move_file, copy_file, delete_file, delete_directory]
    constraints:
      path_jail:
        arg_field: [path, paths, source, destination]
        allowed_roots: ["./"] # the folder of this file
        deny_globs: ["**/.env*", "**/.ssh/**", "**/.aws/**", "**/*.pem", "**/*.key"]
    action: allow
  - id: ask-before-deleting
    match:
      tools: ["delete_*"]
    action: require_approval
```

### 3. Approve what others will see

For GitHub, Linear and Slack servers. Reading works as usual. Everything else waits until you approve it with `npx -y mcp-breakwater approve` in a terminal, and is denied if you do not. [saas-approval.yaml](examples/policies/saas-approval.yaml):

```yaml
version: "1"
defaults:
  action: require_approval # merge_pull_request, delete_*, slack_post_message and all others
  approval_timeout_seconds: 60
rules:
  - id: reading
    match:
      tools:
        # GitHub and Linear
        ["get_*", "list_*", "search_*", issue_read, pull_request_read,
        # Slack
         slack_list_channels, "slack_get_*", channels_list, users_search,
         conversations_history, conversations_replies, conversations_search_messages]
    action: allow
```

### 4. Limit where data can be sent

For fetch and browser servers. If a web page tricks the agent into sending your data away, the request goes only to sites on your list, and not with a key in it. [web.yaml](examples/policies/web.yaml):

```yaml
version: "1"
defaults:
  action: deny # also browser_click and browser_type, which could send data anywhere
rules:
  - id: known-sites
    match:
      tools: [fetch, browser_navigate]
    constraints:
      url_allowlist:
        arg_field: url
        allowed_domains: [docs.github.com, "*.python.org"]
      block_secrets: true # denies the call if any argument holds an API key or a token
    action: allow
  - id: look-at-page
    match:
      tools: [browser_snapshot]
    action: allow
```

A page can still redirect, and a browser follows links and loads other sites by itself. This checks only the address in the call.

### 5. Try it without breaking anything

For servers you already use. In observe mode, every call passes, and a local log shows what would have been blocked, as `would_deny`. [observe.yaml](examples/policies/observe.yaml):

```yaml
version: "1"
extends: strict-readonly
mode: observe # blocks and masks nothing. Remove this line to protect
```

After a few days, run `npx -y mcp-breakwater audit --blocked`. The log has no arguments or responses, only a keyed SHA-256 hash (HMAC) of the arguments. It is append-only, but not tamper-proof: whoever can write the file can change it.

### 6. Look up customers and bills, but never move money

For Stripe and CRM servers. Refunds and cancellations are blocked. Card numbers, emails and customer IDs are masked. [billing.yaml](examples/policies/billing.yaml):

```yaml
version: "1"
defaults:
  action: deny # create_refund, cancel_subscription, send_money and all others
rules:
  - id: billing-reads
    match:
      tools: [stripe_api_read, stripe_api_search, stripe_api_details, search_stripe_documentation]
    action: allow
  - id: no-billing-writes # Stripe's server makes refunds and cancellations with this one tool
    match:
      tools: [stripe_api_write]
    action: deny
egress_redaction:
  custom_patterns:
    - id: customer_id
      regex: '\bcus_[A-Za-z0-9]{8,}\b'
```

Names, postal addresses and the last 4 digits of a card stay visible. For another CRM, replace the tool names.

Stripe and Linear run their servers remotely. mcp-breakwater needs a local command, so connect them through [mcp-remote](https://github.com/geelen/mcp-remote): put `npx -y mcp-remote https://mcp.linear.app/mcp` after the `--`.

## What it blocks, and what it does not

| Threat | | Limits |
|---|---|---|
| The model sees personal data or keys | **Masked** | Only [known formats](SPEC.md#6-egress-redaction). Not names, street addresses, most passwords, images, or encoded values |
| SQL that writes | **Blocked** | Functions of your own that write. Use a read-only database user too. Some harmless SQL is blocked as well |
| Files outside the project, or with secrets | **Blocked** | Paths inside other arguments, such as shell commands. A search in file contents can show lines of secret files in the project |
| Data sent to unknown sites | **Blocked** | Redirects, and data sent to a site on your list |
| Destructive calls | **Held for you** | An agent that can run commands as you can also approve its own calls |
| A malicious MCP server | Not prevented | It runs with your rights. This is not a sandbox |
| A project that brings its own programs | Partly prevented | A file such as `npx.cmd` in the project folder does not run in place of the real program. But `npx` prefers a package in the project's `node_modules`, so a planted copy can replace the server or mcp-breakwater itself |
| Prompt injection | Not detected | Your rules limit what it can do through this server |
| Tools that are not wrapped | Not covered | Such as the client's own file and shell tools |

The [full threat matrix](SPEC.md#10-threat-matrix) has the details.

## Speed

Time added to a whole tool call, measured between real processes on a laptop (Intel i5-8300H, Windows 11):

| Call | p50 | p99 |
|---|---|---|
| Tool name check | 1.0 ms | 2.1 ms |
| SQL check, one database | 1.6 ms | 2.9 ms |
| File path check | 1.8 ms | 2.9 ms |
| Response of 10 KB, with values to mask | 2.0 ms | 4.4 ms |
| Response of 100 KB, with values to mask | 9.8 ms | 14.3 ms |
| Response of 1 MB, with values to mask | 92 ms | 147 ms |

These are for calls that follow each other. After a pause, the laptop slows down, and a SQL check with a preset took 6.2 ms, or 11.7 ms at p99. `npm run bench` measures it on your computer, and [PROGRESS.md](PROGRESS.md#benchmarks) has all results.

## Use

### Run from source

You need Node.js 20 or later, on Windows, macOS or Linux.

```sh
git clone https://github.com/Krishna-asi/mcp-breakwater.git
cd mcp-breakwater
npm ci
npm run build
```

Then write `node /path/to/mcp-breakwater/dist/cli.js` wherever this page says `npx -y mcp-breakwater`. In a client config, that is `"command": "node"`, with the path as the first of the `args` in place of `"-y", "mcp-breakwater"`. Keep the folder where it is, because your configs point to it.

`npm run demo` sets up a small shop database with made-up customers, and shows the same calls with and without mcp-breakwater. You can then open it in Claude Code or Cursor: see [the demo's guide](examples/demo-sandbox/README.md). It does not change your own configs.

### Set up

`init` finds the MCP servers of Claude Desktop, Claude Code and Cursor, and puts mcp-breakwater in front of each one. Run it in your project folder. It shows what it will change and asks first. It creates `policy.yaml`, makes a backup of each config, and checks that everything works. Then restart your client.

| Command | What it does |
|---|---|
| `init --client cursor` | Sets up only one client: `claude-desktop`, `claude-code` or `cursor` |
| `wrap --dry-run` | Shows what would change |
| `wrap my-server` | Protects one server, with the `policy.yaml` in this folder |
| `wrap --undo` | Puts your servers' own commands back |
| `doctor` | Checks the policy, the configs and the protected servers |

Servers in `~/.claude.json` are not changed unless you close Claude Code and add `--config ~/.claude.json`.

If you edit a config by hand, use full paths. On Windows, write them with `/`, as in `C:/code/project`. A server file in the current folder needs `./` before its name. Wrap each server separately.

### Update

`init` and `wrap` write a fixed version into your configs, such as `mcp-breakwater@0.1.0`, so an update is your choice:

```sh
npx -y mcp-breakwater@latest wrap
```

It shows what will change and asks first. Each server keeps its policy. Add `--config` if you used it to wrap a server. Then restart your client. `doctor` tells you if a server uses an older version than the one you run it with.

### Start from a preset

The `policy.yaml` from `init` builds on `dev-safe`, one of three presets:

| Preset | What it does |
|---|---|
| `strict-readonly` | Allows only tools that look read-only, read-only SQL, and reading files in the project folder. Blocks the rest |
| `dev-safe` | Allows most tools. Blocks SQL writes, keeps file tools in the project folder and away from secret files, and asks before tools named like `delete_*` |
| `pii-only` | Allows every call and only masks responses |

All three mask responses. They recognize common tool names, so a server with unusual names needs rules of its own.

Without a file, use `--preset dev-safe` in place of `--policy <file>`. The project folder is then the folder the client starts the server in. Many desktop apps do not start it in your project, so a file is safer for servers that work with files.

### Approve calls

Keep this open in a terminal:

```sh
npx -y mcp-breakwater approve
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

### See what happened

```sh
npx -y mcp-breakwater audit --tail 20
```

```
TIME (UTC)           ACTION    TOOL            RULE                  MASKED   MS
2026-12-25 10:00:03  allow     read_text_file  dev-safe/files             1  2.1
2026-12-25 10:00:09  deny      query           dev-safe/sql               0  1.4
2026-12-25 10:01:30  approved  delete_branch   dev-safe/destructive       0  0.6
```

Add `--blocked` or `--redacted` to see only those calls, or `--json` for every field. The log is in `~/.mcp-breakwater/audit.jsonl`. It has no arguments or responses, only a keyed hash of the arguments. It grows until you move or delete it, which you can do at any time.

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

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) explains the setup, the tests and the rules that keep this safe. [Good first issues](https://github.com/Krishna-asi/mcp-breakwater/labels/good%20first%20issue) are a place to start.

mcp-breakwater works with servers that the client starts with a command (stdio), and speaks to nothing else. [SPEC.md](SPEC.md) describes how it works, and [PROGRESS.md](PROGRESS.md) what is done and open. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
