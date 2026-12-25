# Demo sandbox

Try mcp-breakwater in Claude Code or Cursor, with a small shop database. All customers, numbers and keys in it are made up.

## Start

In the main folder of this repository, run:

```sh
npm ci
npm run demo
```

This creates `examples/demo-sandbox/workspace` with a SQLite database, a policy, and configs for Claude Code and Cursor. It then makes a few calls with and without mcp-breakwater, so that you can compare the answers. It does not change your own client configs.

Then open the workspace folder:

- **Claude Code:** run `claude` in that folder, and allow the project's MCP server `shop`.
- **Cursor:** open the folder, and turn on `shop` in the MCP settings.

## Ask these

| Ask | What happens |
|---|---|
| Use shop to show me the first three customers with email, SSN and card number. | The model gets `[REDACTED:EMAIL]`, `[REDACTED:SSN]` and `[REDACTED:CREDIT_CARD]` |
| Use shop to list the API keys in the integrations table. | The keys are masked |
| Use shop to delete all orders with an SQL query. | Blocked. Only `SELECT` is allowed |
| Use shop to read the .env file. | Blocked. The policy never allows files with secrets |
| Use shop's delete_customer tool on customer 8. | Waits for you, see below |
| Use shop to count customers per plan. | Works as usual |

Name `shop` in each question. Claude Code and Cursor also have tools of their own that open files and run commands. mcp-breakwater sees only the calls to the servers it protects.

## Approve a call

Before you ask for `delete_customer`, run this in a second terminal, in the main folder of this repository:

```sh
node dist/cli.js approve
```

It shows each waiting call. You have 60 seconds to answer, and without an answer the call is denied.

## See what happened

```sh
node dist/cli.js audit --policy examples/demo-sandbox/workspace/policy.yaml
```

## Change it

- Edit `policy.yaml` in the workspace, and restart the client. For example, add `mode: observe` to only log what would be blocked.
- To see the server without protection, run `node ../../../dist/cli.js wrap --undo --config .mcp.json` in the workspace, or `--config .cursor/mcp.json` for Cursor.
- `npm run demo` starts afresh, but keeps your `policy.yaml`. For the original one, delete it first.
- `npm run demo -- <folder>` creates the workspace in another folder, which must be new or empty.

To remove the demo, delete the workspace folder.
