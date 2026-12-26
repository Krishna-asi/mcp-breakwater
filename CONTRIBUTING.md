# Contributing

Bug reports, fixes and new detectors are welcome. **Found a way around a check, or a leak?** Please report it privately, as [SECURITY.md](SECURITY.md) says.

## Set up

You need Node.js 20 or later and Git. Windows, macOS and Linux all work.

```sh
git clone https://github.com/Krishna-asi/mcp-breakwater.git
cd mcp-breakwater
npm ci
npm test
```

| Command | What it does | Time |
|---|---|---|
| `npm run typecheck` | Checks the types | seconds |
| `npm run test:unit` | Tests single parts, such as the parsers and detectors | 20 s |
| `npm run test:integration` | Builds the CLI and runs it as a real process | 1 min |
| `npm run test:install` | Installs it through `npx` as a new user would. Needs the network | 30 s |
| `npm run bench` | Measures the time added to calls | 75 s |
| `npm run replay` | Repeats a reported call. See [the playbook](PLAYBOOK.md#reproduce-a-problem-with-a-server) | seconds |
| `npm run scan` | Shows what would be masked in a folder. See [the playbook](PLAYBOOK.md#add-a-detector) | seconds |
| `npm run demo` | Sets up a [demo database](examples/demo-sandbox/README.md) to try things on | seconds |

To run one test file: `npm run test:unit -- tests/unit/sql.test.ts`. Do not run two integration runs at once, because each one rebuilds `dist`.

## Find your way

| Folder | What is in it |
|---|---|
| `src/proxy` | Passes messages between the client and the server |
| `src/policy` | Reads the policy file, holds the presets, and decides about each call |
| `src/guards` | The checks for SQL, paths, URLs and secrets |
| `src/redact` | Finds and masks personal data and keys in responses |
| `src/approval`, `src/audit` | Holds calls for approval, and writes the log |
| `src/config`, `src/cli` | `init`, `wrap`, `doctor`, and the command line |

[SPEC.md](SPEC.md) says what it must do. If you change that, change SPEC.md in the same pull request.

## Rules that keep it safe

- **When in doubt, deny.** An error, a timeout or something that cannot be parsed blocks the call. A message that could not be checked is never passed on.
- **stdout is only for MCP messages.** One stray `console.log` breaks the connection. Everything else goes to stderr.
- **No guessing.** No LLM and no network calls. SQL is parsed, never checked with only a regex.
- **Patterns run in linear time.** They read text from strangers, up to 10 MB of it. Avoid nested repeats such as `(a+)+`, and give each repeat a limit.
- **Never repeat a value.** Error messages and the log name the rule and the argument, but not what was in it.
- **Few dependencies.** Please open an issue before you add one.

Not planned for v0.1: a dashboard, accounts, a cloud service, or an LLM that judges calls. See [the scope](SPEC.md#2-scope).

## Tests

A change to a check or a detector needs three kinds of tests:

1. What it must block or mask.
2. Safe input that looks similar and must pass unchanged.
3. Attempts to get around it: comments, mixed case, Unicode, encodings, or a message cut into pieces.

Integration tests use real processes and a real SQLite file, without mocks. Do not put anything into the repository that looks like a live key. [fakes.ts](tests/fixtures/fakes.ts) puts fake ones together when the tests run.

## Pull requests

- Keep each one to a single topic, and say what a user will notice.
- Run `npm run typecheck` and `npm test` first. CI repeats them on Windows, macOS and Linux, with Node.js 20 and 22.
- For anything large, open an issue first, so that no work is wasted.

Reproducing a bug, adding a detector or making a release? [PLAYBOOK.md](PLAYBOOK.md) has a checklist for each.

New here? Look for the label [good first issue](https://github.com/Krishna-asi/mcp-breakwater/labels/good%20first%20issue).

Contributions are under the [Apache-2.0 license](LICENSE), as its section 5 says. There is nothing to sign.
