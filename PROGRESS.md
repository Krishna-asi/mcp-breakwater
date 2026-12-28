# Progress

Current phase: **Phase 4.** All milestones are done. Version 0.1.0 is on npm since 2026-12-27. macOS did not run in CI for it. Version 0.1.1 followed on 2026-12-28, with a new README and the same program. The program of 0.1.1 passes in CI on Ubuntu, Windows and macOS. CI now asks for Intel Macs, because GitHub had no free Apple-chip ones. Updated 2026-12-28.

## Milestones

| Phase | Milestone | Status |
|---|---|---|
| 1 | Spec, CLI UX, scaffold | Approved 2026-12-25 |
| 2 | M1: stdio framing engine | Done 2026-12-25 |
| 2 | M2: policy schema, presets, observe mode | Done 2026-12-25 |
| 2 | M3: egress redaction | Done 2026-12-25 |
| 2 | M4: rule engine, SQL check, path jail | Done 2026-12-25 |
| 2 | M5: approval gate | Done 2026-12-25 |
| 2 | M6: audit log | Done 2026-12-25 |
| 2 | M7: setup commands | Done 2026-12-25 |
| 2 | M8: benchmarks | Done 2026-12-25 |
| 3 | M9: demo sandbox | Done 2026-12-25 |
| 3 | M10: error messages and differences between systems | Done 2026-12-25 |
| 3 | M11: automated check that a fresh install takes under 60 seconds | Done 2026-12-25 |
| 4 | M12: README with six use cases | Done 2026-12-25 |
| 4 | M13: demo recording | Done 2026-12-25 |
| 4 | M14: guide for contributors, CI, first issues | Done 2026-12-25 |
| 5 | M15: launch posts | Done 2026-12-25 |
| 5 | M16: guide for issues and patch releases | Done 2026-12-25 |

## Tests

| Suite | Now on Windows 11, Node 25.2.1 | `6ee28fa` in CI, Node 20 and 22 |
|---|---|---|
| Unit | 867 passed | Ubuntu: 842 passed, 25 skipped. Windows: 867 passed. macOS: 842 passed, 25 skipped |
| Integration (real child processes) | 306 passed, 10 skipped | Ubuntu: 302 passed, 14 skipped. Windows: 306 passed, 10 skipped. macOS: 302 passed, 14 skipped |

[Last full CI run](https://github.com/Krishna-asi/mcp-breakwater/actions/runs/52230887473), on `6ee28fa`: Ubuntu, Windows and macOS passed. Its program is the one in 0.1.1. The Macs have Intel processors and are slow, so some tests got more time first. On Apple chips, the tests last passed on [`319399d`](https://github.com/Krishna-asi/mcp-breakwater/actions/runs/51908809286), before 0.1.0.

[The first CI run of M5](https://github.com/Krishna-asi/mcp-breakwater/actions/runs/51850821858), on `e1f3fc8`, passed on Ubuntu and macOS and failed on Windows. It found a real bug: the proxy crashed if `approve` asked about a call at the moment it was decided. This is fixed and has its own test.

M11 looked for flaky tests. On Windows, all tests ran four times in a row without a failure, and before the fix below four times as well. With two full runs at the same time, up to 6 tests failed. That showed a real bug: the `taskkill` that ends a slow server ran in the project folder and could keep it in use after the proxy had ended. It was also looked up in that folder first, so a project could supply its own. Both are fixed and tested. Two tests of `init` also took longer than 15 s then, which was only the load.

The 10 tests skipped on Windows cover SIGTERM, SIGINT and SIGHUP, which it does not have, file permissions and links, a server file that is not executable, and the questions of `approve` and `wrap` in a real terminal. `approve` and `init` were tried by hand on Windows, in a pseudo-terminal. Ubuntu and macOS skip 25 unit tests about Windows drives and file names, and 14 integration tests: ten about how Windows looks up programs, two about ending a slow server on Windows, one about Windows short names, and one about where Windows keeps the settings of Claude Desktop.

To test the tests, the code was changed in one place at a time, for example by removing a check. In M2, the tests noticed 63 of 64 changes, and the last one now has its own tests. In M3, they noticed 211 of 213, and the others make no difference for realistic input. In M4, the unit tests noticed 57 of 61. One of the others has its own test since. The rest are second checks of something that is denied anyway, at least on Windows. In M5, they noticed 13 of 14. With the last one, held calls are still denied when the client leaves, only a little later. In M6, they noticed 16 of 17. The last one only saves memory. In M7, they noticed 17 of 19, and the other two now have tests. An intermittent failure also showed that `doctor` could call a good setup broken, in 3 of 190 runs. Its test secrets are now the same every time. In M8, they noticed all 5 changes to the faster masking code, which is also compared with the regex that it replaced on 50,000 texts.

After M16, `wrap` learned to update servers that use an older version, and `doctor` to warn about them. Before that, a security patch would not have reached anyone who ran `init`. `dev-safe` now also covers `edit_block`, `write_pdf` and `start_search` of Desktop Commander. Their arguments come from the code of that server, which was not run. `high_entropy` no longer masks full paths because of several short random names in them. The old and the new code masked the same in 226,666 texts with random base64 secrets and in 5,384 real files.

M16 added [PLAYBOOK.md](PLAYBOOK.md), a form for bug reports, and two scripts: `npm run replay` repeats a reported call, and `npm run scan` shows what would be masked in a folder. The release checklist was followed in a fresh clone with a practice version, up to publishing: all tests, the fresh install in 12.8 s, and the contents of the package. Publishing, tagging and taking back a bad release were not tried.

M15 wrote notes for the launch posts, which are not in this repository. Every figure, command and config in them was checked against this repository, `init` and `wrap --undo` were run on the config that they show, and a new benchmark run was no slower than the published figures. Hacker News does not allow generated text, so that file has only facts and an outline.

M14 was tested by following the guide and all three issue templates in a fresh clone: a detector for Slack tokens, a new tool name in the presets, and one more PostgreSQL function. Each worked, and all tests passed. A test checks that the files, commands and code they name still exist.

M13 recorded `demo/demo.gif` with VHS 2.0.1 and ffmpeg 9.1 on Windows: 14.8 s, 75 KB. A test runs the commands of the tape and checks their output. It does not notice if the GIF itself is out of date, so record it again when this output changes.

M12 runs each policy in `examples/policies` in front of a real server, and checks that the README shows the same files. The tests noticed all 14 ways in which these policies were weakened. The tool names come from the documentation of the servers in December 2026: DBHub, filesystem, GitHub, Slack, fetch, Playwright and Stripe. The policies were not tried with those servers themselves.

M10 checks the messages by causing each problem in the built CLI, such as 23 kinds of blocked calls. The packed package is also started by the real `npx`, offline and with an empty cache, from a folder with a space and an accent in its name.

The M4 SQL check was also tried on 930,479 random hostile statements. It allowed 39,789 of them, which were then sent to a real SQLite or a real PostgreSQL (PGlite). 5,078 were valid SQL there, and none changed anything. MySQL was not tried this way.

The M3 code was also tried on:

- 28 kinds of secrets in 86 surroundings each. All were masked.
- 10,000 random messages. All came out exactly as expected.
- 2,325 real files, to look for false positives. It masked email addresses, test values, and 45 hashes and base64 samples.
- 10 million short and 144,000 long hostile texts, to look for patterns that hang. An earlier version hung on a path of 55 characters.

## Benchmarks

`npm run bench` measures whole tool calls in about 75 seconds. It makes each call straight to a server and through the proxy, and both are real processes. Results in ms, on Windows 11 with Node 25.2.1 and an Intel Core i5-8300H laptop. The times are the higher ones of two runs:

| Call, with `strict-readonly` | Added, median | Added, p99 |
|---|---|---|
| Tool name only | 1.0 | 2.1 |
| SQL, preset (three databases) | 2.5 | 4.2 |
| SQL, one named database | 1.6 | 2.9 |
| File path | 1.8 | 2.9 |
| Denied SQL | 0.7 | 1.8 |
| Response of 10 KB, nothing to mask / masked | 1.6 / 2.0 | 2.7 / 4.4 |
| Response of 30 KB, nothing to mask / masked | 2.8 / 3.7 | 4.3 / 5.2 |
| Response of 60 KB, nothing to mask / masked | 4.5 / 6.3 | 6.1 / 10.8 |
| Response of 100 KB, nothing to mask / masked | 7.1 / 9.8 | 11.2 / 14.3 |
| Response of 1 MB, nothing to mask / masked | 61 / 92 | 73 / 147 |
| Tool name only, a call every 50 ms | 2.8 | 4.7 |
| SQL, preset, a call every 50 ms | 6.2 | 11.7 |

- The target, under 5 ms at p99, is met for responses up to 10 KB if calls follow each other.
- **After a pause, SQL calls miss it on this laptop.** The processor slows down in between: when it was kept busy during the pauses, the same whole calls took 2.9 ms, or 4.9 ms at p99.
- From start to first answer: 60 ms without the proxy, 250 ms with it.
- M8 made two parts faster. Masking a response of 1 MB took 91 ms before with nothing to mask, and 120 ms with values to mask. Most of what is left for SQL is the parser, which reads each query once per database.

The numbers below are older, and measure single parts.

Masking alone, on Windows with Node 25.2.1:

| Message | Time |
|---|---|
| Table, 5 KB | 0.4 ms |
| Table, 227 KB | 17 ms |
| Table, 4.6 MB | 0.34 s |
| The slowest 10 MB found: 909,000 email addresses as object keys | 6.4 s, with 600 MB of memory |

Checking a call against `strict-readonly`, on Windows with Node 25.2.1:

| Call | Median | p99 |
|---|---|---|
| SQL, in all three dialects | 1.3 ms | 3.2 ms |
| File path | 1.6 ms | 4.3 ms |
| Tool name only | 0.2 ms | 0.4 ms |

Writing a line to the audit log takes 0.27 ms, or 0.53 ms at p99. It is not part of `latency_ms`.

Loading the SQL parsers adds about 40 ms at startup, and the first SQL call takes about 45 ms. The published file grew from 0.5 to 1.9 MB.

`init` took 4.3 s on Windows with one server that `npx` had in its cache.

`npm run test:install` does what a new user does, with the real `npx`, an empty npm cache and a server from npm. It fails if that takes over 60 seconds. On Windows:

| Step | Time |
|---|---|
| `npx -y mcp-breakwater init` | 9.6 s |
| Client start, a masked response and a blocked call | 3.8 s |
| **From nothing to protected** | **13.5 s** |
| The config in SPEC.md section 3, to the first blocked call | 7.0 s |

mcp-breakwater itself comes from a registry on the same computer, because it is not on npm yet. No setup step had to be cut. In CI, from nothing to protected took 4 s on macOS, 6 to 11 s on Ubuntu, and 9 to 18 s on Windows. Windows took 35 to 53 s until the check moved from the runner's slow `C:` drive to `D:`. Most of the time is npm downloading the example server, which takes 8 to 11 s there without mcp-breakwater.

## Open issues

- **A search in file contents can show lines of secret files in the project.** `start_search` of Desktop Commander gets only a folder, so the path check cannot exclude `.env` or `*.pem` inside it. Keys with a known format are still masked. That server can also run any command, so the path check cannot contain it anyway.
- **A project can replace a server that is started with `npx`, on any system,** because `npx` prefers a package in the project's `node_modules`, even with a pinned version. Tried on Windows: a planted copy ran with and without the proxy, and a planted `mcp-breakwater` ran in place of the real one. So a project can get around the proxy if the config uses `npx`, as the ones that `init` writes from npm do. This needs a decision.
- **Fixed: on Windows, a file such as `npx.cmd` in the project was run instead of the real `npx`.** Claude Code 2.1.114 alone does not run it, so wrapping a server added this risk. Commands are now looked up only on PATH. Configs that name a file in the current folder now need `./` before it.
- **A call that is still running when the proxy is killed is missing from the audit log.** Its line is written at the answer, because it counts the masked values. Writing a line before the call as well would close this gap, at the price of two lines per call.
- **Some file paths are still masked by `high_entropy`:** relative ones with several random names, and any with a random name of 32 characters or more. The other side of the last fix: a key that contains `/` and stands directly in a full path, as in `/tmp/<key>`, is no longer masked if its parts are short.
- **No model has used the proxy in a real client yet.** Claude Code 2.1.114 connects to the demo server through a config that `init` wrote (`claude mcp list`, on Windows), and also if the config starts the proxy with `npx`. Claude Desktop and Cursor were not tried.
- Servers in `~/.claude.json` are not wrapped by `init`. Many Claude Code users have theirs there, since `claude mcp add --scope user` and the default local scope use that file. `init` stops with a hint if it finds no others.
- `npm run test:install` needs npm and its registry to be reachable, so an outage there fails CI.
- Until the package is on npm, configs point to the folder of the local build and to the version of Node that ran `init`. Moving or updating either breaks them, until `wrap --undo` and `wrap` are run again.
- The audit log grows without limit. It can be moved or deleted at any time.
- **Few clients show the hint to run `approve`.** The proxy can only write it to stderr. The model does get it, in the error after a timeout.
- **Neon's `run_sql` is always denied by the presets,** because its SQL is inside a `params` object, which `arg_field` cannot name yet. Proposal: allow `arg_field: params.sql`.
- One SQL text or path that is slow to check can hold up the proxy for 2 seconds before it is denied.
- **Most passwords are not masked.** In `postgres://admin:hunter2@db.example.com` the password is masked only because it looks like an email address. With an IP address or `localhost` it reaches the model. Proposal: a detector for passwords in URLs.
- **Large responses miss the 5 ms target.** Masking takes 60 to 90 ms per MB, so the target covers responses up to 10 KB.
- The benchmark ran on one Windows laptop. Linux and macOS were not measured.
- **Presets will block about 3 in 10 ordinary PostgreSQL queries,** because their SQL has to pass the check for all three databases. In a sample of 20, it blocked 6, such as those with `ILIKE` or `interval '7 days'`. The config in SPEC.md section 3 is affected. Proposal, not built because it needs a decision: take the database from the server's connection string, such as `postgresql://`.
- `CLAUDE.md` still uses the old name `mcp-guard`.
- `npm ci` warns on Node 20 that `@hono/node-server` needs Node 22.12. It comes with the MCP SDK, which only the tests use, and the parts they use do not load it.

## For later milestones

**Before the release**

- Done on 2026-12-27: the policy for databases was tried with the real DBHub 2.7.0 and its SQLite sample database, on Windows. Reads passed with emails masked, and `DELETE`, a stacked `DROP` and `WITH ... DELETE` were blocked. Not tried with PostgreSQL or MySQL. Why it gave no answer within 60 s in M15 is still not known.
- The config in SPEC.md section 3 still uses `@modelcontextprotocol/server-postgres`, which is archived. The README uses DBHub, which is maintained.

## Notes

- The SQL parser needs exponential time for some short texts: 16 open brackets took over 1.5 s. [limit.ts](src/guards/limit.ts) stops any check after 2 s.
- PostgreSQL also calls a function without brackets, as in `SELECT ('s'::regclass).nextval`.
- On Windows, Node can lose a whole message of 64 to 128 KB without an error. M1 lost about one 100 KB message in 1,000 from server to client, and none from client to server. [pipes.ts](src/proxy/pipes.ts) explains the cause and avoids it both when reading from the server and when writing to the client. A client and server that talk directly, without the proxy, can still hit it.
- npm's Windows command shims fail when the folder path contains `&`, as this one does. Package scripts call tools through `node`, and an integration test starts a server from such a path.
- The official SDK client kills a server 2 s after closing its stdin. The proxy starts killing an unresponsive server at 0.8 s, using a process that survives if the proxy is killed.
