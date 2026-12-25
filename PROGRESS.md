# Progress

Current phase: **Phase 2.** M1 and M2 are done, and M3 has not started. M2 passes locally but has not run in CI yet. Updated 2026-12-25.

## Milestones

| Phase | Milestone | Status |
|---|---|---|
| 1 | Spec, CLI UX, scaffold | Approved 2026-12-25 |
| 2 | M1: stdio framing engine | Done 2026-12-25 |
| 2 | M2: policy schema, presets, observe mode | Done 2026-12-25, CI pending |
| 2 | M3: egress redaction | Next |
| 2 | M4 to M8 | Not started |
| 3 | M9 to M11 | Not started |
| 4 | M12 to M14 | Not started, except the CI workflow, which was added early |
| 5 | M15, M16 | Not started |

## Tests

| Suite | M2 on Windows 11, Node 25.2.1 | M1 in CI, Node 20 and 22 |
|---|---|---|
| Unit | 80 passed | 40 passed on each system |
| Integration (real child processes) | 134 passed, 3 skipped | Ubuntu and macOS: 26 passed. Windows: 23 passed, 3 skipped |

[Last CI run](https://github.com/Krishna-asi/mcp-breakwater/actions/runs/51748940997), on `3c2288e`: all six jobs passed.

The 3 tests skipped on Windows cover SIGTERM, SIGINT and SIGHUP, which it does not have. Ubuntu and macOS skip 5 unit tests about Windows drive names.

To test the M2 tests, 64 checks were removed from the code one at a time. The tests noticed 63. The other one, the upper limit on numbers, now has its own tests.

## Benchmarks

None yet for tool calls. Target: under 5 ms added at p99 (M8).

Startup, measured once: the config in SPEC.md section 3 took 4.7 s to the first reply through the real `npx` on Windows, with an empty npm cache and both packages served by a registry on the same computer.

## Open issues

- **Enforce mode refuses most policies for now, including all three presets.** It starts only if a policy needs no masking (M3), no rules (M4) and no approval (M5). Until then, those policies run only with `--mode observe`, which protects nothing. The audit log arrives in M6.
- **Presets will block about 3 in 10 ordinary PostgreSQL queries,** because their SQL has to pass the check for all three databases. In a sample of 20, it blocked 6, such as those with `ILIKE` or `interval '7 days'`. The config in SPEC.md section 3 is affected. Proposal for M4: take the database from the server's connection string, such as `postgresql://`.
- `CLAUDE.md` still uses the old name `mcp-guard`.
- `SECURITY.md` relies on GitHub's private vulnerability reporting. Turn it on in the repository settings once the repository is public.
- `npm ci` warns on Node 20 that `@hono/node-server` needs Node 22.12. It comes with the MCP SDK, which only the tests use, and the parts they use do not load it.
- `package.json` is marked `private` to prevent an accidental publish. Remove at release.

## For later milestones

**M4**

- Check SQL against every listed dialect. PostgreSQL's parser takes this for a `SELECT`, but SQLite deletes every row:

  ```sql
  WITH x AS (SELECT a['] FROM t) DELETE FROM users WHERE EXISTS (SELECT 1 "'] FROM t) SELECT (a[") OR EXISTS (SELECT 1 ["])
  ```
- Resolve `allowed_roots` again on every call. A folder that is missing at startup can later become a link to a drive.
- Use `fs.realpath.native`. On Windows, `ENV~1`, `SERVER~1.PEM` and `.env::$DATA` all open the real file, and plain `fs.realpath` does not notice.
- A `deny_globs` entry without a `/`, such as `.env`, should match in every folder. Otherwise it looks like a protection but never matches.
- File tools should never reach the policy file or `~/.mcp-breakwater`, or a call could rewrite the policy.
- Read arguments with `Object.hasOwn`, because `match.args` may name `constructor`. Decide what a missing or non-text argument does.
- Neon puts its SQL inside a `params` object, which `arg_field` cannot name yet.

**M7**

- Claude Desktop has no project folder, so `init` should take the folders from the file server's own arguments.

**M11**

- Run the config in SPEC.md section 3 through the real `npx` in CI. In M2 this was checked by hand on Windows only.

**M12**

- Open the README with that config. Its server is archived on npm ("no security guarantees"). Going by its code, `COMMIT; DROP TABLE users;` escapes its read-only transaction. That shows why the SQL check matters, but new users would install an unmaintained package. Its name says prod and its address says staging.

## Notes

- On Windows, Node can lose a whole message of 64 to 128 KB without an error. M1 lost about one 100 KB message in 1,000 from server to client, and none from client to server. [pipes.ts](src/proxy/pipes.ts) explains the cause and avoids it both when reading from the server and when writing to the client. A client and server that talk directly, without the proxy, can still hit it.
- npm's Windows command shims fail when the folder path contains `&`, as this one does. Package scripts call tools through `node`, and an integration test starts a server from such a path.
- The official SDK client kills a server 2 s after closing its stdin. The proxy starts killing an unresponsive server at 0.8 s, using a process that survives if the proxy is killed.
