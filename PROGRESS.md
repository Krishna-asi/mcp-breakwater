# Progress

Current phase: **Phase 2.** M1 to M3 are done, and M4 has not started. Updated 2026-12-25.

## Milestones

| Phase | Milestone | Status |
|---|---|---|
| 1 | Spec, CLI UX, scaffold | Approved 2026-12-25 |
| 2 | M1: stdio framing engine | Done 2026-12-25 |
| 2 | M2: policy schema, presets, observe mode | Done 2026-12-25 |
| 2 | M3: egress redaction | Done 2026-12-25 |
| 2 | M4: rule engine, SQL check, path jail | Next |
| 2 | M5 to M8 | Not started |
| 3 | M9 to M11 | Not started |
| 4 | M12 to M14 | Not started, except the CI workflow, which was added early |
| 5 | M15, M16 | Not started |

## Tests

| Suite | Windows 11, Node 25.2.1 | CI, Node 20 and 22 |
|---|---|---|
| Unit | 489 passed | Not run on M3 yet |
| Integration (real child processes) | 145 passed, 3 skipped | Not run on M3 yet |

[Last CI run](https://github.com/Krishna-asi/mcp-breakwater/actions/runs/51792404295), on `1810b90` (M2): all six jobs passed.

The 3 tests skipped on Windows cover SIGTERM, SIGINT and SIGHUP, which it does not have. Ubuntu and macOS skip 5 unit tests about Windows drive names.

To test the tests, the code was changed in one place at a time, for example by removing a check. In M2, the tests noticed 63 of 64 changes, and the last one now has its own tests. In M3, they noticed 211 of 213, and the others make no difference for realistic input.

The M3 code was also tried on:

- 28 kinds of secrets in 86 surroundings each. All were masked.
- 10,000 random messages. All came out exactly as expected.
- 2,325 real files, to look for false positives. It masked email addresses, test values, and 45 hashes and base64 samples.
- 10 million short and 144,000 long hostile texts, to look for patterns that hang. An earlier version hung on a path of 55 characters.

## Benchmarks

None yet for whole tool calls. Target: under 5 ms added at p99 (M8).

Masking alone, on Windows with Node 25.2.1:

| Message | Time |
|---|---|
| Table, 5 KB | 0.4 ms |
| Table, 227 KB | 17 ms |
| Table, 4.6 MB | 0.34 s |
| The slowest 10 MB found: 909,000 email addresses as object keys | 6.4 s, with 600 MB of memory |

Startup, measured once: the config in SPEC.md section 3 took 4.7 s to the first reply through the real `npx` on Windows, with an empty npm cache and both packages served by a registry on the same computer.

## Open issues

- **Enforce mode still refuses policies with rules (M4) or approval (M5),** including `strict-readonly` and `dev-safe`. Until then, they run only with `--mode observe`, which protects nothing. `pii-only` works since M3. The audit log arrives in M6.
- **Most passwords are not masked.** In `postgres://admin:hunter2@db.example.com` the password is masked only because it looks like an email address. With an IP address or `localhost` it reaches the model. Proposal: a detector for passwords in URLs.
- **Large responses miss the 5 ms target.** Masking takes about 75 ms per MB, so 5 ms are used up at about 60 KB. M8 has to say which sizes the target covers.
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

- `block_secrets` can use the secret detectors in [detectors.ts](src/redact/detectors.ts).

**M6**

- `redactions_count` needs the number of masked values, which `createMasker` does not return yet. In observe mode, it is not even called.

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
