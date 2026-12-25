# Progress

Current phase: **Phase 2.** M1 needs a green CI run; M2 has not started. Updated 2026-12-25.

## Milestones

| Phase | Milestone | Status |
|---|---|---|
| 1 | Spec, CLI UX, scaffold | Approved 2026-12-25 |
| 2 | M1: stdio framing engine | Passes locally on Windows; waiting for a green CI run |
| 2 | M2: policy schema, presets, observe mode | Next |
| 2 | M3 to M8 | Not started |
| 3 | M9 to M11 | Not started |
| 4 | M12 to M14 | Not started, except the CI workflow, which was added early |
| 5 | M15, M16 | Not started |

## Tests

Last run on Windows 11, Node 25.2.1:

| Suite | Passed | Skipped |
|---|---|---|
| Unit | 40 | 0 |
| Integration (real child processes) | 23 | 3 |

The 3 skipped tests cover SIGTERM, SIGINT and SIGHUP, which Windows does not have.

## Benchmarks

None yet. Target: under 5 ms added per tool call at p99 (M8).

## Open issues

- **CI is not green yet.** [Its first run](https://github.com/Krishna-asi/mcp-breakwater/actions/runs/51736472458), on `39867c6`, passed five of six jobs, including process cleanup and signal handling on macOS and Linux. macOS with Node 20 failed the 20 MB test. The likely cause is the test helper, which copied and re-parsed all earlier output for every piece it received. Node 20 leaves pipes at macOS's 8 KB default, where Node 22 raises them to 64 KB. In a local simulation with 8 KB pieces, the helper took 19.5 s against a 10 s limit. It now takes 25 ms. The next run has to confirm this.
- **M1 enforces no policy and redacts nothing.** It prints a warning at startup and refuses options it does not know, such as `--policy`.
- The size limit is fixed at 10 MiB until M2 reads it from the policy.
- `zod` is used by a test fixture but only installed through the MCP SDK. M2 adds it directly.
- `CLAUDE.md` still uses the old name `mcp-guard`.
- `SECURITY.md` relies on GitHub's private vulnerability reporting. Turn it on in the repository settings once the repository is public.
- `npm ci` warns on Node 20 that `@hono/node-server` needs Node 22.12. It comes with the MCP SDK, which only the tests use, and the parts they use do not load it.
- `package.json` is marked `private` to prevent an accidental publish. Remove at release.

## Notes

- On Windows, Node can lose a whole message of 64 to 128 KB without an error. M1 lost about one 100 KB message in 1,000 from server to client, and none from client to server. [pipes.ts](src/proxy/pipes.ts) explains the cause and avoids it both when reading from the server and when writing to the client. A client and server that talk directly, without the proxy, can still hit it.
- npm's Windows command shims fail when the folder path contains `&`, as this one does. Package scripts call tools through `node`, and an integration test starts a server from such a path.
- The official SDK client kills a server 2 s after closing its stdin. The proxy starts killing an unresponsive server at 0.8 s, using a process that survives if the proxy is killed.
