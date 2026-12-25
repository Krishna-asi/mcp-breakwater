# Progress

Current phase: **Phase 2.** M1 is done; M2 has not started. Updated 2026-12-25.

## Milestones

| Phase | Milestone | Status |
|---|---|---|
| 1 | Spec, CLI UX, scaffold | Approved 2026-12-25 |
| 2 | M1: stdio framing engine | Done on Windows; macOS and Linux untested |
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
| Integration (real child processes) | 21 | 3 |

The 3 skipped tests cover SIGTERM, SIGINT and SIGHUP, which Windows does not have.

## Benchmarks

None yet. Target: under 5 ms added per tool call at p99 (M8).

## Open issues

- **macOS, Linux, Node 20 and Node 22 are untested until CI passes.** [ci.yml](.github/workflows/ci.yml) runs the typecheck and all tests on Ubuntu, macOS and Windows with Node 20 and 22. It has not run yet. Process-group cleanup and signal handling on macOS and Linux have never run anywhere.
- **M1 enforces no policy and redacts nothing.** It prints a warning at startup and refuses options it does not know, such as `--policy`.
- The size limit is fixed at 10 MiB until M2 reads it from the policy.
- `zod` is used by a test fixture but only installed through the MCP SDK. M2 adds it directly.
- `CLAUDE.md` still uses the old name `mcp-guard`.
- `SECURITY.md` relies on GitHub's private vulnerability reporting. Turn it on in the repository settings once the repository is public.
- `npm ci` warns on Node 20 that `@hono/node-server` needs Node 22.12. It comes with the MCP SDK, which only the tests use, and the parts they use do not load it.
- `package.json` is marked `private` to prevent an accidental publish. Remove at release.

## Notes

- npm's Windows command shims fail when the folder path contains `&`, as this one does. Package scripts call tools through `node`, and an integration test starts a server from such a path.
- The official SDK client kills a server 2 s after closing its stdin. The proxy starts killing an unresponsive server at 0.8 s, using a process that survives if the proxy is killed.
