# Playbook

Checklists for three jobs: [reproducing a problem with a server](#reproduce-a-problem-with-a-server), [adding a detector](#add-a-detector) and [shipping a patch](#ship-a-patch). The setup and the rules for all changes are in [CONTRIBUTING.md](CONTRIBUTING.md).

## When an issue comes in

1. **Is it a way around a check, or a leak?** Then it should not be public. Ask the reporter to use the private route in [SECURITY.md](SECURITY.md), and do not discuss how it works in the issue. The promise is an answer within 3 business days.
2. **Did someone paste a real key or real data?** Remove it, delete the old version from the edit history, and tell them to replace the key now.
3. **Is it a known limit?** Look in the [threat matrix](SPEC.md#10-threat-matrix) and the open issues in [PROGRESS.md](PROGRESS.md#open-issues). Link to it and explain.
4. **Then decide what comes first:**

| Order | Problem | Goal |
|---|---|---|
| 1 | A denied call gets through, or a known format is not masked | A patch as soon as it is tested |
| 2 | The proxy crashes, hangs, or breaks a message | The next patch |
| 3 | Something harmless is blocked or masked | A workaround in the issue now, and the fix in a later patch |
| 4 | A new server, key format or function | A [good first issue](.github/ISSUE_TEMPLATE) |

For order 3, a rule of the user's own is often enough: one with the same ID as the preset's rule replaces it.

## Reproduce a problem with a server

You need the server's command, the policy and the call. **Read the command first.** It runs a stranger's program with your rights, so use a virtual machine if you do not know the server, and never a real database or account.

1. [ ] Write the three into a file:

   ```json
   {
     "server": { "command": "npx", "args": ["-y", "some-server@1.2.3"], "env": {} },
     "policy": "dev-safe",
     "call": { "name": "query", "arguments": { "sql": "SELECT 1" } }
   }
   ```

   `policy` is a preset or a policy file. Use the exact version of the server.
2. [ ] Run `npm run replay -- repro.json`. It shows the server's tools, the exact answer, everything on stderr, and lines that are not JSON.
3. [ ] If the call is harmless, add `--direct`. This makes the same call again without the proxy, **and nothing checks it**. If both answers are wrong, the problem is the server's.
4. [ ] Find the cause:

   | What you see | Where to look |
   |---|---|
   | `Blocked by mcp-breakwater rule '...'` | That rule. Does the server name its tool or argument differently? Then see `src/policy/presets.ts` |
   | A SQL reason for a query that only reads | `src/guards/sql.ts`. Does it pass with the one right `dialect`? |
   | `not JSON` | The server writes to stdout. This is its bug, and the proxy drops the line on purpose |
   | A value is masked that should not be | `src/redact/detectors.ts`. See the next checklist |
   | No answer, but `--direct` gets one | `src/proxy`. Does the server start other processes, or ask the client something? |
   | It works here, but not in the client | The client's folder, its PATH and its environment. Run `doctor --yes` |

5. [ ] Turn it into a test that fails, without the real server. `tests/fixtures/mock-server.mjs` can send any bytes (`raw`), cut messages into pieces and ignore the end of its input. `tests/fixtures/sqlite-server.mjs` runs real SQL and records each call that reaches it.
6. [ ] Fix it, and see the test pass. Add the opposite test too: what must still be blocked or masked.

## Add a detector

The files to change are listed step by step in [the issue template](.github/ISSUE_TEMPLATE/1-secret-format.md). This is how to know that the detector is good.

1. [ ] **The format comes from the service's documentation** or its own secret scanner, not from a single key. Note the date, because formats change.
2. [ ] **It has a fixed start.** Something like "40 letters and digits" belongs to `high_entropy`. If only a label tells what it is, as in `secret_key=...`, the pattern has to include the label.
3. [ ] **`masks`:** in a sentence, in JSON, in a URL, next to quotes and commas, the shortest and the longest format.
4. [ ] **`tricks`:** full-width characters, an invisible character inside, and URL encoding if the key has characters that need it.
5. [ ] **`keeps`:** the service's public keys, the placeholders in its documentation, words with the same start, and a key that is one character too short.
6. [ ] **Real files:** run `npm run scan -- <folder> <detector>` on a few large projects, and `node_modules` of this one. Look at every match. Each false one becomes a line in `keeps`. The output shows only the start of a match, but still do not paste it into an issue.
7. [ ] **Speed:** the pattern has a limit on each repeat or uses `atLeast()`, and `npm run bench` shows no clear change for the responses.
8. [ ] **Break it once:** remove a part of the pattern. If no test fails, one is missing.

To mask less, for a false positive, do steps 5 to 8. Then check that every line in `masks` and `tricks` still passes unchanged.

## Ship a patch

For maintainers. A patch (0.1.x) fixes something and changes no option, default or file format. Anything else waits for the next 0.x version. One exception: closing a way around a check may block or mask more than before. Say so in the notes.

**A vulnerability** is fixed in private: open a draft advisory, and use its private fork. Actions do not run there, so run every test yourself, on more than one system if you can. Merge, publish and make the advisory public on the same day.

1. [ ] The fix has a test that failed before. `main` is green on all six systems.
2. [ ] Start from a fresh clone, so that nothing uncommitted gets in:

   ```sh
   git clone https://github.com/Krishna-asi/mcp-breakwater.git release
   cd release
   npm ci --ignore-scripts
   npm version patch --no-git-tag-version
   ```

3. [ ] Run `npm run typecheck`, `npm test` and `npm run test:install`. The last one installs this version the way a new user does.
4. [ ] Run `npm pack --dry-run`. It lists only `dist`, `LICENSE`, `NOTICE`, `README.md`, `SECURITY.md` and `package.json`, with the new version.
5. [ ] Commit `package.json` and `package-lock.json` as `Release 0.1.x`, push, and wait until CI is green.
6. [ ] Run `npm publish`. It builds first, and asks for your second factor.
7. [ ] In an empty folder, `npx -y mcp-breakwater@0.1.x --version` prints the new version.
8. [ ] Tag that commit `v0.1.x`, push the tag, and create a GitHub release. Its notes say what was wrong, who is affected, what changes, and **how to update**.
9. [ ] Tell the reporter, and close the issue.

**Users do not get a patch by themselves.** `init` and `wrap` write a fixed version into the client's config, so that an update is the user's choice. Put this into the notes of every release:

> To update, run `npx -y mcp-breakwater@latest wrap` in your project folder, and restart your client.

**If a release is bad,** do not unpublish it: configs that name it would stop working. Go back first, then fix it in the next patch:

```sh
npm dist-tag add mcp-breakwater@<last good version> latest
npm deprecate mcp-breakwater@<bad version> "<what is wrong>. Use <last good version>."
```

`wrap` never goes back to an older version. Those who already updated have to change the number in their config, so say that in the release notes.

### Before the first release

- Remove `"private": true` from `package.json`, set the version to `0.1.0`, and add `repository`.
- Do what [PROGRESS.md](PROGRESS.md#for-later-milestones) lists under "Before the release", and update "Supported versions" in SECURITY.md.
- Turn on two-factor authentication for the npm account, and private vulnerability reporting for the repository.
