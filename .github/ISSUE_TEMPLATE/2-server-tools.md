---
name: "Good first issue: cover another MCP server"
about: Teach the presets the tool names of a server that works with SQL or files
title: "Cover the tools of <server>"
labels: ["good first issue", "enhancement"]
---

**Server:** <!-- link to its repository. It must run locally, over stdio -->
**Tools that run SQL:** <!-- each name, and the argument with the SQL -->
**Tools that read or write files:** <!-- each name, and the arguments with paths -->
**Database:** <!-- PostgreSQL, MySQL or SQLite. Others are not supported yet -->

## Why

The presets know tools by name. `dev-safe` lets a tool with an unknown name through without checking its SQL or paths.

## Steps

1. Look up the names in the server's code or documentation, not from memory.
2. `src/policy/presets.ts`: add them to the `sql` rule, `FILE_READ_TOOLS` or `FILE_WRITE_TOOLS`. If an argument has a new name, add it to that rule's `arg_field`.
3. `tests/unit/engine.test.ts`: test each tool with `loadPreset("dev-safe")` and `loadPreset("strict-readonly")`: one harmless call that passes, and one that is denied, such as a `DELETE` or a path outside the project.

## Take care

- A tool in one of these lists is denied if a call has none of the arguments in `arg_field`. Do not add a name that other servers use for something else.
- `strict-readonly` must not allow a tool that writes files.

## Done when

- Each tool has both tests, for both presets.
- `npm run typecheck` and `npm test` pass.
