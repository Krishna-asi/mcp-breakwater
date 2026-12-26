---
name: Bug report
about: Something harmless is blocked, a server does not work, or the proxy stops
title: ""
labels: ["bug"]
---

<!--
A call got through that should be blocked, or a secret was not masked? Do not report it here.
See "Report a vulnerability" on the page before.

Use made-up values: no real keys, names or data. Look through what you paste.
-->

**What happened, and what did you expect?**

**The error or the output on stderr:**

```
```

**The server and the call.** Remove passwords from the arguments. With this, we can run it ourselves:

```json
{
  "server": { "command": "npx", "args": ["-y", "some-server@1.2.3"] },
  "policy": "dev-safe",
  "call": { "name": "query", "arguments": { "sql": "SELECT 1" } }
}
```

**Your policy file,** if you have one:

```yaml
```

**Versions:** <!-- mcp-breakwater --version, node --version, your system, and your client, such as Claude Code 2.1 -->

**Does it work without mcp-breakwater?** <!-- yes, no, or not tried -->
