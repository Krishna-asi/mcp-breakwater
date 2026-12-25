import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { expect, it } from "vitest";
import { CLI, TRANSPARENT } from "./harness.js";

it("carries a session between the official SDK client and server", async () => {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [CLI, ...TRANSPARENT, "--", process.execPath, "tests/fixtures/sdk-server.mjs"],
    stderr: "ignore",
  });
  const errors: Error[] = [];
  const client = new Client({ name: "test", version: "1.0.0" });
  client.onerror = (error) => errors.push(error);

  await client.connect(transport);
  expect((await client.listTools()).tools.map((tool) => tool.name)).toEqual(["greet"]);
  const result = await client.callTool({ name: "greet", arguments: { name: "Zoë 👋" } });
  expect(result.content).toEqual([{ type: "text", text: "Hello, Zoë 👋" }]);
  await client.close();
  expect(errors).toEqual([]);
});
