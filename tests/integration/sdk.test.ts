import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { expect, it } from "vitest";
import { CLI, TRANSPARENT } from "./harness.js";

/** Runs a session between the official SDK client and server, and fails if the client reports an error. */
async function session(options: string[], use: (client: Client) => Promise<void>): Promise<void> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [CLI, ...options, "--", process.execPath, "tests/fixtures/sdk-server.mjs"],
    stderr: "ignore",
  });
  const errors: Error[] = [];
  const client = new Client({ name: "test", version: "1.0.0" });
  client.onerror = (error) => errors.push(error);
  await client.connect(transport);
  await use(client);
  await client.close();
  expect(errors).toEqual([]);
}

it("carries a session between the official SDK client and server", () =>
  session(TRANSPARENT, async (client) => {
    expect((await client.listTools()).tools.map((tool) => tool.name)).toEqual(["greet", "find_customer"]);
    const result = await client.callTool({ name: "greet", arguments: { name: "Zoë 👋" } });
    expect(result.content).toEqual([{ type: "text", text: "Hello, Zoë 👋" }]);
  }));

it("masks results that the official SDK client still accepts", () =>
  session(["--preset", "pii-only"], async (client) => {
    // The client keeps every outputSchema from this list, and checks results against it.
    expect((await client.listTools()).tools.map((tool) => tool.outputSchema)).toEqual([undefined, undefined]);
    const masked = { name: "Zoë", email: "[REDACTED:EMAIL]", card: "[REDACTED:CREDIT_CARD]" };
    const result = await client.callTool({ name: "find_customer" });
    expect(result.structuredContent).toEqual(masked);
    expect(result.content).toEqual([{ type: "text", text: JSON.stringify(masked) }]);
  }));
