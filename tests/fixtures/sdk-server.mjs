// A real MCP server built with the official SDK.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "fixture", version: "1.0.0" });
server.registerTool("greet", { inputSchema: { name: z.string() } }, async ({ name }) => ({
  content: [{ type: "text", text: `Hello, ${name}` }],
}));
// The email format and the number make clients reject a result in which these are masked.
const customer = { name: "Zoë", email: "jane@example.com", card: 4111111111111111 };
server.registerTool(
  "find_customer",
  { outputSchema: { name: z.string(), email: z.email(), card: z.number() } },
  async () => ({ content: [{ type: "text", text: JSON.stringify(customer) }], structuredContent: customer }),
);
await server.connect(new StdioServerTransport());
