import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { keys, pem } from "../fixtures/fakes.js";
import { MOCK_SERVER, ProxyProcess, tempDir, until } from "./harness.js";

function policy(text: string): string[] {
  const file = join(tempDir(), "policy.yaml");
  writeFileSync(file, `version: "1"\ndefaults:\n  action: allow\n${text}`);
  return ["--policy", file];
}

/** Runs the CLI in front of a server that writes whatever it is told to. */
function start(options: string[] = ["--preset", "pii-only"]) {
  const record = join(tempDir(), "received");
  const proxy = new ProxyProcess([process.execPath, MOCK_SERVER, "--record", record], options);
  let count = 0;
  /** Calls a method that writes to the server's stdout. Returns everything that the client got. */
  const call = async (method: string, params: object): Promise<string> => {
    const from = proxy.stdout.length;
    const end = `end ${++count}`;
    proxy.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n{"jsonrpc":"2.0","id":"${end}","method":"argv"}\n`);
    await proxy.reply(end);
    const output = proxy.stdout.subarray(from).toString();
    return output.slice(0, output.indexOf(`{"jsonrpc":"2.0","id":"${end}"`));
  };
  return {
    proxy,
    received: () => readFileSync(record, "utf8").split("\n").slice(0, -1),
    send: (text: string) => call("raw", { base64: Buffer.from(text).toString("base64") }),
    sendBig: (text: string) => call("big", { text }),
  };
}

const wrap = (result: string) => `{"jsonrpc":"2.0","id":1,"result":${result}}\n`;
const inString = (value: unknown) => JSON.stringify(JSON.stringify(value));

describe("masking", () => {
  it("changes only the sensitive values of a result", async () => {
    const { send } = start();
    const key = pem("RSA PRIVATE KEY");
    const before = String.raw`{ "jsonrpc":"2.0", "id":7, "result":{ "content":[ {"type":"text","text":"Zo\u00eb 👋: jane\u0040example.com, 415-555-0123\n"},
      {"type":"text","text":${inString({ rows: [{ ssn: 123456789, card: 4111111111111111, note: inString({ key }) }] })}} ],
      "structuredContent":{ "n":12345678901234567890, "card":4111111111111111, "jane@example.com":1.0, "bob@example.org":[["${keys.aws}"]] } } }`.replace(/\n\s+/g, " ");
    const after = String.raw`{ "jsonrpc":"2.0", "id":7, "result":{ "content":[ {"type":"text","text":"Zo\u00eb 👋: [REDACTED:EMAIL], [REDACTED:PHONE]\n"},
      {"type":"text","text":${inString({ rows: [{ ssn: "[REDACTED:SSN]", card: "[REDACTED:CREDIT_CARD]", note: inString({ key: "[REDACTED:PRIVATE_KEY]" }) }] })}} ],
      "structuredContent":{ "n":12345678901234567890, "card":"[REDACTED:CREDIT_CARD]", "[REDACTED:EMAIL]":1.0, "[REDACTED:EMAIL] (2)":[["[REDACTED:AWS_KEY]"]] } } }`.replace(/\n\s+/g, " ");
    expect(await send(`${before}\n`)).toBe(`${after}\n`);
  });

  it("covers errors, notifications and the server's own requests", async () => {
    const { send } = start();
    const messages = [
      '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no user jane@example.com","data":{"ssn":"123456789"}}}',
      '{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"login by jane@example.com"}}',
      '{"jsonrpc":"2.0","id":"jane@example.com","method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"Mail jane@example.com"}}]}}',
      `{"jsonrpc":"2.0","id":2,"method":"elicitation/create","params":{"message":"Is ${keys.stripe} right?","requestedSchema":{}}}`,
    ];
    const masked = [
      '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no user [REDACTED:EMAIL]","data":{"ssn":"[REDACTED:SSN]"}}}',
      '{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"login by [REDACTED:EMAIL]"}}',
      '{"jsonrpc":"2.0","id":"jane@example.com","method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"Mail [REDACTED:EMAIL]"}}]}}',
      '{"jsonrpc":"2.0","id":2,"method":"elicitation/create","params":{"message":"Is [REDACTED:STRIPE_KEY] right?","requestedSchema":{}}}',
    ];
    expect(await send(`${messages.join("\n")}\n`)).toBe(`${masked.join("\n")}\n`);
  });

  it("forwards a message with nothing to mask byte for byte", async () => {
    const { send } = start();
    const text = [
      String.raw`{ "id":1 , "jsonrpc":"2.0", "result":{"n":[12345678901234567890,1.0,-0,1E+2],"s":"\u00e9\/","a":1,"a":2} }`,
      '{"jsonrpc":"2.0","id":2,"result":{"resources":[{"uri":"postgres://readonly@staging.internal/customers/schema","name":"customers"}]}}',
      `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"image","mimeType":"image/png","data":"${"iVBORw0KGgo4".repeat(500)}"}]}}`,
    ].join("\r\n");
    expect(await send(`${text}\n`)).toBe(`${text}\n`);
  });

  it("works when a response arrives one byte at a time", async () => {
    const { proxy } = start();
    const { result } = await proxy.request(1, "fragmented", { text: "日本👋 jane@example.com, 123-45-6789 👩‍👩‍👧" });
    expect(result.text).toBe("日本👋 [REDACTED:EMAIL], [REDACTED:SSN] 👩‍👩‍👧");
  });

  it("keeps the order of many messages, large and small", async () => {
    const { send } = start();
    const line = (i: number, mail: string) => wrap(`{"i":${i},"pad":"${"lorem ipsum ".repeat(i % 100 === 0 ? 50_000 : 1)}","mail":"${mail}"}`);
    const lines = (mail: string) => Array.from({ length: 500 }, (_, i) => line(i, mail)).join("");
    expect(await send(lines("jane@example.com"))).toBe(lines("[REDACTED:EMAIL]"));
  });

  it("still lets the server's stdout hold nothing but messages", async () => {
    const { proxy, send } = start();
    expect(await send("Listening as jane@example.com\n")).toBe("");
    await proxy.close();
    expect(proxy.stderr).toContain("Dropped 29 bytes");
    expect(proxy.stderr).not.toContain("jane");
  });
});

describe("the policy", () => {
  const before = wrap(`{"to":"jane@example.com","ssn":"123-45-6789","customer":"CUST-00012345"}`);

  it("chooses the detectors and adds patterns", async () => {
    const { send } = start(
      policy(`egress_redaction:
  detectors: [ssn]
  custom_patterns:
    - id: customer
      regex: '\\bCUST-[0-9]{8}\\b'
`),
    );
    expect(await send(before)).toBe(wrap(`{"to":"jane@example.com","ssn":"[REDACTED:SSN]","customer":"[REDACTED:CUSTOMER]"}`));
  });

  it.each([
    ["observe mode", ["--preset", "pii-only", "--mode", "observe"], "observe mode protects nothing"],
    ["enabled: false", () => policy("egress_redaction:\n  enabled: false\n"), "egress_redaction is off"],
  ])("does not mask with %s, and says so", async (_, options, warning) => {
    const { proxy, send } = start(typeof options === "function" ? options() : options);
    expect(await send(before)).toBe(before);
    expect(proxy.stderr).toContain(`Warning: ${warning}`);
  });
});

describe("a message that cannot be masked", () => {
  // V8 gives up on this pattern after about a million characters, and throws.
  const options = () =>
    policy(`egress_redaction:
  custom_patterns:
    - id: fails
      regex: '^(?:(x)|(y)|(a)|(b)|(c)|(d))+z'
`);
  const reason = "a message from the server could not be checked for sensitive data, so it was withheld. Fix: ask for less data at once. If that does not help, ask the user to simplify custom_patterns in the policy.";
  const error = (id: string) => `{"jsonrpc":"2.0","id":${id},"error":{"code":-32603,"message":"mcp-breakwater: ${reason}"}}`;

  it("is never forwarded: the side that waits for an answer gets an error", async () => {
    const { proxy, received, sendBig } = start(options());
    const secret = '"a":"secret-value jane@example.com","b":"<big>"';
    const output = await sendBig(
      [
        `{"jsonrpc":"2.0","id":1,"result":{${secret}}}`,
        `{"jsonrpc":"2.0","id":"two","error":{"code":1,"message":"x","data":{${secret}}}}`,
        `{"jsonrpc":"2.0","method":"notifications/message","params":{${secret}}}`,
        `{"jsonrpc":"2.0","id":3,"result":{"mail":"bob@example.org"}}`,
        "",
      ].join("\n"),
    );
    expect(output).toBe(`${error("1")}\n${error('"two"')}\n{"jsonrpc":"2.0","id":3,"result":{"mail":"[REDACTED:EMAIL]"}}\n`);

    // The server hears about its own request, and the client does not.
    expect(await sendBig(`{"jsonrpc":"2.0","id":"mine","method":"sampling/createMessage","params":{${secret}}}\n`)).toBe("");
    // It can answer the call that ends sendBig before it reads the error, so this waits.
    const errors = () => received().filter((line) => line.includes('"error":'));
    await until(() => errors().length > 0, "the server to receive the error");
    expect(errors()).toEqual([error('"mine"')]);

    await proxy.close();
    expect(proxy.stderr.match(/Withheld a server message/g)).toHaveLength(4);
    expect(proxy.stderr + proxy.stdout).not.toMatch(/secret-value|jane|xxx/);
  });
});
