import { describe, expect, it } from "vitest";
import { checkClientLine, checkServerLine, INVALID_REQUEST, PARSE_ERROR, rawField } from "../../src/proxy/message.js";

const client = (text: string | Buffer) => checkClientLine(Buffer.from(text as string));
const call = (params: string) => `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":${params}}`;

describe("checkClientLine accepts", () => {
  it.each([
    ["a request", '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'],
    ["a string id", '{"jsonrpc":"2.0","id":"a-1","method":"tools/list"}'],
    ["a notification", '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}'],
    ["a response from an older client", '{"jsonrpc":"2.0","id":0,"result":{}}'],
    ["a trailing carriage return", '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\r'],
    ["the same key in sibling objects", call('{"name":"t","arguments":{"a":{"x":1},"b":{"x":1}}}')],
    ["the same key at different depths", call('{"name":"t","arguments":{"name":{"name":1}}}')],
    ["case variants deep inside arguments", call('{"name":"t","arguments":{"row":{"id":1,"ID":2}}}')],
    ["repeated strings that are not keys", call('{"name":"t","arguments":{"a":["x","x","x"],"b":"a"}}')],
    ["JSON text inside a string", call(String.raw`{"name":"t","arguments":{"a":"{\"k\":1,\"k\":2}"}}`)],
    ["escaped quotes and backslashes", call(String.raw`{"name":"t","arguments":{"a\\":"\\","a":"\",\"a\":"}}`)],
  ])("%s", (_name, text) => {
    expect(client(text)).toMatchObject({ ok: true });
  });
});

describe("checkClientLine rejects", () => {
  it.each([
    ["truncated JSON", '{"jsonrpc":"2.0"', PARSE_ERROR],
    ["two messages on one line", '{"jsonrpc":"2.0"}{"jsonrpc":"2.0"}', PARSE_ERROR],
    ["a byte order mark", '\uFEFF{"jsonrpc":"2.0","id":1,"method":"x"}', PARSE_ERROR],
    ["a batch", '[{"jsonrpc":"2.0","id":1,"method":"x"}]', INVALID_REQUEST],
    ["a bare value", "null", INVALID_REQUEST],
    ["a missing version", '{"id":1,"method":"x"}', INVALID_REQUEST],
    ["a null id", '{"jsonrpc":"2.0","id":null,"method":"x"}', INVALID_REQUEST],
    ["an object id", '{"jsonrpc":"2.0","id":{},"method":"x"}', INVALID_REQUEST],
    ["a method that is not a string", '{"jsonrpc":"2.0","id":1,"method":["x"]}', INVALID_REQUEST],
    ["neither method nor result", '{"jsonrpc":"2.0","id":1}', INVALID_REQUEST],
    ["both method and result", '{"jsonrpc":"2.0","id":1,"method":"x","result":{}}', INVALID_REQUEST],
  ])("%s", (_name, text, code) => {
    expect(client(text)).toMatchObject({ ok: false, code });
  });

  it("invalid UTF-8", () => {
    const bad = Buffer.concat([Buffer.from('{"jsonrpc":"2.0","id":1,"method":"'), Buffer.from([0xc3, 0x28]), Buffer.from('"}')]);
    expect(checkClientLine(bad)).toMatchObject({ ok: false, code: PARSE_ERROR });
  });

  it("tools/call without an id, and sends no reply", () => {
    expect(client('{"jsonrpc":"2.0","method":"tools/call","params":{"name":"t"}}')).toMatchObject({ ok: false, reply: false });
  });
});

describe("checkClientLine rejects keys that parsers read differently", () => {
  it.each([
    ["a duplicate tool name", call('{"name":"safe","name":"evil"}')],
    ["a duplicate written with an escape", call(String.raw`{"name":"safe","n\u0061me":"evil"}`)],
    ["a duplicate argument", call('{"name":"q","arguments":{"sql":"SELECT 1","sql":"DROP TABLE t"}}')],
    ["a duplicate nested deeply", call('{"name":"q","arguments":{"a":{"b":[{"c":1,"c":2}]}}}')],
    ["a duplicate after a nested container", call('{"name":"q","arguments":{"a":{"z":[1]},"b":1,"a":2}}')],
    ["a case variant of the tool name", call('{"name":"safe","Name":"evil"}')],
    ["a case variant of an argument", call('{"name":"q","arguments":{"sql":"SELECT 1","SQL":"DROP TABLE t"}}')],
    ["a lone miscased name", call('{"Name":"evil"}')],
    ["a miscased method on a response", '{"jsonrpc":"2.0","id":1,"result":{},"Method":"tools/call"}'],
    ["a long s that Go folds to s", call('{"name":"q","argument\u017F":{}}')],
  ])("%s", (_name, text) => {
    expect(client(text)).toMatchObject({ ok: false, code: INVALID_REQUEST });
  });

  it("returns the request id but never the content", () => {
    const check = client(call('{"name":"q","arguments":{"hunter2":1,"hunter2":2}}'));
    expect(check).toMatchObject({ ok: false, id: 1 });
    expect(JSON.stringify(check)).not.toContain("hunter2");
  });
});

describe("checkServerLine", () => {
  it("accepts messages and rejects anything else", () => {
    const ok = (text: string) => checkServerLine(Buffer.from(text)).ok;
    expect(ok('{"jsonrpc":"2.0","id":1,"result":{}}')).toBe(true);
    expect(ok('{"jsonrpc":"2.0","method":"notifications/progress"}')).toBe(true);
    expect(ok("Server listening on stdio")).toBe(false);
    expect(ok('{"level":"info"}')).toBe(false);
    expect(ok("[]")).toBe(false);
  });
});

it.each([
  [`{"a":{"x":1},"x": [1, {"y":"}"}] ,"z":2}`, `[1, {"y":"}"}]`],
  [String.raw`{ "s":"\",\"x\":0", "\u0078" : 12345678901234567890 }`, "12345678901234567890"],
  [`{"x":":,}"}`, `":,}"`],
  [`{"a":"x","b":["x",1],"c":{"x":1}}`, undefined],
  ["{}", undefined],
])("finds the raw value of x in %s", (json, expected) => {
  JSON.parse(json);
  expect(rawField(json, "x")).toBe(expected);
});
