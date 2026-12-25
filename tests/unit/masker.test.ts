import { describe, expect, it } from "vitest";
import { DETECTORS } from "../../src/policy/schema.js";
import { looksRandom } from "../../src/redact/detectors.js";
import { createCountingMasker, createMasker } from "../../src/redact/masker.js";
import { keys, random } from "../fixtures/fakes.js";
import { randomMessage } from "../fixtures/random-message.js";

type Settings = Parameters<typeof createMasker>[0];
const custom = (custom_patterns: Settings["custom_patterns"], detectors: Settings["detectors"] = []) =>
  createMasker({ enabled: true, detectors, custom_patterns });
const mask = custom([], [...DETECTORS]);
const pattern = (regex: RegExp, name = "X") => ({ id: name.toLowerCase(), regex, replacement: `[REDACTED:${name}]` });

const EMAIL = "jane@example.com";
/** The value at a path such as "result tools [] name", in a message that has nothing else. */
const at = (path: string, value: unknown) =>
  JSON.stringify(path.split(" ").reduceRight((inner, key) => (key === "[]" ? [inner] : { [key]: inner }), value));
const structured = (json: string) => `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":${json}}}`;

describe("a message", () => {
  it("comes back as it was when it holds nothing to mask", () => {
    const text = String.raw`{ "jsonrpc":"2.0",  "id":12345678901234567890,
      "result":{"n":[1.0,-0,1E+2,1e400,9007199254740993,"\u00e9\/\ud83d\udc4b\\u0040"],"a":1,"a":2,"":null,"t":true} }`;
    expect(mask(text)).toBe(text);
  });

  it("changes only where something matched", () => {
    const text = String.raw`{ "id":1, "result":{"n":12345678901234567890,"s":"\u00e9 jane\u0040example.com \/ \ud83d\udc4b bob@example.org\n","s":"\"${EMAIL}\""} }`;
    const masked = String.raw`{ "id":1, "result":{"n":12345678901234567890,"s":"\u00e9 [REDACTED:EMAIL] \/ \ud83d\udc4b [REDACTED:EMAIL]\n","s":"\"[REDACTED:EMAIL]\""} }`;
    expect(mask(text)).toBe(masked);
  });

  it("is scanned at any depth", () => {
    const deep = 1_000_000;
    const text = `{"result":${"[".repeat(deep)}"${EMAIL}"${"]".repeat(deep)}}`;
    expect(mask(text)).toBe(text.replace(EMAIL, "[REDACTED:EMAIL]"));
  });

  it("matches the expected text exactly, for 500 random messages", () => {
    for (let seed = 0; seed < 500; seed++) {
      const { text, masked } = randomMessage(seed);
      expect(() => JSON.parse(text)).not.toThrow();
      expect(mask(text)).toBe(masked);
      expect(mask(masked)).toBe(masked);
    }
  });
});

describe("JSON inside a string", () => {
  const twice = (value: unknown) => JSON.stringify(JSON.stringify(value));

  it.each([
    ["one level", [EMAIL, { ssn: 123456789 }], ["[REDACTED:EMAIL]", { ssn: "[REDACTED:SSN]" }]],
    ["two levels", { a: twice({ b: EMAIL }) }, { a: twice({ b: "[REDACTED:EMAIL]" }) }],
    ["a JSON string", `"${EMAIL}"`, '"[REDACTED:EMAIL]"'],
    ["under a label", { ssn: "[123456789]" }, { ssn: '["[REDACTED:SSN]"]' }],
  ])("stays valid: %s", (_, value, expected) => {
    expect(mask(structured(JSON.stringify(twice(value))))).toBe(structured(JSON.stringify(twice(expected))));
  });

  it("can be JSON Lines", () => {
    const lines = '{"card":4111111111111111}\n\n  {"n":1,"to":"jane\\u0040example.com"}\r\n[4111111111111111]\n';
    const masked = '{"card":"[REDACTED:CREDIT_CARD]"}\n\n  {"n":1,"to":"[REDACTED:EMAIL]"}\r\n["[REDACTED:CREDIT_CARD]"]\n';
    expect(mask(structured(JSON.stringify(lines)))).toBe(structured(JSON.stringify(masked)));
  });

  it("is masked as text when it only looks like JSON", () => {
    const text = JSON.stringify(`{to: ${EMAIL}, card: 4111111111111111}`);
    expect(mask(structured(text))).toBe(structured('"{to: [REDACTED:EMAIL], card: [REDACTED:CREDIT_CARD]}"'));
  });

  it("is masked as text when it is cut off", () => {
    const text = '{"user":{"ssn":123456789,"mail":"jane\\u0040example.com","note":"Hi\\njane@example.com';
    const masked = '{"user":{"ssn":[REDACTED:SSN],"mail":"[REDACTED:EMAIL]","note":"Hi\\n[REDACTED:EMAIL]';
    expect(mask(structured(JSON.stringify(text)))).toBe(structured(JSON.stringify(masked)));
  });
});

describe("a number", () => {
  it.each([
    ['{"card":4111111111111111,"n":6250000000000000005}', '{"card":"[REDACTED:CREDIT_CARD]","n":"[REDACTED:CREDIT_CARD]"}'],
    ['[-4111111111111111,4111111111111111.0,4.111111111111111e15]', '["-[REDACTED:CREDIT_CARD]","[REDACTED:CREDIT_CARD]","[REDACTED:CREDIT_CARD]"]'],
    ['{"ssn":123456789,"SSN":[1234567,"987654321"]}', '{"ssn":"[REDACTED:SSN]","SSN":["[REDACTED:SSN]","[REDACTED:SSN]"]}'],
    ['{"phone":4155550123,"cellPhone":4155550123.0}', '{"phone":"[REDACTED:PHONE]","cellPhone":"[REDACTED:PHONE]"}'],
  ])("becomes a string when it is masked: %s", (text, masked) => {
    expect(mask(structured(text))).toBe(structured(masked));
  });

  it("stays as it was otherwise", () => {
    const text = structured('{"id":123456789,"ssn":{"rows":123456789},"mobile":1234567,"at":1766658645123,"n":4111111111111112,"x":0.4111111111111111}');
    expect(mask(text)).toBe(text);
  });
});

describe("an object key", () => {
  it("is masked, and equal keys are numbered so that no value is lost", () => {
    const text = `{"${EMAIL}":1,"bob@example.org":2,"n":{"${EMAIL}":3},"[REDACTED:EMAIL] (3)":4,"kim@example.net":5,"To: ${EMAIL}":6}`;
    const masked =
      '{"[REDACTED:EMAIL]":1,"[REDACTED:EMAIL] (2)":2,"n":{"[REDACTED:EMAIL]":3},"[REDACTED:EMAIL] (3)":4,"[REDACTED:EMAIL] (4)":5,"To: [REDACTED:EMAIL]":6}';
    expect(mask(structured(text))).toBe(structured(masked));
  });

  it("names the value next to it, but not the values deeper down", () => {
    const text = structured('{"ssn":["123456789",{"n":"123456789"}],"n":"123456789"}');
    expect(mask(text)).toBe(structured('{"ssn":["[REDACTED:SSN]",{"n":"123456789"}],"n":"123456789"}'));
  });
});

describe("fields that the protocol defines", () => {
  it.each([
    "id", "method",
    "result requestState", "result nextCursor", "result _meta progressToken", "result _meta io.modelcontextprotocol/related-task taskId", "params _meta io.modelcontextprotocol/subscriptionId",
    "result taskId", "result task taskId", "result tasks [] taskId", "result tools [] name", "result prompts [] name",
    "result inputRequests x method", "result inputRequests x params url", "result inputRequests jane@example.com params elicitationId",
    "params progressToken", "params requestId", "params taskId", "params _meta progressToken", "params url", "params elicitationId",
    "params messages [] content id", "params messages [] content [] name", "params messages [] content [] toolUseId", "params tools [] name",
    "error data elicitations [] url", "error data elicitations [] elicitationId",
  ])("%s is kept", (path) => {
    const text = at(path, EMAIL);
    expect(mask(text)).toBe(text);
    const number = at(path, 4111111111111111);
    expect(mask(number)).toBe(number);
    // An object or array is never one of these values, so it is scanned.
    expect(mask(text.replace(`:"${EMAIL}"`, `:["${EMAIL}"]`))).toContain('["[REDACTED:EMAIL]"]');
  });

  it.each([
    "result content [] text", "result content [] name", "result content [] uri", "result content [] resource text", "result content [] _meta x",
    "result structuredContent id", "result structuredContent nextCursor", "result structuredContent url", "result structuredContent tools [] name",
    "result contents [] text", "result resources [] name", "result tools [] description", "result prompts [] description", "result instructions",
    "result messages [] content text", "result inputRequests x params message", "result _meta note", "result completion values []",
    "params message", "params data x", "params uri", "params systemPrompt", "params messages [] content text", "params messages [] content input x",
    "error message", "error data id", "error data url", "error data elicitations [] message", "Id", "RESULT nextCursor", "other",
  ])("%s is masked", (path) => {
    expect(mask(at(path, EMAIL))).toBe(at(path, "[REDACTED:EMAIL]"));
  });

  it("hides outputSchema, which most masked results would no longer fit", () => {
    const tool = (key: string, note: string) => at("result tools []", { name: "t", inputSchema: {}, [key]: { type: "object", description: note } });
    expect(mask(tool("outputSchema", EMAIL))).toBe(tool("x-outputSchema", "[REDACTED:EMAIL]"));
    const elsewhere = at("result structuredContent tools []", { outputSchema: {} });
    expect(mask(elsewhere)).toBe(elsewhere);
  });
});

describe("images, audio and files", () => {
  const image = `${random("image", 400)}==`;
  const media = [
    "result content [] data", "result content [] resource blob", "result contents [] blob",
    "result messages [] content data", "params messages [] content data",
  ];

  it.each(media)("%s is kept when it is base64", (path) => {
    // Two of these hold an AWS key by chance, and would be broken images without it.
    expect(mask(`["${keys.aws}+AAA"]`)).toBe('["[REDACTED:AWS_KEY]+AAA"]');
    for (const data of [image, `${keys.aws}+AAA`, `${image.slice(0, 76)}\r\n${keys.aws}+AAA`]) {
      expect(mask(at(path, data))).toBe(at(path, data));
    }
  });

  it.each(media)("%s is masked when it is something else", (path) => {
    expect(mask(at(path, `Mail ${EMAIL}, key ${keys.github}, id ${random("x", 40)}`))).toBe(
      at(path, `Mail [REDACTED:EMAIL], key [REDACTED:GITHUB_TOKEN], id ${random("x", 40)}`),
    );
  });

  it("the same data anywhere else is a random token", () => {
    expect(mask(at("result structuredContent data", image))).toBe(at("result structuredContent data", "[REDACTED:HIGH_ENTROPY]"));
  });
});

describe("custom patterns", () => {
  const text = (value: string) => at("result content [] text", value);

  it.each([
    ["the whole match, not a group", /\b(CUST)-(\d{4})\b/u, "CUST-1234 XCUST-1234", "[REDACTED:X] XCUST-1234"],
    ["every match, in order", /[ab]|cd/u, "a-cd-b-c", "[REDACTED:X]-[REDACTED:X]-[REDACTED:X]-c"],
    ["the start and end of a text", /^x|z$/u, "x x z z", "[REDACTED:X] x z [REDACTED:X]"],
    ["nothing when it matches empty text", /(?=x)|y/u, "xxy", "xx[REDACTED:X]"],
    ["text as it is written", /ID＝\d+/u, "ID＝12 ID=12", "[REDACTED:X] ID=12"],
    ["characters outside the basic plane", /👋./u, "a👋👋b", "a[REDACTED:X]b"],
  ])("mask %s", (_, regex, before, after) => {
    expect(custom([pattern(regex)])(text(before))).toBe(text(after));
  });

  it("also apply to numbers, keys and nested JSON", () => {
    const before = structured(`{"EMP1":12345678,"b":${JSON.stringify('{"c":[12345678]}')}}`);
    const after = structured(`{"[REDACTED:X]":"[REDACTED:N]","b":${JSON.stringify('{"c":["[REDACTED:N]"]}')}}`);
    expect(custom([pattern(/EMP\d/u), pattern(/^\d{8}$/u, "N")])(before)).toBe(after);
  });

  it("merge with overlapping matches: the earliest, longest match names the tag", () => {
    const both = custom(
      [pattern(/example\.com!/u), pattern(/Mail jane/u, "Y"), pattern(/k@x\.io/u, "Z"), pattern(/bob/u, "B"), pattern(/<.*?>/u, "C")],
      ["email"],
    );
    expect(both(text(`Mail ${EMAIL}! ${EMAIL}! k@x.io`))).toBe(text("[REDACTED:Y] [REDACTED:EMAIL] [REDACTED:Z]"));
    expect(both(text(`bob bob@x.io <To: ${EMAIL}, 12> 34`))).toBe(text("[REDACTED:B] [REDACTED:EMAIL] [REDACTED:C] 34"));
  });

  it("can fail, and the error is passed on", () => {
    const failing = custom([pattern(/^(?:(x)|(y)|(a)|(b)|(c)|(d))+z/u)]);
    expect(() => failing(text("x".repeat(9_000_000)))).toThrow(RangeError);
  });
});

describe("a secret", () => {
  it.each(Object.entries(keys).filter(([name]) => name !== "stripePublic" && name !== "awsSecret"))(
    "%s is masked in a text, a value, a key and an error",
    (_, key) => {
      const message = JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: { content: [{ type: "text", text: `Bearer ${key}\nand ${key}, (${key})` }], structuredContent: { a: [key], [key]: 1 } },
        error: { code: 1, message: `bad key ${key}`, data: { header: `Authorization: ${key}` } },
      });
      const masked = mask(message);
      expect(masked).not.toContain(key.slice(8, 28));
      expect(masked.match(/\[REDACTED:/g)).toHaveLength(7);
    },
  );

  it("that has no known format is found by its randomness", () => {
    const found = Array.from({ length: 2_000 }, (_, i) => looksRandom(random(`token ${i}`, 40))).filter(Boolean);
    expect(found.length).toBeGreaterThan(1_960);
  });
});

describe("speed", () => {
  it("grows in step with the size of a hostile text", { timeout: 60_000 }, () => {
    const block = random("block", 32);
    const fragments = [
      "a", "@", "a@", "@a.", "a.", "a@a.", "a@b.co ", "%40", "%25", "%4111", "%4111-1111-", "%123-45-", "&#64;", "1", "1 ", "1-", "1.", "4111 ", "4111-", "+", "+1", "+2 ", "(4", "415-",
      "ssn", "ssn ", "ssn: 1", "phone", "phone: 1 ", "phone number is ", "tel(((", "-", "-----BEGIN ", "-----BEGIN A A A ", "-----BEGIN PRIVATE KEY-----",
      `-----END PRIVATE KEY-----${block}`, `-----BEGIN ABC-----${block}`, `${block} `, `${block}/`, "eyJ", "-eyJ", "_eyJaaaaaaaa", "eyJaaaaaaaa.", " eyJaaaaaaaa.eyJaaaaaaaa.",
      "sk-", "sk-ant-", "-sk-proj-aaaa", "ghs_.", "AKIA", "aws_secret_access_key: ", "a/", "A1/", "0123456789abcdef", "550e8400-e29b-41d4-a716-446655440000",
      "\u200B", "a\u200B", "1\u200B", "\x1B[", "\x1B[1m", "１", "－", "中@", "🎉", "٤", "sha256-", "data:;base64,", "id=", "uri: a://", "\\", "\\u", "\\n",
      '"', '{"a":', "[", "[1,", " ", "\n", "[]\n",
      // Runs of more than 4,096 characters are no tokens. The short ones come first, because a pattern
      // that backtracks takes seconds with them and years with the long ones.
      ...[16, 2_000].flatMap((count) =>
        ["/a", "/A", "/1", "a/", "-a", "_a", "a1", "+/"].map((part) => `1A${part.repeat(count)}1 `),
      ),
    ];
    for (const fragment of fragments) {
      const start = performance.now();
      mask(at("result x", fragment.repeat(100_000 / fragment.length)));
      // These take 10 to 100 ms. In a pattern that backtracks, 100,000 characters take many seconds.
      expect(performance.now() - start, JSON.stringify(fragment)).toBeLessThan(2_000);
    }
  });

  it("does not overflow on a key of nine million characters", { timeout: 60_000 }, () => {
    const long = "a1".repeat(4_500_000);
    const starts = ["ghp_", "ghs_", "github_pat_", "sk-ant-", "sk-proj-", "sk-", "sk_live_", "whsec_", "ABSK", "eyJ", "aws_secret_access_key=", "-----BEGIN PRIVATE KEY-----\n", ""];
    for (const start of starts) expect(() => mask(at("result x", start + long)), start).not.toThrow();
  });
});

it("counts masked values, but not the other changes", () => {
  const count = (json: string) => createCountingMasker({ enabled: true, detectors: [...DETECTORS], custom_patterns: [] })(json).count;
  expect(count(structured('{"a":"x","n":12345678901234567890}'))).toBe(0);
  expect(count(structured('{"a":"jane@example.com, bob@example.com","card":4111111111111111}'))).toBe(3);
  // The second key also gets a number, and the inner JSON is a string.
  expect(count(structured('{"jane@example.com":1,"bob@example.com":"[{\\"ssn\\":123456789}]"}'))).toBe(3);
  expect(count(at("result tools [] outputSchema", {}))).toBe(0);
});
