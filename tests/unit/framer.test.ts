import { describe, expect, it } from "vitest";
import { LineFramer, MessageTooLargeError } from "../../src/proxy/framer.js";

function frame(chunks: Buffer[], maxBytes = 1024) {
  const framer = new LineFramer(maxBytes);
  const lines = chunks.flatMap((chunk) => [...framer.push(chunk)]).map(String);
  return { lines, rest: framer.end()?.toString() };
}

describe("LineFramer", () => {
  const text = '{"a":"héllo"}\n{"b":"日本 👩‍👩‍👧"}\n\n{"c":1}\n';
  const expected = ['{"a":"héllo"}', '{"b":"日本 👩‍👩‍👧"}', "", '{"c":1}'];

  it("gives the same lines wherever the input is split in two", () => {
    const bytes = Buffer.from(text);
    for (let i = 0; i <= bytes.length; i++) {
      const { lines, rest } = frame([bytes.subarray(0, i), bytes.subarray(i)]);
      expect(lines, `split at byte ${i}`).toEqual(expected);
      expect(rest).toBeUndefined();
    }
  });

  it("gives the same lines one byte at a time", () => {
    expect(frame([...Buffer.from(text)].map((byte) => Buffer.from([byte]))).lines).toEqual(expected);
  });

  it("returns an unterminated last line from end()", () => {
    expect(frame([Buffer.from("one\ntwo")])).toEqual({ lines: ["one"], rest: "two" });
  });

  it("accepts a line exactly at the limit and rejects one byte more", () => {
    expect(frame([Buffer.from("12345\n12345\n")], 5).lines).toEqual(["12345", "12345"]);
    expect(() => frame([Buffer.from("123"), Buffer.from("456")], 5)).toThrow(MessageTooLargeError);
  });
});
