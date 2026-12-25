import { jwt, keys, random } from "./fakes.js";

/** A piece of the message, and what masking turns it into if that is something else. */
interface Part {
  text: string;
  masked?: string;
}

/**
 * Writes a random message with nested JSON, odd spacing and random escapes, and the exact text that
 * masking must turn it into. The same seed always gives the same message.
 */
export function randomMessage(seed: number): { text: string; masked: string } {
  let state = seed;
  const below = (limit: number) => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % limit;
  };
  const pick = <T>(items: readonly T[]): T => items[below(items.length)]!;
  const space = (): Part => ({ text: pick(["", "", "", " ", "\n\t", "\r\n  "]) });
  const list = (length: number, item: (i: number) => Part[]) =>
    Array.from({ length }, (_, i) => [...(i > 0 ? [{ text: "," }] : []), space(), ...item(i), space()]).flat();

  const escape = (text: string) =>
    text
      .split("")
      .map((char) => {
        const code = char.charCodeAt(0).toString(16).padStart(4, "0");
        if (below(8) === 0) return `\\u${pick([code, code.toUpperCase()])}`;
        return char === "/" && below(2) ? "\\/" : JSON.stringify(char).slice(1, -1);
      })
      .join("");
  const quote = (parts: Part[]): Part[] => [
    { text: '"' },
    ...parts.map(({ text, masked }) => ({
      text: escape(text),
      ...(masked !== undefined && { masked: JSON.stringify(masked).slice(1, -1) }),
    })),
    { text: '"' },
  ];

  const safe = ["Zoë said \"hi\"", "C:\\Users\\jane", "日本 👋🏽", "a/b", "line\u2028break", "100% & more", "", "\u0007", "\\\\server", "2026-12-25"];
  const secret: [string, string][] = [
    ["jane@example.com", "EMAIL"], ["jörg+a@müller.de", "EMAIL"], ["(415) 555-0123", "PHONE"], ["+44 20 7946 0958", "PHONE"], ["123-45-6789", "SSN"],
    ["4111 1111 1111 1111", "CREDIT_CARD"], [keys.aws, "AWS_KEY"], [keys.stripe, "STRIPE_KEY"], [jwt, "JWT"], [random("any", 40), "HIGH_ENTROPY"],
  ];
  const words = (): Part[] =>
    Array.from({ length: below(5) }, () => {
      const [text, tag] = pick(secret);
      return below(3) === 0 ? [{ text, masked: `[REDACTED:${tag}]` }, { text: " | " }] : [{ text: pick(safe) }, { text: " | " }];
    }).flat();
  const number = (): Part =>
    below(4) === 0
      ? { text: pick(["4111111111111111", "5555555555554444", "4111111111111111.0"]), masked: '"[REDACTED:CREDIT_CARD]"' }
      : { text: pick(["0", "-0", "1.50", "12345678901234567890", "1E+5", "true", "null", "9007199254740993"]) };

  const value = (depth: number): Part[] => {
    switch (below(depth > 0 ? 6 : 2)) {
      case 0: return quote(words());
      case 1: return [number()];
      case 2: return [{ text: "[" }, ...list(below(4), () => value(depth - 1)), { text: "]" }];
      case 3: return quote(container(depth - 1));
      default: return container(depth - 1);
    }
  };
  const container = (depth: number): Part[] => {
    const entry = (i: number): Part[] => {
      const key = below(5) === 0 ? [{ text: `${i} ` }, { text: "jane@example.com", masked: "[REDACTED:EMAIL]" }] : [{ text: pick(["a", "note", "é", "a\"b", "x/y"]) }];
      return [...quote(key), space(), { text: ":" }, space(), ...value(depth)];
    };
    return [{ text: "{" }, ...list(below(5), entry), { text: "}" }];
  };

  const parts = [{ text: '{"jsonrpc":"2.0","id":1,"result":' }, ...container(5), { text: "}" }];
  return { text: parts.map(({ text }) => text).join(""), masked: parts.map(({ text, masked }) => masked ?? text).join("") };
}
