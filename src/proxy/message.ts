export type JsonObject = Record<string, unknown>;
export type RequestId = string | number;

export const PARSE_ERROR = -32700;
export const INVALID_REQUEST = -32600;
export const INTERNAL_ERROR = -32603;
export const POLICY_DENIED = -31001;
export const NOT_APPROVED = -31002;

export type ClientCheck =
  | { ok: true; message: JsonObject; text: string }
  | {
      ok: false;
      code: number;
      reason: string;
      fix: string;
      id: RequestId | null;
      reply: boolean;
      /** Only if it can be read in just one way. */
      message?: JsonObject;
      text?: string;
    };

export type ServerCheck = { ok: true; message: JsonObject; text: string } | { ok: false; reason: string };

// ignoreBOM keeps a leading BOM in the text, so JSON.parse rejects it.
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Checks one client line before it is forwarded byte for byte.
 *
 * The proxy and the server parse the same bytes separately. Anything two JSON
 * parsers could read differently is rejected, so that a call cannot be checked
 * as one thing and executed as another. Reasons never quote message content.
 */
export function checkClientLine(line: Buffer): ClientCheck {
  const text = decode(line);
  if (text === undefined) return reject(PARSE_ERROR, "message is not valid UTF-8", "send the text as UTF-8");

  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return reject(PARSE_ERROR, "message is not valid JSON", "send one complete JSON object on each line");
  }
  if (Array.isArray(value)) return reject(INVALID_REQUEST, "batch messages are not supported", "send each message on a line of its own");
  if (!isObject(value)) return reject(INVALID_REQUEST, "message is not a JSON object", "send a JSON-RPC 2.0 object");

  const id = isRequestId(value["id"]) ? value["id"] : null;
  const ambiguity = findAmbiguousKey(text);
  if (ambiguity) return reject(INVALID_REQUEST, ambiguity.reason, ambiguity.fix, id);

  if (value["jsonrpc"] !== "2.0") return reject(INVALID_REQUEST, 'jsonrpc must be "2.0"', 'add "jsonrpc": "2.0"', id);
  if ("id" in value && id === null) {
    return reject(INVALID_REQUEST, "id must be a string or number", "send another id, or none for a notification");
  }

  const isResponse = "result" in value || "error" in value;
  if ("method" in value) {
    if (typeof value["method"] !== "string") {
      return reject(INVALID_REQUEST, "method must be a string", "send a method such as tools/call", id);
    }
    if (isResponse) return reject(INVALID_REQUEST, "message has both method and result or error", "send a request or a response, not both in one", id);
    if (value["method"] === "tools/call" && id === null) {
      return { ...reject(INVALID_REQUEST, "tools/call has no id", "add an id, so that the call can be answered"), reply: false, message: value, text };
    }
  } else if (!isResponse || id === null) {
    return reject(INVALID_REQUEST, "message is not a request, notification or response", "add a method, or an id with a result or error", id);
  }
  return { ok: true, message: value, text };
}

/** Checks that a server line is a JSON-RPC object and not, for example, a startup banner. */
export function checkServerLine(line: Buffer): ServerCheck {
  const text = decode(line);
  if (text === undefined) return { ok: false, reason: "not valid UTF-8" };
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, reason: "not valid JSON" };
  }
  if (!isObject(value) || value["jsonrpc"] !== "2.0") {
    return { ok: false, reason: "not a JSON-RPC 2.0 message" };
  }
  return { ok: true, message: value, text };
}

/**
 * Returns the value of a key exactly as it is written in the text of an object. Parsing it would round
 * large integers. The text must already have passed checkClientLine.
 */
export function rawField(json: string, key: string): string | undefined {
  const range = fieldRange(json, key);
  return range && json.slice(range.start, range.end);
}

/** Finds where the value of a key is in the text of an object, without the space around it. */
export function fieldRange(json: string, key: string): { start: number; end: number } | undefined {
  let depth = 0;
  let expectKey = false;
  let start = -1;
  for (let i = 0; i < json.length; i++) {
    const char = json[i]!;
    if (char === '"') {
      const from = i;
      for (i++; json[i] !== '"'; i++) if (json[i] === "\\") i++;
      if (!expectKey) continue;
      expectKey = false;
      if (JSON.parse(json.slice(from, i + 1)) === key) start = json.indexOf(":", i) + 1;
    } else if (depth === 1 && (char === "," || char === "}")) {
      if (start !== -1) {
        const value = json.slice(start, i);
        return { start: i - value.trimStart().length, end: start + value.trimEnd().length };
      }
      expectKey = true;
    } else if (char === "{" || char === "[") {
      expectKey = ++depth === 1;
    } else if (char === "}" || char === "]") {
      depth--;
    }
  }
  return undefined;
}

export function errorReply(id: RequestId | null, code: number, message: string, data?: JsonObject): Buffer {
  return Buffer.from(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message, data } }));
}

/** Keys the protocol gives meaning to, by nesting depth: envelope, then params. */
const KNOWN_KEYS: Record<number, ReadonlySet<string>> = {
  1: new Set(["jsonrpc", "id", "method", "params", "result", "error"]),
  2: new Set(["name", "arguments", "uri", "_meta"]),
};
const FOLDED_DEPTH = 3; // envelope, params, and the direct children of params

/**
 * Finds keys that parsers may resolve differently: exact duplicates anywhere,
 * and case variants near the top level, which Go's encoding/json treats as equal.
 * The text must already have passed JSON.parse.
 */
function findAmbiguousKey(text: string): { reason: string; fix: string } | undefined {
  // One entry per open container: the keys seen so far, or null for an array.
  const stack: (Set<string> | null)[] = [];
  let expectKey = false;

  for (let i = 0; i < text.length; i++) {
    switch (text[i]) {
      case "{":
        stack.push(new Set());
        expectKey = true;
        break;
      case "[":
        stack.push(null);
        expectKey = false;
        break;
      case "}":
      case "]":
        stack.pop();
        expectKey = false;
        break;
      case ",":
        expectKey = stack.at(-1) != null;
        break;
      case '"': {
        const start = i;
        for (i++; text[i] !== '"'; i++) if (text[i] === "\\") i++;
        if (!expectKey) break;
        expectKey = false;

        const key = JSON.parse(text.slice(start, i + 1)) as string;
        const depth = stack.length;
        const folded = foldCase(key);
        if (key !== folded && KNOWN_KEYS[depth]?.has(folded)) {
          return { reason: "message has a protocol key with unexpected letter case", fix: "write keys such as method and params in lower case" };
        }
        const seen = stack.at(-1)!;
        const identity = depth <= FOLDED_DEPTH ? folded : key;
        if (seen.has(identity)) return { reason: "message has duplicate object keys", fix: "use each key once. Letter case does not make two keys different" };
        seen.add(identity);
        break;
      }
    }
  }
  return undefined;
}

/** Upper then lower also folds U+017F to "s" and U+212A to "k", as Go does. */
export function foldCase(key: string): string {
  return key.toUpperCase().toLowerCase();
}

function decode(line: Buffer): string | undefined {
  try {
    return utf8.decode(line);
  } catch {
    return undefined;
  }
}

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isRequestId(value: unknown): value is RequestId {
  return typeof value === "string" || typeof value === "number";
}

function reject(code: number, reason: string, fix: string, id: RequestId | null = null) {
  return { ok: false as const, code, reason, fix, id, reply: true };
}
