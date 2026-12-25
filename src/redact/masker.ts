// Masks PII and secrets in a JSON-RPC message by editing its text.
//
// Parsing a message and writing it again would change integers above 2^53 and drop duplicate keys.
// So this walks the text itself and replaces only what matched. It keeps its own stack, because a
// message can be nested deeper than the call stack allows.
import type { Policy } from "../policy/load.js";
import { createFinder, type Edit, replace } from "./detectors.js";

/** The client must send this back, compare it or open it exactly as the server wrote it. */
const KEEP = Symbol("keep");
/** Base64 data, where masking anything would break the file. */
const MEDIA = Symbol("media");
/** Renamed. Clients check results against this schema, and would reject most masked ones. */
const HIDE = Symbol("hide");
type Field = typeof KEEP | typeof MEDIA | typeof HIDE | Fields;
/** What the protocol defines in an object. An array counts as each of its items, and "*" as any key. */
interface Fields {
  [key: string]: Field;
}

const META: Fields = {
  progressToken: KEEP,
  "io.modelcontextprotocol/subscriptionId": KEEP,
  "io.modelcontextprotocol/related-task": { taskId: KEEP },
};
const CONTENT: Fields = { data: MEDIA, resource: { blob: MEDIA } };
/** Requests for a model's answer (sampling) or for the user's input (elicitation). */
const REQUEST: Fields = {
  _meta: META,
  messages: { content: { ...CONTENT, id: KEEP, name: KEEP, toolUseId: KEEP, content: CONTENT } },
  tools: { name: KEEP },
  elicitationId: KEEP,
  url: KEEP,
};
const MESSAGE: Fields = {
  jsonrpc: KEEP,
  id: KEEP,
  method: KEEP,
  params: { ...REQUEST, progressToken: KEEP, requestId: KEEP, taskId: KEEP },
  result: {
    _meta: META,
    requestState: KEEP,
    nextCursor: KEEP,
    inputRequests: { "*": { method: KEEP, params: REQUEST } },
    taskId: KEEP,
    task: { taskId: KEEP },
    tasks: { taskId: KEEP },
    tools: { name: KEEP, outputSchema: HIDE },
    prompts: { name: KEEP },
    content: CONTENT,
    contents: { blob: MEDIA },
    messages: { content: CONTENT },
  },
  error: { data: { elicitations: REQUEST } },
};

/** An open object or array. */
interface Container {
  isObject: boolean;
  /** What the protocol defines in this object. */
  fields?: Fields | undefined;
  /** Its keys that were masked, each with the last number that was added to it. */
  maskedKeys?: Map<string, number>;
  /** What the protocol says about the next value, and the key that value belongs to. */
  next: Field | undefined;
  label: string;
}

const NUMBER = /-?\d[\d.eE+-]*/y;
/** A label is read again with each value, as in an array of a million numbers, so it must be short. */
const MAX_LABEL = 60;

export interface Masked {
  text: string;
  /** How many values were masked. */
  count: number;
}

/** Returns a function that masks a JSON text, which must already have passed JSON.parse. */
export function createMasker(settings: Policy["egress_redaction"]): (message: string) => string {
  const mask = createCountingMasker(settings);
  return (message) => mask(message).text;
}

export function createCountingMasker(settings: Policy["egress_redaction"]): (message: string) => Masked {
  const find = createFinder(settings);

  function scan(json: string, next?: Field, label = ""): Edit[] {
    const edits: Edit[] = [];
    const parents: Container[] = [];
    let here: Container = { isObject: false, next, label };
    let expectKey = false;

    for (let i = 0; i < json.length; i++) {
      const char = json[i]!;
      if (char === "{" || char === "[") {
        parents.push(here);
        const fields = typeof here.next === "object" ? here.next : undefined;
        const isObject = char === "{";
        here = isObject ? { isObject, fields, next: undefined, label: "" } : { isObject, next: fields, label: here.label };
        expectKey = isObject;
      } else if (char === "}" || char === "]") {
        here = parents.pop()!;
        expectKey = false;
      } else if (char === ",") {
        expectKey = here.isObject;
      } else if (char === '"') {
        const start = i + 1;
        for (i++; json[i] !== '"'; i++) if (json[i] === "\\") i++;
        const raw = json.slice(start, i);
        const text = raw.includes("\\") ? (JSON.parse(`"${raw}"`) as string) : raw;
        let found: Edit[];
        if (expectKey) {
          expectKey = false;
          here.next = fieldAt(here.fields, text);
          here.label = text.slice(-MAX_LABEL);
          found = here.next === undefined ? maskKey(text, here) : [];
          if (here.next === HIDE) found = [{ start: 0, end: 0, text: "x-" }];
        } else {
          found = maskText(text, here);
        }
        for (const edit of toLiteral(found, raw)) {
          edits.push({ start: start + edit.start, end: start + edit.end, text: edit.text });
        }
      } else if (char === "-" || (char >= "0" && char <= "9")) {
        NUMBER.lastIndex = i;
        const number = NUMBER.exec(json)![0];
        const masked = here.next === KEEP ? number : maskNumber(number, here.label);
        if (masked !== number) edits.push({ start: i, end: i + number.length, text: JSON.stringify(masked) });
        i += number.length - 1;
      }
    }
    return edits;
  }

  function maskText(text: string, { next, label }: Container): Edit[] {
    if (next === KEEP || (next === MEDIA && !/[^A-Za-z\d+/=\s]/.test(text))) return [];
    // JSON inside a string is scanned as JSON, so that it is still valid afterwards.
    if (holdsJson(text)) return scan(text, undefined, label);
    return find(text, { label, skipRandom: next === MEDIA }).map(({ start, end, tag }) => ({ start, end, text: tag }));
  }

  function maskNumber(number: string, label: string): string {
    // 4111111111111111.0 and 4.111111111111111e15 are the same number as 4111111111111111.
    const whole = /[.eE]/.test(number) && Number.isSafeInteger(Number(number)) ? String(Number(number)) : number;
    const found = find(whole, { label });
    return found.length > 0 ? replace(whole, found.map(({ start, end, tag }) => ({ start, end, text: tag }))) : number;
  }

  /** Numbers keys that would become equal, because a client keeps only one of two equal keys. */
  function maskKey(key: string, object: Container): Edit[] {
    const edits = find(key).map(({ start, end, tag }) => ({ start, end, text: tag }));
    const masked = replace(key, edits);
    if (!masked.includes("[REDACTED:")) return edits;
    const used = (object.maskedKeys ??= new Map());
    let count = used.get(masked) ?? 1;
    let unique = masked;
    while (used.has(unique)) unique = `${masked} (${++count})`;
    used.set(masked, count).set(unique, used.get(unique) ?? 1);
    if (unique !== masked) edits.push({ start: key.length, end: key.length, text: unique.slice(masked.length) });
    return edits;
  }

  return (message) => {
    const edits = scan(message, MESSAGE);
    // The other edits number a key or rename outputSchema.
    const count = edits.filter(({ text }) => text.includes("[REDACTED:")).length;
    return { text: replace(message, edits), count };
  };
}

function fieldAt(fields: Fields | undefined, key: string): Field | undefined {
  if (!fields) return undefined;
  return Object.hasOwn(fields, key) ? fields[key] : fields["*"];
}

/** Whether a text is JSON, or JSON Lines: one value per line. */
function holdsJson(text: string): boolean {
  const json = text.trim();
  if (!/^[[{"]/.test(json) || !/[\]}"]/.test(json.at(-1)!)) return false;
  return isJson(json) || (json.includes("\n") && json.split("\n").every((line) => !line.trim() || isJson(line)));
}

function isJson(text: string): boolean {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

/** Moves the edits of a string to the same places in its JSON literal, where an escape is longer. */
function toLiteral(edits: Edit[], raw: string): Edit[] {
  if (edits.length === 0) return edits;
  const escapes = raw.matchAll(/\\(?:u.{4}|.)/g);
  let escape = escapes.next().value;
  let extra = 0;
  const place = (index: number) => {
    for (; escape && escape.index - extra < index; escape = escapes.next().value) extra += escape[0].length - 1;
    return index + extra;
  };
  return edits.map(({ start, end, text }) => ({
    start: place(start),
    end: place(end),
    text: JSON.stringify(text).slice(1, -1),
  }));
}
