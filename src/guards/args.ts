import { foldCase, isObject, type JsonObject } from "../proxy/message.js";

/** Why a call is denied. The message may reach the model, so it never repeats what the call contains. */
export interface Failure {
  reason: string;
  message: string;
  /** What the caller can do about it, on one line. The model reads it, so whatever changes the policy is up to the user. */
  fix: string;
  /** The argument it is about, named as in the policy. */
  field?: string;
}

export const isFailure = (value: object): value is Failure => "reason" in value;

/**
 * The arguments of a call by name, ignoring case, because some servers do too. checkClientLine has
 * already refused calls in which two names differ only by case.
 */
export type Arguments = ReadonlyMap<string, unknown>;

export function readArguments(args: JsonObject): Arguments {
  return new Map(Object.entries(args).map(([name, value]) => [foldCase(name), value]));
}

/** Checks the texts in the arguments that a constraint covers. */
export function checkTexts(
  args: Arguments,
  fields: readonly string[],
  check: (text: string) => Failure | undefined,
): Failure | undefined {
  const present = fields.filter((field) => args.has(foldCase(field)));
  if (present.length === 0) {
    const message = `the call has none of the arguments that this rule checks: ${fields.join(", ")}.`;
    return { reason: "missing_argument", message, fix: "send one of them. If the tool has none, ask the user to correct arg_field in the policy" };
  }
  const texts = new Map<string, string[]>();
  for (const field of present) {
    const values = [args.get(foldCase(field))].flat();
    if (!values.every((value) => typeof value === "string") || values.some(holdsJson)) {
      const message = "it is not text or a list of texts.";
      return { reason: "invalid_argument", message, fix: "send it as plain text, without JSON inside", field };
    }
    texts.set(field, values);
  }
  if ([...texts.values()].every((values) => values.length === 0)) {
    return { reason: "missing_argument", message: "it is an empty list.", fix: "send at least one text", field: present[0]! };
  }
  for (const [field, values] of texts) {
    for (const text of values) {
      const failure = check(text);
      if (failure) return { ...failure, field };
    }
  }
  return undefined;
}

/** Some servers turn '["/etc/passwd"]' into a list, which would then not be what was checked. */
export function holdsJson(text: string): boolean {
  if (!/^\s*[[{"]/.test(text)) return false;
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "string" || Array.isArray(value) || isObject(value);
  } catch {
    return false;
  }
}
