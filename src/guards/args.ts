import { foldCase, isObject, type JsonObject } from "../proxy/message.js";

/** Why a call is denied. The message may reach the model, so it never repeats what the call contains. */
export interface Failure {
  reason: string;
  message: string;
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

/** The texts in the arguments that a constraint covers. */
export function readTexts(args: Arguments, fields: readonly string[]): string[] | Failure {
  const values = fields.map(foldCase).filter((name) => args.has(name)).flatMap((name) => args.get(name));
  if (values.length === 0) {
    return { reason: "missing_argument", message: "the call has none of the arguments that this rule checks." };
  }
  if (!values.every((value) => typeof value === "string") || values.some(holdsJson)) {
    return { reason: "invalid_argument", message: "an argument that this rule checks is not text or a list of texts." };
  }
  return values;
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
