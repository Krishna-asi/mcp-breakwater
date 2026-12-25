import { type JsonObject } from "../proxy/message.js";
import { SECRET_DETECTORS } from "../redact/detectors.js";
import { createMasker } from "../redact/masker.js";
import type { Failure } from "./args.js";

const mask = createMasker({ enabled: true, detectors: SECRET_DETECTORS, custom_patterns: [] });

/** Finds secrets anywhere in the arguments, also in names, nested values and JSON inside a text. */
export function checkSecrets(args: JsonObject): Failure | undefined {
  // The outer object keeps the masker from taking an argument such as "id" for a field of the protocol.
  const json = JSON.stringify({ args });
  if (mask(json) === json) return undefined;
  return {
    reason: "secret_in_arguments",
    message: "the arguments contain a secret, such as an API key or a private key.",
    fix: "leave it out. The server should read it from its own settings",
  };
}
