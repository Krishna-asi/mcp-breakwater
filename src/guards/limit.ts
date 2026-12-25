import { createContext, Script } from "node:vm";

/** Far more than any normal call needs. */
const LIMIT_MS = 2_000;

const context = createContext({ run: undefined as unknown });
const script = new Script("run()");

/**
 * Runs a check and throws if it takes too long. The SQL parser needs exponential time for some short
 * texts, such as 20 opening brackets, and patterns in a policy can be slow too. Nothing inside the
 * check can catch the interruption.
 */
export function withTimeLimit<T>(run: () => T, timeout = LIMIT_MS): T {
  context["run"] = run;
  try {
    return script.runInContext(context, { timeout }) as T;
  } finally {
    context["run"] = undefined;
  }
}
