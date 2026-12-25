import type { JsonObject } from "../proxy/message.js";
import type { Policy } from "./load.js";

export interface Denial {
  rule_id: string;
  reason: string;
  /** May reach the model, so it never repeats arguments. */
  message: string;
}

/**
 * What the policy asks for that this version cannot do yet. Enforce mode refuses to start with any
 * of it, because forwarding unchecked traffic would only look like protection.
 */
export function notBuiltYet({ defaults, egress_redaction, rules }: Policy): string[] {
  return [
    ...(egress_redaction.enabled ? ["mask responses"] : []), // M3
    ...(rules.length > 0 ? ["apply rules"] : []), // M4
    ...(defaults.action === "require_approval" ? ["ask for approval"] : []), // M5
  ];
}

/** Returns why a client message is denied, or undefined if it may be forwarded. */
export function findDenial(policy: Policy, { method }: JsonObject): Denial | undefined {
  const target = method === "tools/call" ? "tool" : method === "resources/read" ? "resource" : undefined;
  if (!target || policy.defaults.action === "allow") return undefined;
  return {
    rule_id: "default",
    reason: "no_matching_rule",
    message: `Blocked by mcp-breakwater: no rule allows this ${target}.`,
  };
}
