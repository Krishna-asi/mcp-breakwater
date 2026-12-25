// Decides what happens to a client message. Everything here fails closed.
import { type Arguments, type Failure, isFailure, holdsJson, readArguments, readTexts } from "../guards/args.js";
import { withTimeLimit } from "../guards/limit.js";
import { matchesGlob, matchesWildcard } from "../guards/match.js";
import { checkFileUri, checkPath } from "../guards/path.js";
import { checkSecrets } from "../guards/secrets.js";
import { checkSql } from "../guards/sql.js";
import { checkUrl } from "../guards/url.js";
import { foldCase, isObject, type JsonObject } from "../proxy/message.js";
import type { Policy } from "./load.js";
import type { Rule } from "./schema.js";

export type Decision =
  | { action: "allow"; rule_id: string }
  | {
      action: "deny" | "require_approval";
      rule_id: string;
      reason: string;
      /** May reach the model, so it never repeats arguments. */
      message: string;
    };

/** The rules that need approval, which this version cannot ask for. Enforce mode refuses to start with any (M5). */
export function notBuiltYet({ defaults, rules }: Policy): string[] {
  return [
    ...(defaults.action === "require_approval" ? ["defaults.action"] : []),
    ...rules.filter(({ action }) => action === "require_approval").map(({ id }) => id),
  ];
}

/** Checks a tool call or resource read. Returns undefined for other messages, which no rule covers. */
export function decide(policy: Policy, { method, params }: JsonObject): Decision | undefined {
  if (method !== "tools/call" && method !== "resources/read") return undefined;
  const target = method === "tools/call" ? "tool" : "resource";
  let current = "default";
  try {
    return withTimeLimit(() => {
      if (policy.rules.length === 0) return byDefault(policy, target);
      const request = target === "tool" ? readCall(params) : readUri(params);
      if (isFailure(request)) return deny("default", request);

      let decision: Decision | undefined;
      for (const rule of policy.rules) {
        current = rule.id;
        const match = "uri" in request ? matchUri(rule, request) : matchCall(rule, request);
        if (!match) continue;
        if (isFailure(match)) return deny(rule.id, match);
        const failure = checkConstraints(rule, request, policy.protected_paths);
        if (failure) return deny(rule.id, failure);
        if (rule.action === "deny") return deny(rule.id, { reason: "denied_by_rule", message: `it denies this ${target}.` });
        if (rule.action === "require_approval") {
          if (decision?.action === "require_approval") continue;
          const message = `Blocked by mcp-breakwater rule '${rule.id}': it needs approval, which is not available.`;
          decision = { action: rule.action, rule_id: rule.id, reason: "approval_required", message };
        } else if (!match.partial) {
          decision ??= { action: "allow", rule_id: rule.id };
        }
      }
      return decision ?? byDefault(policy, target);
    });
  } catch {
    return deny(current, { reason: "check_failed", message: "the check failed or took too long." });
  }
}

function deny(id: string, { reason, message }: Failure): Decision {
  const source = id === "default" ? "mcp-breakwater" : `mcp-breakwater rule '${id}'`;
  return { action: "deny", rule_id: id, reason, message: `Blocked by ${source}: ${message}` };
}

function byDefault({ defaults: { action } }: Policy, target: string): Decision {
  if (action === "allow") return { action, rule_id: "default" };
  const message = `Blocked by mcp-breakwater: no rule allows this ${target}.`;
  return { action, rule_id: "default", reason: "no_matching_rule", message };
}

// --- Reading the message ---

interface Call {
  /** In lower case. */
  name: string;
  args: Arguments;
  json: JsonObject;
}

interface Uri {
  uri: string;
  /** As written, and as the URL parser reads it, in lower case. */
  forms: string[];
}

const invalid = (message: string): Failure => ({ reason: "invalid_request", message });

/** A server might ignore these characters in a name, and a rule that denies the name would not match. */
const isClean = (value: unknown): value is string =>
  typeof value === "string" && !/^\s|\s$|[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value);

function readCall(params: unknown): Call | Failure {
  if (!isObject(params) || !isClean(params["name"])) return invalid("the call has no valid tool name.");
  const json = params["arguments"] ?? {};
  if (!isObject(json)) return invalid("the call's arguments are not an object.");
  return { name: foldCase(params["name"]), args: readArguments(json), json };
}

function readUri(params: unknown): Uri | Failure {
  const uri = isObject(params) ? params["uri"] : undefined;
  if (!isClean(uri) || /\s/.test(uri)) return invalid("the request has no valid URI.");
  const forms = [uri, ...(URL.canParse(uri) ? [new URL(uri).href] : [])];
  return { uri, forms: [...new Set(forms.map(foldCase))] };
}

// --- Matching ---

/** Partial: only some readings of the URI match. The rule can then deny it, but not allow it. */
type Match = { partial: boolean } | undefined;

function matchUri({ match: { resources = [] } }: Rule, { forms }: Uri): Match {
  const matching = forms.filter((form) => resources.some((pattern) => matchesGlob(foldCase(pattern), form)));
  return matching.length > 0 ? { partial: matching.length < forms.length } : undefined;
}

function matchCall({ match: { tools = [], args = {} } }: Rule, call: Call): Match | Failure {
  if (!tools.some((pattern) => matchesWildcard(foldCase(pattern), call.name))) return undefined;
  for (const [name, regex] of Object.entries(args)) {
    const value = call.args.get(foldCase(name)) ?? undefined;
    if (value === undefined) return undefined;
    if (!["string", "number", "boolean"].includes(typeof value) || (typeof value === "string" && holdsJson(value))) {
      return { reason: "invalid_argument", message: "an argument in its match.args is not text, a number, true or false." };
    }
    if (!regex.test(String(value))) return undefined;
  }
  return { partial: false };
}

// --- Constraints ---

function checkConstraints({ constraints }: Rule, request: Call | Uri, protectedPaths: string[]): Failure | undefined {
  if (!constraints) return undefined;
  const { sql_readonly_ast: sql, path_jail: jail, url_allowlist: urls, block_secrets } = constraints;
  if ("uri" in request) return jail && checkFileUri(request.uri, jail, protectedPaths);

  const { args, json } = request;
  const check = (fields: string[], checkText: (text: string) => Failure | undefined): Failure | undefined => {
    const texts = readTexts(args, fields);
    if (isFailure(texts)) return texts;
    for (const text of texts) {
      const failure = checkText(text);
      if (failure) return failure;
    }
    return undefined;
  };
  return (
    (sql && check(sql.arg_field, (text) => checkSql(text, sql))) ??
    (jail && check(jail.arg_field ?? [], (text) => checkPath(text, jail, protectedPaths))) ??
    (urls && check(urls.arg_field, (text) => checkUrl(text, urls))) ??
    (block_secrets ? checkSecrets(json) : undefined)
  );
}
