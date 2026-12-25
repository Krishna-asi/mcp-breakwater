// Decides what happens to a client message. Everything here fails closed.
import { type Arguments, type Failure, isFailure, holdsJson, checkTexts, readArguments } from "../guards/args.js";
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
  | { action: "allow" | "require_approval"; rule_id: string }
  | {
      action: "deny";
      rule_id: string;
      reason: string;
      /** May reach the model, so it never repeats arguments. */
      message: string;
    };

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
        if (rule.action === "deny") return deny(rule.id, { reason: "denied_by_rule", message: `it denies this ${target}.`, fix: "do not try again. Only the user can change this rule" });
        if (rule.action === "require_approval") {
          if (decision?.action !== "require_approval") decision = { action: rule.action, rule_id: rule.id };
        } else if (!match.partial) {
          decision ??= { action: "allow", rule_id: rule.id };
        }
      }
      return decision ?? byDefault(policy, target);
    });
  } catch {
    return deny(current, { reason: "check_failed", message: "the check failed or took too long.", fix: "send something shorter or simpler" });
  }
}

function deny(id: string, { reason, message, fix, field }: Failure): Decision {
  return { action: "deny", rule_id: id, reason, message: explainBlock(id, message, fix, field) };
}

/** On one line, because clients show it in different ways. */
export function explainBlock(id: string, message: string, fix: string, field?: string): string {
  const source = id === "default" ? "mcp-breakwater" : `mcp-breakwater rule '${id}'`;
  return `Blocked by ${source}: ${field === undefined ? "" : `${field}: `}${message} Fix: ${fix}.`;
}

function byDefault({ defaults: { action } }: Policy, target: string): Decision {
  if (action !== "deny") return { action, rule_id: "default" };
  return deny("default", { reason: "no_matching_rule", message: `no rule allows this ${target}.`, fix: `ask the user to add a rule for this ${target} to the policy` });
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

const invalid = (field: string, message: string, fix: string): Failure => ({ reason: "invalid_request", field, message, fix });

/** A server might ignore these characters in a name, and a rule that denies the name would not match. */
const isClean = (value: unknown): value is string =>
  typeof value === "string" && !/^\s|\s$|[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value);

function readCall(params: unknown): Call | Failure {
  if (!isObject(params) || !isClean(params["name"])) return invalid("name", "it is not a valid tool name.", "send it as text, without spaces at its ends or invisible characters");
  const json = params["arguments"] ?? {};
  if (!isObject(json)) return invalid("arguments", "it is not an object.", "send an object, such as {}");
  return { name: foldCase(params["name"]), args: readArguments(json), json };
}

function readUri(params: unknown): Uri | Failure {
  const uri = isObject(params) ? params["uri"] : undefined;
  if (!isClean(uri) || /\s/.test(uri)) return invalid("uri", "it is not a valid URI.", "send it as text, without spaces or invisible characters");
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
      return {
        reason: "invalid_argument",
        field: name,
        message: "it is not text, a number, true or false.",
        fix: "send a single plain value, without JSON inside",
      };
    }
    if (!regex.test(String(value))) return undefined;
  }
  return { partial: false };
}

// --- Constraints ---

function checkConstraints({ constraints }: Rule, request: Call | Uri, protectedPaths: string[]): Failure | undefined {
  if (!constraints) return undefined;
  const { sql_readonly_ast: sql, path_jail: jail, url_allowlist: urls, block_secrets } = constraints;
  if ("uri" in request) {
    const failure = jail && checkFileUri(request.uri, jail, protectedPaths);
    return failure && { ...failure, field: "uri" };
  }

  const { args, json } = request;
  return (
    (sql && checkTexts(args, sql.arg_field, (text) => checkSql(text, sql))) ??
    (jail && checkTexts(args, jail.arg_field ?? [], (text) => checkPath(text, jail, protectedPaths))) ??
    (urls && checkTexts(args, urls.arg_field, (text) => checkUrl(text, urls))) ??
    (block_secrets ? checkSecrets(json) : undefined)
  );
}
