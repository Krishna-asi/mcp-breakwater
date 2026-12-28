// The policy file format from SPEC.md section 5.
//
// Objects are strict, so a misspelled key stops the proxy instead of leaving a protection off.
// Every message gives a reason and a one-line fix. load.ts adds the file, line and field.
import { isDeepStrictEqual } from "node:util";
// Imported as a namespace so that the bundler can drop the parts of zod that are not used.
import * as z from "zod";
import { PRESETS } from "./presets.js";

export const PRESET_NAMES = ["strict-readonly", "dev-safe", "pii-only"] as const;
export const MODES = ["enforce", "observe"] as const;
export const DETECTORS = [
  "email",
  "phone",
  "ssn",
  "credit_card_luhn",
  "aws_access_key",
  "github_token",
  "slack_token",
  "stripe_key",
  "anthropic_key",
  "openai_key",
  "private_key_pem",
  "jwt",
  "high_entropy",
] as const;

const MAX_REGEX_LENGTH = 1_000;

export const problem = (reason: string, fix: string) => `${reason}.\nFix: ${fix}.`;
export const BACKSLASH_FIX = "in double quotes, write \\\\ for each backslash, or use single quotes";

/** An object that refuses keys it does not know. */
function object<T extends z.core.$ZodLooseShape>(shape: T) {
  const unknownKey = problem("unknown key", `remove it, or use one of ${Object.keys(shape).join(", ")}`);
  return z.strictObject(shape, {
    error: ({ code }) => (code === "unrecognized_keys" ? unknownKey : undefined),
  });
}

/** A key that states a protection but cannot turn it off. */
function fixed<const T>(value: T) {
  const fix = `use ${JSON.stringify(value)}, or remove the line`;
  return z
    .custom<T>((input) => isDeepStrictEqual(input, value), problem("this protection cannot be turned off", fix))
    .exactOptional();
}

const wholeNumber = (min: number, max: number) =>
  z.custom<number>(
    (input) => Number.isInteger(input) && (input as number) >= min && (input as number) <= max,
    problem(`must be a whole number from ${min} to ${max}`, "use a number in that range, without quotes"),
  );

/**
 * Text without characters that are easy to miss. In double quotes, YAML turns "\b" into a backspace
 * and "\t" into a tab, so a pattern written that way would load but never match anything.
 */
const text = z
  .string()
  .min(1)
  .superRefine((value, ctx) => {
    // Without "continue", the checks that follow this one are skipped.
    const report = (message: string) => ctx.addIssue({ code: "custom", message, continue: false });
    if (value !== value.trim()) {
      report(problem("starts or ends with a space or line break", "remove it, and keep the value on one line"));
    } else if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u00A0]/u.test(value)) {
      report(problem("contains an invisible character", BACKSLASH_FIX));
    }
  });

const list = <T extends z.ZodType>(item: T) => z.array(item).min(1);

/** One value or a list of values. Always a list once loaded. */
const oneOrMore = <T extends z.ZodType>(item: T) =>
  z.preprocess((value) => (value === undefined || Array.isArray(value) ? value : [value]), list(item));

// With the u flag, JavaScript refuses escapes it does not know, such as \h, instead of misreading them.
const regex = text.max(MAX_REGEX_LENGTH).transform((source, ctx) => {
  try {
    return new RegExp(source, "u");
  } catch (error) {
    const reason = (error as Error).message.split(": ").at(-1);
    ctx.addIssue(problem(`not a valid regular expression (${reason})`, "use JavaScript regular expression syntax"));
    return z.NEVER;
  }
});

const customPattern = object({
  id: text.regex(/^[\w-]+$/, problem("must be a simple name", "use only letters, digits, _ and -")),
  regex: regex.refine((value) => !value.test(""), problem("matches empty text", "make it match at least one character")),
  replacement: text
    .regex(/^\[REDACTED:[A-Z0-9_-]+\]$/, problem("must have the form [REDACTED:NAME]", "use capitals, digits, _ and - for NAME"))
    .exactOptional(),
}).transform(({ id, regex, replacement = `[REDACTED:${id.toUpperCase()}]` }) => ({ id, regex, replacement }));

const egressRedaction = object({
  enabled: z.boolean().exactOptional(),
  detectors: z.array(z.enum(DETECTORS)).exactOptional(),
  custom_patterns: z.array(customPattern).superRefine(requireUniqueIds).exactOptional(),
}).refine(
  ({ enabled, detectors, custom_patterns }) => enabled === false || detectors?.length !== 0 || custom_patterns?.length,
  { path: ["detectors"], error: problem("nothing to look for", "list a detector, or use enabled: false") },
);

/** A tool name in which * matches any characters. */
const toolName = text.regex(
  /^[^\s,\\^$()[\]{}|+?]+$/,
  problem("not a tool name or pattern", "use * for any characters, as in delete_*; no other character is special"),
);

const noWildcardsButStars = problem("only * and ** are special here", "list each variant, and use * for any characters");
const glob = text
  .regex(/^[^\\]+$/, problem("contains a backslash", "use / between folders, also on Windows"))
  .regex(/^[^?[\]{}!]+$/, noWildcardsButStars)
  .refine((value) => !/(?:^|\/)\.\.(?:\/|$)/.test(value), problem('contains ".."', "start at an allowed root, or at / or ~/"));
/** The URI of a resource, in which * and ** work as they do in a glob. */
const uriPattern = text.regex(/^[^\s\\[\]{}]+$/, noWildcardsButStars);

/** A host name, stored the way the URL parser writes it, so that both sides compare equal. */
const domain = text.transform((value, ctx) => {
  const [, wildcard = "", host = ""] = /^(\*\.)?([^\s*/\\:@?#%]+|\[[\d.:a-f]+\])$/iu.exec(value) ?? [];
  if (URL.canParse(`http://${host}`)) return wildcard + new URL(`http://${host}`).hostname;
  ctx.addIssue(problem("not a host name", "use only the host, such as docs.github.com or *.example.com"));
  return z.NEVER;
});

const constraints = object({
  sql_readonly_ast: object({
    arg_field: oneOrMore(text),
    dialect: oneOrMore(z.enum(["postgresql", "mysql", "sqlite"])),
    allow_statements: fixed(["select"]),
    block_multi_statement: fixed(true),
    block_write_ctes: fixed(true),
  }).exactOptional(),
  path_jail: object({
    arg_field: oneOrMore(text).exactOptional(),
    allowed_roots: list(text),
    deny_globs: z.array(glob).default([]),
  }).exactOptional(),
  url_allowlist: object({
    arg_field: oneOrMore(text),
    allowed_domains: list(domain),
  }).exactOptional(),
  block_secrets: z.boolean().exactOptional(),
}).refine((value) => Object.keys(value).length > 0, problem("must not be empty", "add a constraint, or remove the line"));

const ACTIONS = ["allow", "deny", "require_approval"] as const;

const rule = object({
  id: text
    .regex(/^[\w.-]+(\/[\w.-]+)?$/, problem("must be a simple name", "use only letters, digits, ., _ and -"))
    .refine((id) => id !== "default", problem('"default" is reserved for calls that no rule matches', "use another ID")),
  match: object({
    tools: list(toolName).exactOptional(),
    resources: list(uriPattern).exactOptional(),
    args: z
      .record(text, regex)
      .refine((args) => Object.keys(args).length > 0, problem("must not be empty", "add an argument, or remove the line"))
      .exactOptional(),
  }),
  constraints: constraints.exactOptional(),
  action: z.enum(ACTIONS),
}).superRefine(({ match, constraints, action }, ctx) => {
  const report = (path: string[], reason: string, fix: string) =>
    ctx.addIssue({ code: "custom", path, message: problem(reason, fix) });

  if (match.tools && match.resources) {
    report(["match"], "has both tools and resources", "split this into two rules");
  } else if (!match.tools && !match.resources) {
    report(["match"], "has no tools or resources", "list the tool names or resource URIs this rule covers");
  }
  if (constraints && action === "deny") {
    const fix = "use action: allow, because a failed constraint already denies the call";
    report(["constraints"], "a deny rule blocks every matching call, whatever its constraints say", fix);
  }

  const jail = constraints?.path_jail;
  if (match.resources) {
    if (match.args) report(["match", "args"], "resources have no arguments", "remove it");
    for (const key of Object.keys(constraints ?? {})) {
      if (key !== "path_jail") report(["constraints", key], "works only with match.tools", "remove it, or match tools");
    }
    if (jail?.arg_field) {
      report(["constraints", "path_jail", "arg_field"], "resources have no arguments, so the URI is checked", "remove it");
    }
  } else if (jail && !jail.arg_field) {
    report(["constraints", "path_jail", "arg_field"], "missing", "add the argument that holds the path, such as path");
  }
});

export const policyFile = object({
  version: z.literal("1", problem('must be "1"', 'write version: "1", with the quotes')),
  mode: z.enum(MODES).exactOptional(),
  extends: z.enum(PRESET_NAMES).exactOptional(),
  defaults: object({
    action: z.enum(ACTIONS).exactOptional(),
    on_error: fixed("deny"),
    approval_timeout_seconds: wholeNumber(1, 3_600).exactOptional(),
    audit_log: text.exactOptional(),
    max_message_bytes: wholeNumber(1_024, 268_435_456).exactOptional(),
  }).exactOptional(),
  egress_redaction: egressRedaction.exactOptional(),
  rules: z.array(rule).superRefine(requireUniqueIds).exactOptional(),
}).superRefine(({ extends: preset, rules = [] }, ctx) => {
  // An ID with a slash replaces a preset's rule, so a typo there must not become a rule of its own.
  const replaceable = preset ? PRESETS[preset].rules.map(({ id }) => `${preset}/${id}`) : [];
  for (const [i, { id }] of rules.entries()) {
    if (!id.includes("/") || replaceable.includes(id)) continue;
    const fix = replaceable.length > 0 ? `use one of ${replaceable.join(", ")}` : "extend a preset that has it";
    const message = problem("no preset rule with this ID to replace", `${fix}, or use an ID without /`);
    ctx.addIssue({ code: "custom", path: ["rules", i, "id"], message });
  }
});

function requireUniqueIds(items: { id: string }[], ctx: z.core.$RefinementCtx): void {
  const seen = new Set<string>();
  for (const [i, { id }] of items.entries()) {
    if (seen.has(id)) ctx.addIssue({ code: "custom", path: [i, "id"], message: problem("this ID is already used", "use another ID") });
    seen.add(id);
  }
}

const EXPECTED: Record<string, [type: string, fix: string]> = {
  string: ["text", "put it in quotes"],
  boolean: ["true or false", "use true or false, without quotes"],
  array: ["a list", 'write it as a list, such as ["a", "b"]'],
  object: ["a group of keys", "indent its keys on the lines below it"],
  record: ["a group of keys", "indent its keys on the lines below it"],
};

/** Explains the checks above that have no message of their own. */
export const explain: z.core.$ZodErrorMap = (issue) => {
  const { input } = issue;
  const allowed = issue.code === "invalid_value" ? `use one of ${issue.values.join(", ")}` : undefined;
  if (input === undefined) return problem("missing", allowed ?? "add it");
  if (input === null) return problem("has no value", allowed ?? "add a value, or remove the line");
  if (allowed) return problem(`${describe(input)} is not supported`, allowed);
  if (issue.code === "too_small") return problem("must not be empty", "add a value, or remove the line");
  if (issue.code === "too_big") return problem(`longer than ${issue.maximum} characters`, "shorten it");
  if (issue.code === "invalid_key") return issue.issues[0]?.message;
  const [type, fix] = (issue.code === "invalid_type" && EXPECTED[issue.expected]) || [];
  return type && problem(`must be ${type}, not ${describe(input)}`, fix!);
};

function describe(value: unknown): string {
  if (Array.isArray(value)) return "a list";
  if (typeof value === "object") return "a group of keys";
  const text = JSON.stringify(value);
  return text.length > 60 ? `${text.slice(0, 60)}...` : text;
}

export type PresetName = (typeof PRESET_NAMES)[number];
export type Mode = (typeof MODES)[number];
export type PolicyFile = z.output<typeof policyFile>;
export type PolicyFileInput = z.input<typeof policyFile>;
export type Rule = NonNullable<PolicyFile["rules"]>[number];
