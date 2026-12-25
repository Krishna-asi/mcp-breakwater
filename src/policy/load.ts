// Loads a policy from a file or a preset. Anything wrong with it throws, so the proxy cannot start.
import { readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { type Document, isAlias, isMap, isSeq, LineCounter, parseDocument, visit, type YAMLError } from "yaml";
import type * as z from "zod";
import { isInside, isWholeDrive as isRoot } from "../guards/path.js";
import { PRESETS } from "./presets.js";
import {
  BACKSLASH_FIX,
  DETECTORS,
  explain,
  type Mode,
  type PolicyFile,
  type PresetName,
  PRESET_NAMES,
  policyFile,
  problem,
  type Rule,
} from "./schema.js";

const DEFAULTS = {
  action: "deny",
  approval_timeout_seconds: 30,
  audit_log: "~/.mcp-breakwater/audit.jsonl",
  max_message_bytes: 10_485_760,
} as const;
const EGRESS_DEFAULTS = { enabled: true, detectors: [...DETECTORS], custom_patterns: [] };
const MAX_REPORTED = 20;

/** A policy that is ready to use: preset applied, defaults filled in and paths absolute. */
export interface Policy {
  mode: Mode;
  defaults: Required<NonNullable<PolicyFile["defaults"]>>;
  egress_redaction: Required<NonNullable<PolicyFile["egress_redaction"]>>;
  rules: Rule[];
  /** What file tools must never reach: the policy file and the proxy's own folder. */
  protected_paths: string[];
  /** What the user should know at startup, with fixes. */
  warnings: string[];
}

/** A mistake in the policy or the command line. The message is ready to print, with a fix for each problem. */
export class StartupError extends Error {}

export function loadPreset(name: string, folder = process.cwd()): Policy {
  const preset = PRESET_NAMES.find((known) => known === name);
  if (!preset) throw new StartupError(problem(`Unknown preset "${name}"`, `use one of ${PRESET_NAMES.join(", ")}`));
  const policy = combine(readPreset(preset));
  resolvePaths(policy, folder);
  return policy;
}

export function loadPolicyFile(path: string): Policy {
  const source = new PolicySource(path);
  const file = source.read();
  const policy = combine(file, file.extends && readPreset(file.extends));
  const problems = resolvePaths(policy, dirname(resolve(path)), file.rules);
  policy.protected_paths.push(resolve(path));
  if (problems.length > 0) source.fail(problems);
  return policy;
}

interface Problem {
  path: readonly PropertyKey[];
  message: string;
}

/** A policy file and the positions of everything in it. */
class PolicySource {
  readonly #lines = new LineCounter();
  readonly #document: Document.Parsed;

  constructor(readonly path: string) {
    this.#document = parseDocument(this.#readText(), {
      lineCounter: this.#lines,
      prettyErrors: false,
      schema: "core",
      // Without these, "1: a" and '"1": b' would silently become one key, and tags such as !!set would work.
      stringKeys: true,
      resolveKnownTags: false,
    });
  }

  read(): PolicyFile {
    // The library reports unknown tags as warnings and then ignores the tag.
    const [error] = [...this.#document.errors, ...this.#document.warnings];
    if (error) throw new StartupError(`${this.#at(error.pos[0])}  ${explainYaml(error)}`);
    this.#refuseProto();

    let value: unknown;
    try {
      value = this.#document.toJS();
    } catch (cause) {
      // An alias without an anchor, or a file that grows out of proportion when its aliases are expanded.
      throw new StartupError(`${this.path}  ${problem((cause as Error).message, "write the values out")}`);
    }
    if (value === null) throw new StartupError(`${this.path}  ${problem("the file is empty", 'start with version: "1"')}`);

    const result = policyFile.safeParse(value, { error: explain });
    return result.success ? result.data : this.fail(result.error.issues.flatMap(toProblems));
  }

  fail(problems: Problem[]): never {
    const located = problems.map(({ path, message }) => ({ ...this.#locate(path), message }));
    located.sort((a, b) => a.offset - b.offset);
    const lines = located
      .slice(0, MAX_REPORTED)
      .map(({ offset, field, message }) => `${this.#at(offset)}  ${field && `${field}: `}${message}`);
    if (located.length > MAX_REPORTED) lines.push(`...and ${located.length - MAX_REPORTED} more problems.`);
    throw new StartupError(lines.join("\n"));
  }

  #readText(): string {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(this.path));
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ERR_ENCODING_INVALID_ENCODED_DATA") {
        throw new StartupError(`${this.path}  ${problem("not valid UTF-8", "save the file as UTF-8")}`);
      }
      throw new StartupError(problem(`Cannot read the policy file "${this.path}" (${code})`, "check the path"));
    }
  }

  /** zod drops this key from match.args without an error, which would widen the rule. */
  #refuseProto(): void {
    visit(this.#document, {
      Pair: (_, { key }) => {
        const { value, range } = key as { value: unknown; range: [number, number, number] };
        if (value === "__proto__") {
          throw new StartupError(`${this.#at(range[0])}  ${problem("__proto__ cannot be used as a key", "remove it")}`);
        }
      },
    });
  }

  /** Finds where a path is in the file, or the closest part of it that exists. */
  #locate(path: readonly PropertyKey[]): { offset: number; field: string } {
    let node: unknown = this.#document.contents;
    let offset = this.#document.contents?.range[0] ?? 0;
    let field = "";
    for (const key of path) {
      if (isAlias(node)) node = node.resolve(this.#document);
      if (isMap<{ value: unknown; range: number[] }, unknown>(node)) {
        field += field ? `.${String(key)}` : String(key);
        const pair = node.items.find((item) => item.key.value === key);
        if (!pair) break;
        offset = pair.key.range[0]!;
        node = pair.value;
      } else if (isSeq<{ range: number[] }>(node)) {
        field += `[${String(key)}]`;
        node = node.items[key as number];
        offset = (node as { range: number[] }).range[0]!;
      } else {
        break; // One value where a list is also allowed.
      }
    }
    return { offset, field };
  }

  #at(offset: number): string {
    return `${this.path}:${this.#lines.linePos(offset).line}`;
  }
}

function toProblems(issue: z.core.$ZodIssue): Problem[] {
  if (issue.code !== "unrecognized_keys") return [issue];
  return issue.keys.map((key) => ({ path: [...issue.path, key], message: issue.message }));
}

function explainYaml({ code, message }: YAMLError): string {
  switch (code) {
    case "DUPLICATE_KEY":
      return problem("this key is already used above", "keep one of the two");
    case "MULTIPLE_DOCS":
      return problem("a second YAML document starts here", "keep one document and remove the --- or ... line");
    case "TAG_RESOLVE_FAILED":
      return problem("YAML tags are not supported", "remove the word that starts with !");
    case "BAD_DQ_ESCAPE":
      return problem(message, BACKSLASH_FIX);
    default:
      return problem(message.replace(/\.$/, ""), "correct the YAML syntax");
  }
}

function readPreset(name: PresetName): PolicyFile {
  const { rules = [], ...preset } = policyFile.parse(PRESETS[name]);
  return { ...preset, rules: rules.map((rule) => ({ ...rule, id: `${name}/${rule.id}` })) };
}

/** Adds the file's rules to the preset's, replacing those with the same ID. The file's settings win. */
function combine(file: PolicyFile, preset?: PolicyFile): Policy {
  const rules = file.rules ?? [];
  const inherited = preset?.rules?.filter(({ id }) => !rules.some((rule) => rule.id === id)) ?? [];
  return {
    mode: file.mode ?? "enforce",
    defaults: { on_error: "deny", ...DEFAULTS, ...preset?.defaults, ...file.defaults },
    egress_redaction: { ...EGRESS_DEFAULTS, ...preset?.egress_redaction, ...file.egress_redaction },
    rules: [...inherited, ...rules],
    protected_paths: [],
    warnings: [],
  };
}

/**
 * Makes the policy's paths absolute. Returns a problem for each of the file's own rules that allows a
 * whole drive.
 *
 * A preset says "./" and means the project folder, but a client may start the proxy in / or in the
 * home folder. There, a preset allows no files at all, so that it still works for other servers.
 */
function resolvePaths(policy: Policy, base: string, ownRules: Rule[] = []): Problem[] {
  const absolute = (path: string) => {
    // "C:" means the whole drive here. On its own, Windows takes it for the folder last used on that drive.
    const full = path.replace(/^~(?=$|[\\/])/, () => homedir()).replace(/^[a-z]:$/i, "$&\\");
    return resolve(base, full);
  };
  policy.defaults.audit_log = absolute(policy.defaults.audit_log);
  policy.protected_paths = [join(homedir(), ".mcp-breakwater"), policy.defaults.audit_log];

  const isProjectFolder = !isWholeDrive(base) && !isInside(realPath(homedir()), realPath(base));
  const problems: Problem[] = [];
  for (const rule of policy.rules) {
    const jail = rule.constraints?.path_jail;
    if (!jail) continue;
    jail.deny_globs = jail.deny_globs.map((glob) => (glob.startsWith("~/") ? absolute(glob).replaceAll("\\", "/") : glob));
    const i = ownRules.indexOf(rule);
    if (i === -1 && !isProjectFolder) {
      jail.allowed_roots = [];
      const [preset] = rule.id.split("/");
      const fix = `to allow a folder, use --policy with a file in it that has extends: ${preset}`;
      policy.warnings = [problem(`${preset} allows no files, because it would have to allow all of ${base}`, fix)];
      continue;
    }
    jail.allowed_roots = jail.allowed_roots.map(absolute);
    const wide = jail.allowed_roots.findIndex(isWholeDrive);
    if (wide === -1) continue;
    problems.push({
      path: ["rules", i, "constraints", "path_jail", "allowed_roots", wide],
      message: problem("a whole drive or file system", 'use only the folder the server needs, such as "./"'),
    });
  }
  return problems;
}

function isWholeDrive(path: string): boolean {
  return isRoot(path) || isRoot(realPath(path));
}

/** Where a path leads once its links are followed, or the path itself if it does not exist yet. */
function realPath(path: string): string {
  try {
    return resolve(realpathSync.native(path));
  } catch {
    return path;
  }
}
