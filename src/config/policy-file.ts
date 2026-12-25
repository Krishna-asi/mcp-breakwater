// Writes the policy file that "init" creates.
import { realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute } from "node:path";
import { isInside, isWholeDrive } from "../guards/path.js";
import { PRESETS } from "../policy/presets.js";
import type { PresetName } from "../policy/schema.js";
import type { Command } from "./edit.js";

const GUIDE = "https://github.com/Krishna-asi/mcp-breakwater/blob/main/SPEC.md#5-policy-file";

export interface FileFolders {
  allowed: string[];
  /** Too wide to allow without the user saying so in the policy. */
  refused: string[];
}

/**
 * The folders that file servers were given in their arguments. A desktop app has no project folder, so
 * a policy that allows only the folder it is in would block them all.
 */
export function readFileFolders(servers: Command[], base: string): FileFolders {
  const folders: FileFolders = { allowed: [], refused: [] };
  const here = realpathSync.native(base);
  for (const { command, args } of servers) {
    const words = [command, ...args];
    const server = words.findIndex((word) => /(^|[\\/])(mcp-)?server-filesystem(@[^\\/]*)?([\\/]|$)/.test(word));
    if (server === -1) continue;
    for (const word of words.slice(server + 1)) {
      const folder = isAbsolute(word) ? toFolder(word) : undefined;
      if (folder === undefined) continue;
      if (isTooWide(folder)) folders.refused.push(folder);
      else if (isTooWide(here) || !isInside(folder, here)) folders.allowed.push(folder);
    }
  }
  return { allowed: [...new Set(folders.allowed)], refused: [...new Set(folders.refused)] };
}

export function writePolicy(preset: PresetName, folders: string[], base: string): string {
  const text = `# Created by mcp-breakwater init. Every option: ${GUIDE}\nversion: "1"\nextends: ${preset}\n`;
  const rules = PRESETS[preset].rules.filter(({ constraints }) => constraints?.path_jail);
  if (folders.length === 0 || rules.length === 0) return text;
  // JSON is also YAML.
  const roots = JSON.stringify([
    ...(isTooWide(realpathSync.native(base)) ? [] : ["./"]),
    ...folders.map((folder) => folder.replaceAll("\\", "/")),
  ]);
  const lines = rules.flatMap(({ id, match, constraints, action }) => {
    const { arg_field, deny_globs } = constraints!.path_jail!;
    return [
      `  - id: ${preset}/${id}`,
      `    match: ${JSON.stringify(match)}`,
      "    constraints:",
      "      path_jail:",
      ...(arg_field ? [`        arg_field: ${JSON.stringify(arg_field)}`] : []),
      `        allowed_roots: ${roots}`,
      `        deny_globs: ${JSON.stringify(deny_globs)}`,
      `    action: ${action}`,
    ];
  });
  return `${text}rules:\n  # The preset's own rules, plus the folders that your file servers were given\n${lines.join("\n")}\n`;
}

/** As presets do, treats a drive, the home folder and everything above it as too much to allow. */
export function isTooWide(folder: string): boolean {
  return isWholeDrive(folder) || isInside(realpathSync.native(homedir()), folder);
}

function toFolder(path: string): string | undefined {
  try {
    return statSync(path).isDirectory() ? realpathSync.native(path) : undefined;
  } catch {
    return undefined;
  }
}
