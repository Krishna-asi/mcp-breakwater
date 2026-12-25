// The path jail from SPEC.md section 5.2.
import { lstatSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import type { Rule } from "../policy/schema.js";
import type { Failure } from "./args.js";
import { matchesGlob } from "./match.js";

export type PathJail = NonNullable<NonNullable<Rule["constraints"]>["path_jail"]>;

const isWindows = process.platform === "win32";
/** Longer paths do not work on Linux or macOS. */
const MAX_LENGTH = 4_096;

const denied = (message: string, fix: string): Failure => ({ reason: "path_not_allowed", message, fix });

/** Checks a path argument. The protected paths are denied even if they are inside a root. */
export function checkPath(text: string, jail: PathJail, protectedPaths: readonly string[] = []): Failure | undefined {
  for (const path of readings(text)) {
    const failure = checkOne(path, jail, protectedPaths);
    if (failure) return failure;
  }
  return undefined;
}

/** Checks the URI of a resource. */
export function checkFileUri(uri: string, jail: PathJail, protectedPaths: readonly string[] = []): Failure | undefined {
  if (!/^file:\/\/\/(?!\/)/i.test(uri) || !URL.canParse(uri)) return denied("only URIs that start with file:/// are allowed.", "write it as in file:///folder/file.txt");
  const { search, hash, pathname } = new URL(uri);
  if (search || hash) return denied("file URIs with ? or # are not allowed.", "remove that part, or write the characters as %3F and %23");
  // new URL() has removed every "..". Some servers only cut off the "file://" and decode the rest.
  for (const encoded of [pathname, uri.slice("file://".length)]) {
    let path: string;
    try {
      path = decodeURIComponent(encoded);
    } catch {
      return denied("the URI has a % that is not part of a code.", "write a % as %25");
    }
    const failure = checkPath(isWindows ? path.replace(/^\/(?=[a-z]:)/i, "") : path, jail, protectedPaths);
    if (failure) return failure;
  }
  return undefined;
}

/** The ways in which a server could read a path. All of them have to be allowed. */
function readings(text: string): string[] {
  const paths = [text];
  if (text.includes("%")) {
    try {
      paths.push(decodeURIComponent(text));
    } catch {
      // Not a URL code, so no server can decode it.
    }
  }
  return paths.flatMap((path) => (/^~(?=$|[\\/])/.test(path) ? [path, homedir() + path.slice(1)] : [path]));
}

function checkOne(path: string, jail: PathJail, protectedPaths: readonly string[]): Failure | undefined {
  if (/\p{Cc}/u.test(path)) return denied("the path contains an invisible character.", "remove control characters such as line breaks");
  if (path.length > MAX_LENGTH) return denied("the path is too long.", `use at most ${MAX_LENGTH} characters`);
  if (/^~[^\\/]/.test(path)) return denied("the path names another user's home folder.", "use a path inside the allowed folders. For a file whose name starts with ~, write ./ before it");
  if (/^[a-z][a-z\d+.-]+:[\\/]/i.test(path)) return denied("URLs are not allowed as a path.", "send a file path");
  if (isWindows && isSpecialOnWindows(path)) {
    return denied(
      "network paths, devices, data streams, and names that Windows changes are not allowed.",
      "use a normal path, such as C:\\folder\\file.txt, without a dot or space at the end of a name",
    );
  }

  const requested = resolve(path);
  // Except on Windows, the system follows a link before the ".." after it.
  const unresolved = isWindows ? requested : isAbsolute(path) ? path : `${process.cwd()}/${path}`;
  let found: string[];
  try {
    found = [...new Set([requested, unresolved])].map(realPath);
  } catch {
    return denied("the path could not be resolved.", "check that every folder and link in it exists and can be read");
  }

  // Resolved on every call, because a folder can be replaced by a link at any time.
  const roots = jail.allowed_roots.flatMap((root) => {
    try {
      const real = realPath(root);
      return isWholeDrive(real) ? [] : [real];
    } catch {
      return [];
    }
  });
  if (!found.every((real) => roots.some((root) => isInside(real, root)))) {
    return denied("the path is outside the allowed folders.", "use a path inside them, or ask the user to add the folder to allowed_roots");
  }
  const all = [requested, ...found];
  if (all.some((full) => jail.deny_globs.some((glob) => isCovered(full, glob, [...jail.allowed_roots, ...roots])))) {
    return denied("the path matches deny_globs.", "leave this file alone. The policy keeps it from being read or changed");
  }
  const own = protectedPaths.flatMap((folder) => [folder, realPath(folder)]);
  if (all.some((full) => own.some((folder) => isInside(full, folder)))) {
    return denied("the path belongs to mcp-breakwater.", "leave this file alone. Only the user may change it");
  }
  return undefined;
}

const DEVICE = /^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[\d¹²³])(?:[ .].*)?$/i;

/** Paths that lead somewhere else than they seem to, depending on how a program opens them. */
function isSpecialOnWindows(path: string): boolean {
  const rest = path.replace(/^[a-z]:(?=[\\/])/i, "");
  // Two slashes start a network or device path. A colon is a data stream, or C:file, which depends on the drive's folder.
  if (/^[\\/]{2}|[:<>"|?*]/.test(rest)) return true;
  // Most programs ignore dots and spaces at the end of a name, so "key.pem." opens key.pem.
  return rest.split(/[\\/]/).some((name) => DEVICE.test(name) || (/[ .]$/.test(name) && name !== "." && name !== ".."));
}

/** Whether a glob covers a path or a folder above it. */
function isCovered(full: string, glob: string, roots: readonly string[]): boolean {
  const slashes = (path: string) => (isWindows ? path.replaceAll("\\", "/") : path);
  const fold = (path: string) => slashes(path).normalize("NFC").toLowerCase();
  const pattern = `${fold(glob).replace(/(?:\/(?:\*\*)?)+$/, "")}/**`;
  if (/^(?:\/|[a-z]:)/.test(pattern)) return matchesGlob(pattern, fold(full));
  // Without a slash, it covers this name in every folder.
  const local = pattern.replace(/^(?:\.\/)+/, "");
  const anywhere = local.indexOf("/") === local.length - "/**".length && !glob.startsWith("./") ? `**/${local}` : local;
  // Relative to a root, so that a folder above the root cannot match.
  const inside = roots.filter((root) => isInside(full, root)).map((root) => relative(root, full));
  return (inside.length > 0 ? inside : [full]).some((path) => matchesGlob(anywhere, fold(path)));
}

/**
 * Where a path leads once its links are followed. What does not exist yet is added to the closest
 * folder that does. Throws if that cannot be told, as with a link to nothing.
 */
export function realPath(path: string): string {
  try {
    // Unlike realpathSync, this also resolves short names on Windows, such as ENV~1 for .env.
    return resolve(realpathSync.native(path));
  } catch (error) {
    const parent = dirname(path);
    if (!isMissing(error) || parent === path || exists(path)) throw error;
    const name = basename(path);
    return name === ".." ? dirname(realPath(parent)) : join(realPath(parent), name);
  }
}

const isMissing = (error: unknown) => (error as NodeJS.ErrnoException).code === "ENOENT";

/** Also true for a link to nothing. */
function exists(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch (error) {
    if (isMissing(error)) return false;
    throw error;
  }
}

export const isWholeDrive = (path: string) => parse(path).root === path;

export function isInside(path: string, folder: string): boolean {
  const rest = relative(folder, path);
  return rest !== ".." && !rest.startsWith(`..${sep}`) && !isAbsolute(rest);
}
