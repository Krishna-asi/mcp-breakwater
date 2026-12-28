import { mkdirSync, mkdtempSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, parse } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { matchesGlob, matchesWildcard } from "../../src/guards/match.js";
import { checkFileUri, checkPath, realPath } from "../../src/guards/path.js";

const isWindows = process.platform === "win32";
const base = realPath(mkdtempSync(join(tmpdir(), "breakwater-")));
const root = join(base, ".environment", "project");
mkdirSync(join(root, "src", "deep"), { recursive: true });
mkdirSync(join(base, "outside", "inner"), { recursive: true });
for (const path of [join(root, "a.txt"), join(base, "outside", "b.txt")]) writeFileSync(path, "x");
const links = [
  [join(root, "src"), join(root, "inward")],
  [join(base, "outside", "inner"), join(root, "outward")],
  [join(base, "missing"), join(root, "broken")],
] as const;
for (const [target, path] of links) symlinkSync(target, path, "junction");
afterAll(() => {
  for (const [, path] of links) unlinkSync(path);
  rmSync(base, { recursive: true, force: true });
});

const check = (path: string, deny_globs: string[] = [], own: string[] = []) => checkPath(path, { allowed_roots: [root], deny_globs }, own);
const inRoot = (path: string) => `${root}/${path}`;

describe("a path jail", () => {
  it.each(["", "a.txt", "new.txt", "new/folder/x.txt", "src/../a.txt", "inward/deep", "./src//deep/", "..x", "100%", "a b.txt"])("allows %j", (path) =>
    expect(check(inRoot(path))).toBeUndefined(),
  );

  it.each([
    "..",
    "../x",
    "src/../../x",
    "outward",
    "outward/new.txt",
    "broken",
    "broken/x",
    "..%2fx",
    "%2e%2e/x",
    "a\0b",
    "a\nb",
    "x".repeat(5_000),
  ])("denies %j", (path) => expect(check(inRoot(path))).toMatchObject({ reason: "path_not_allowed" }));

  it("follows a link before the .. after it, as the system does", () => {
    // Windows removes the .. first, which leads to a file in the root.
    const failure = check(inRoot("outward/../b.txt"));
    if (isWindows) expect(failure).toBeUndefined();
    else expect(failure).toBeDefined();
  });

  it.each(["x", "~", "~/x", "~root/x", "file:///x", "https://x/y", "../project2", parse(root).root])("denies %j, which is not in the root", (path) =>
    expect(check(path)).toBeDefined(),
  );

  it.each(["~root/x", "file:///x", "https://x/y", "src/%2e%2e/%2e%2e/x"])("denies %j, although it looks like a file in the working directory", (path) =>
    expect(checkPath(path, { allowed_roots: [process.cwd()], deny_globs: [] })).toBeDefined(),
  );

  it("does not take a folder with a longer name for the root", () => expect(check(`${root}2/x`)).toBeDefined());

  it("allows a home path only if the home folder is inside a root", () => {
    const jail = { allowed_roots: [join(homedir(), "x"), process.cwd()], deny_globs: [] };
    expect(checkPath("~/x/y", jail)).toBeUndefined();
    expect(checkPath("~/y", jail)).toBeDefined();
  });

  it("allows nothing without a usable root", () => {
    expect(checkPath(inRoot("a.txt"), { allowed_roots: [], deny_globs: [] })).toBeDefined();
    expect(checkPath(inRoot("a.txt"), { allowed_roots: [join(root, "broken"), parse(root).root], deny_globs: [] })).toBeDefined();
  });

  it("denies protected paths inside a root", () => {
    const own = [join(root, "policy.yaml"), join(root, "own")];
    for (const path of ["policy.yaml", "own", "own/x", "src/../own/x"]) expect(check(inRoot(path), [], own)).toBeDefined();
    expect(check(inRoot("policy.yaml.bak"), [], own)).toBeUndefined();
  });

  it.runIf(isWindows).each(["a.txt:s", "a.txt::$DATA", "a.txt.", "a.txt ", "...", "NUL", "nul.txt", "src/COM1", "com¹", "CONIN$", "a?", "a*"])("denies %s on Windows", (path) =>
    expect(check(inRoot(path))).toMatchObject({ message: expect.stringContaining("network paths") }),
  );
  it.runIf(isWindows).each(["//server/share/x", "\\\\server\\share", "\\\\?\\C:\\x", "\\\\.\\C:", "\\/server/x", "C:x", "C:"])("denies %s on Windows", (path) =>
    expect(check(path)).toMatchObject({ message: expect.stringContaining("network paths") }),
  );
  it.runIf(isWindows)("ignores case on Windows", () => expect(check(inRoot("A.TXT").toUpperCase())).toBeUndefined());
});

describe("deny_globs", () => {
  it.each<[glob: string, path: string]>([
    [".env", ".env"],
    [".env", "src/.env"],
    [".env", "src/.ENV"],
    [".env", "src/.env/x"],
    ["**/.env*", ".env.local"],
    ["**/*.pem", "src/deep/a.pem"],
    ["**/.ssh/**", ".ssh"],
    ["**/.ssh/**", "src/.ssh/id_rsa"],
    ["src/secret/**", "src/secret/a"],
    ["src/secret/", "src/secret/a"],
    ["./src", "src/a"],
    ["src/*/x", "src/deep/x"],
    ["src", "inward/x"],
    ["inward", "inward/x"],
    ["**", "a.txt"],
  ])("%s covers %s", (glob, path) => expect(check(inRoot(path), [glob])).toMatchObject({ message: "the path matches deny_globs." }));

  it.each<[glob: string, path: string]>([
    // A folder above the root matches, but that says nothing about the files in it.
    ["**/.env*", "a.txt"],
    [".env", ".envrc"],
    ["*.pem", "a.pem.txt"],
    ["src/secret/**", "deep/src/secret/a"],
    ["./secret", "src/secret"],
    ["src/*/x", "src/x"],
  ])("%s does not cover %s", (glob, path) => expect(check(inRoot(path), [glob])).toBeUndefined());

  it("can name an absolute path", () => {
    const glob = `${root.replaceAll("\\", "/")}/src/**`;
    expect(check(inRoot("src/x"), [glob])).toBeDefined();
    expect(check(inRoot("a.txt"), [glob])).toBeUndefined();
  });
});

describe("a file URI", () => {
  const uri = (path: string) => `file://${isWindows ? "/" : ""}${encodeURI(root.replaceAll("\\", "/"))}/${path}`;
  const checkUri = (value: string) => checkFileUri(value, { allowed_roots: [root], deny_globs: [".env"] });

  it.each(["a.txt", "src/%61", "a%20b", "100%25"])("allows %s", (path) => expect(checkUri(uri(path))).toBeUndefined());
  it.each(["../x", "%2e%2e/x", "%252e%252e/x", "src%2f..%2f..%2fx", "src\\..\\..\\x", ".env", "%2Eenv", "a?x", "a#x", "%", "%zz", "%00", "outward"])("denies %s", (path) =>
    expect(checkUri(uri(path))).toBeDefined(),
  );
  it.each(["http://x/y", "file:/x", "file://host/x", "file:////host/x", "file:x", "x"])("denies %s", (value) => expect(checkUri(value)).toBeDefined());
});

describe("patterns", () => {
  it.each<[pattern: string, text: string, matches: boolean]>([
    ["a", "a", true],
    ["a", "ab", false],
    ["*", "", true],
    ["a*", "abc", true],
    ["*a", "ba", true],
    ["a*a", "a", false],
    ["*a*b*", "xaxbx", true],
    ["*a*b*", "xbxax", false],
    ["*_and_*", "find_and_delete", true],
    ["a*bc*bc", "abc", false],
  ])("%s on %s: %s", (pattern, text, matches) => expect(matchesWildcard(pattern, text)).toBe(matches));

  it.each<[pattern: string, text: string, matches: boolean]>([
    ["file://**", "file:///etc/passwd", true],
    ["db://*", "db://a", true],
    ["db://*", "db://a/b", false],
    ["db://**/x", "db://a/x/b/x", true],
    ["**/a/**/b", "a/b", true],
    ["**/a/**/b", "b/a", false],
    ["a/**", "ab", false],
  ])("%s on %s: %s", (pattern, text, matches) => expect(matchesGlob(pattern, text)).toBe(matches));

  it("are quick on hostile texts", () => {
    const [letters, folders] = ["a".repeat(1_000_000), "a/".repeat(300_000)];
    const times = [1, 2, 3].map(() => {
      const start = performance.now();
      // The last * is followed by a, so that the end of the text fits and the search has to run.
      expect(matchesWildcard("*a*a*aab*a", letters)).toBe(false);
      expect(matchesGlob("**/a/**/a/**/a/**/b", folders)).toBe(false);
      return performance.now() - start;
    });
    // The fastest run counts, because a busy machine can slow down any one of them.
    expect(Math.min(...times)).toBeLessThan(1_000);
  });
});
