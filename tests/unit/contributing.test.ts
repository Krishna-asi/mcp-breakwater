// The guide for contributors and the issue templates name files, commands and code. This finds the ones that moved.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const TEMPLATES = ".github/ISSUE_TEMPLATE";
const templates = readdirSync(TEMPLATES).filter((name) => name.endsWith(".md"));
const read = (file: string) => readFileSync(file, "utf8").replaceAll("\r\n", "\n");
const { scripts } = JSON.parse(read("package.json"));

describe.each(["CONTRIBUTING.md", "PLAYBOOK.md", ...templates.map((name) => join(TEMPLATES, name))])("%s", (file) => {
  const text = read(file);

  it("names only files and commands that exist", () => {
    for (const [, path] of text.matchAll(/`((?:src|tests|examples)\/[^`\s*]+|[A-Z]+\.md)`/g)) expect(existsSync(path!), path).toBe(true);
    for (const [, path] of text.matchAll(/\]\((?!https?:|#)([^)#]+)/g)) expect(existsSync(join(dirname(file), path!)), path).toBe(true);
    for (const [, name] of text.matchAll(/npm run ([\w:]+)/g)) expect(scripts, name).toHaveProperty([name!]);
  });
});

it.each(templates.filter((name) => name !== "bug-report.md"))("%s can be used as a first issue", (name) => {
  const [, header] = /^---\n(.*?)\n---\n/s.exec(read(join(TEMPLATES, name)))!;
  expect(parse(header!)).toEqual({
    name: expect.stringMatching(/^Good first issue: /),
    about: expect.any(String),
    title: expect.stringContaining("<"),
    labels: ["good first issue", "enhancement"],
  });
});

it("the bug report asks for what replay needs", () => {
  const example = /```json\n(.*?)```/s;
  const shape = { server: { command: expect.any(String), args: expect.any(Array) }, policy: "dev-safe", call: { name: "query", arguments: expect.any(Object) } };
  expect(JSON.parse(example.exec(read(join(TEMPLATES, "bug-report.md")))![1]!)).toMatchObject(shape);
  expect(JSON.parse(example.exec(read("PLAYBOOK.md"))![1]!)).toMatchObject(shape);
});

it("the code that the templates name is still in those files", () => {
  for (const [file, names] of Object.entries({
    "src/policy/schema.ts": ["DETECTORS"],
    "src/redact/detectors.ts": ["const secret =", "const atLeast =", "const SECRETS"],
    "src/config/probe.ts": ["function makeSamples("],
    "src/policy/presets.ts": ["FILE_READ_TOOLS", "FILE_WRITE_TOOLS"],
    "src/guards/sql.ts": ["const READING_PG"],
    "tests/unit/detectors.test.ts": ["masks:", "tricks:", "keeps:"],
  })) {
    for (const code of names) expect(read(file), file).toContain(code);
  }
});
