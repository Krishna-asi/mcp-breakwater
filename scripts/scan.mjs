// Shows what the detectors would mask in the files of a folder, to find false positives:
//   npm run scan -- <folder> [detector]
//
// It prints only the start of each match, because some of them may be real.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const MAX_BYTES = 1_000_000;
const SHOWN = 6;
const [folder, only] = process.argv.slice(2);
const { outputFiles } = await build({
  stdin: {
    contents: 'export { DETECTORS } from "./src/policy/schema.ts"; export { createFinder } from "./src/redact/detectors.ts";',
    resolveDir: dirname(dirname(fileURLToPath(import.meta.url))),
  },
  bundle: true,
  platform: "node",
  format: "esm",
  write: false,
});
const { DETECTORS, createFinder } = await import(`data:text/javascript;base64,${Buffer.from(outputFiles[0].contents).toString("base64")}`);
if (!folder || (only && !DETECTORS.includes(only))) {
  console.error(`Usage: npm run scan -- <folder> [detector]\nDetectors: ${DETECTORS.join(", ")}`);
  process.exit(2);
}

const find = createFinder({ enabled: true, detectors: only ? [only] : [...DETECTORS], custom_patterns: [] });
const totals = {};
let files = 0;
for (const entry of readdirSync(folder, { recursive: true, withFileTypes: true })) {
  const path = join(entry.parentPath ?? entry.path, entry.name);
  if (!entry.isFile() || /(^|[\\/])(node_modules|\.git)[\\/]/.test(relative(folder, path)) || statSync(path).size > MAX_BYTES) continue;
  const text = readFileSync(path, "utf8");
  if (text.includes("\0")) continue; // Not a text
  files++;
  for (const { start, end, tag } of find(text)) {
    const line = text.slice(0, start).split("\n").length;
    console.log(`${tag}  ${relative(folder, path)}:${line}  ${JSON.stringify(text.slice(start, Math.min(end, start + SHOWN)))}... (${end - start} characters)`);
    totals[tag] = (totals[tag] ?? 0) + 1;
  }
}
console.log(`\n${files} files. ${Object.entries(totals).map(([tag, count]) => `${tag} ${count}`).join(", ") || "Nothing would be masked."}`);
