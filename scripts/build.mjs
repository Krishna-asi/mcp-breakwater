// Bundles the CLI and all its dependencies into dist/cli.js.
import { readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));

rmSync(join(root, "dist"), { recursive: true, force: true });
const { metafile } = await build({
  absWorkingDir: root,
  entryPoints: ["src/cli/main.ts"],
  outfile: "dist/cli.js",
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  metafile: true,
  define: { VERSION: JSON.stringify(version) },
  // Bundled CommonJS dependencies call require(), which ES modules do not have.
  banner: {
    // Older versions of Node would stop with an error about missing functions. npx only warns.
    js: `import { createRequire as __createRequire } from "node:module"; const require = __createRequire(import.meta.url);
if (Number(process.versions.node.split(".")[0]) < 20) {
  process.stderr.write("[mcp-breakwater] Node.js " + process.versions.node + " is too old.\\n[mcp-breakwater] Fix: install Node.js 20 or later.\\n");
  process.exit(2);
}`,
  },
});

// Bundled packages require their license text to be shipped with them.
const packages = new Set(
  Object.keys(metafile.inputs)
    .map((path) => /^(?:.*\/)?node_modules\/(?:@[^/]+\/)?[^/]+/.exec(path)?.[0])
    .filter((path) => path !== undefined),
);
const notices = [...packages].sort().map((path) => {
  const { name, version, license } = JSON.parse(readFileSync(resolve(root, path, "package.json"), "utf8"));
  const file = readdirSync(resolve(root, path)).find((entry) => /^licen[cs]e/i.test(entry));
  if (!file) throw new Error(`${name} has no license file`);
  return `${name} ${version} (${license})\n\n${readFileSync(resolve(root, path, file), "utf8").trim()}\n`;
});
writeFileSync(join(root, "dist", "THIRD_PARTY_LICENSES.txt"), notices.join(`\n${"-".repeat(72)}\n\n`));
