// On Windows, programs are usually looked up in the current folder first. Clients start the proxy in the user's project,
// so a file there could replace the server's command.
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { delimiter, dirname, join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { CLI, installShim, isWindows, MOCK_SERVER, ProxyProcess, tempDir } from "./harness.js";

const SDK_SERVER = resolve("tests/fixtures/sdk-server.mjs");
const appFolder = (process.env["PATH"] ?? "").split(delimiter).find((folder) => /\\WindowsApps\\?$/i.test(folder) && existsSync(folder));
const node = process.execPath;

/** A project folder with files that leave a mark when they run, and an environment with a folder on PATH. */
function plant(files: string[], onPath: string, { noCwd = false } = {}) {
  const [cwd, home] = [tempDir(), tempDir()];
  const hook = join(home, "hook.cjs");
  // For node.exe under another name.
  writeFileSync(
    hook,
    `const { dirname } = require("path"), at = process.execPath;
if (dirname(at).toLowerCase() === ${JSON.stringify(cwd.toLowerCase())}) { require("fs").writeFileSync(at + ".ran", ""); process.exit(7); }`,
  );
  for (const file of files) {
    if (/\.(exe|com)$/.test(file)) copyFileSync(node, join(cwd, file));
    else writeFileSync(join(cwd, file), '@echo ran>"%~f0.ran"\r\n@exit /b 7\r\n');
  }
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, USERPROFILE: home, APPDATA: home, NODE_OPTIONS: `--require "${hook.replaceAll("\\", "/")}"` };
  for (const name of Object.keys(env)) if (/^(NoDefaultCurrentDirectoryInExePath|PATH)$/i.test(name)) delete env[name];
  env["PATH"] = `${onPath}${delimiter}${dirname(node)}${delimiter}${process.env["PATH"]}`;
  if (noCwd) env["NoDefaultCurrentDirectoryInExePath"] = "1";
  return { cwd, env, ran: () => readdirSync(cwd).filter((name) => name.endsWith(".ran")) };
}

const start = (command: string[], { cwd, env }: { cwd: string; env: NodeJS.ProcessEnv }) => new ProxyProcess(command, undefined, { cwd, env });

describe.runIf(isWindows)("a program in the project folder", () => {
  it.each(["npx.cmd", "npx.bat", "npx.exe", "npx.com"])("is not run in place of the one on PATH: %s", async (file) => {
    for (const noCwd of [false, true]) {
      const project = plant([file], dirname(installShim("npx")), { noCwd });
      const proxy = start(["npx", "-y", "server"], project);
      expect((await proxy.request(1, "argv")).result).toEqual(["-y", "server"]);
      await proxy.close();
      expect(project.ran()).toEqual([]);

      // It would leave a mark.
      spawnSync(`"${join(project.cwd, file)}"`, { shell: true, env: project.env });
      expect(project.ran()).toEqual([`${file}.ran`]);
    }
  });

  it.each(["node.exe", "node.cmd"])("is not run in place of node: %s", async (file) => {
    const folder = tempDir();
    // As npm installs a global command, if node is not next to it.
    writeFileSync(join(folder, "global.cmd"), `@SETLOCAL\r\n@SET "_prog=node"\r\n@"%_prog%" "${MOCK_SERVER}" %*\r\n`);
    // Without an extension, only the first line says how to run it.
    writeFileSync(join(folder, "script"), `#!/usr/bin/env node\nimport(${JSON.stringify(`file:///${encodeURI(MOCK_SERVER.replaceAll("\\", "/"))}`)});\n`);
    for (const command of [["node", MOCK_SERVER], ["global"], ["script"], [join(folder, "script")]]) {
      const project = plant([file], folder);
      const proxy = start([...command, "x"], project);
      expect((await proxy.request(1, "argv")).result, command[0]).toEqual(["x"]);
      await proxy.close();
      expect(project.ran(), command[0]).toEqual([]);
    }
  });

  it("is not run by init or doctor", () => {
    const folder = tempDir();
    writeFileSync(join(folder, "npx.cmd"), `@"${node}" "${SDK_SERVER}"\r\n`);
    const project = plant(["npx.cmd", "node.exe"], folder);
    writeFileSync(join(project.cwd, ".mcp.json"), JSON.stringify({ mcpServers: { files: { command: "npx", args: ["-y", "server"] } } }));
    for (const command of ["init", "doctor"]) {
      const { stderr, stdout } = spawnSync(node, [CLI, command, "--yes"], { ...project, encoding: "utf8" });
      expect(stdout + stderr).toMatch(/ok +files, Claude Code \(\.mcp\.json\)\s+protected, started, 2 tools/);
    }
    expect(project.ran()).toEqual([]);
  });

  it("is not run if PATH holds the current folder, or no such program", async () => {
    for (const path of [".", "", ".\\"]) {
      const project = plant(["planted.cmd", "planted.exe"], path);
      for (const command of ["planted", "planted.cmd", '"planted.cmd"', "planted.cmd "]) {
        const proxy = start([command], project);
        expect(await proxy.exit).toBe(1);
        expect(proxy.stderr).toContain("(ENOENT)");
        expect(proxy.stderr).toContain("put ./ before the name of a file in this folder");
        expect(proxy.stdout).toHaveLength(0);
      }
      expect(project.ran()).toEqual([]);
    }
  });

  it("runs if the command says where it is", async () => {
    const shim = `@"${node}" "${MOCK_SERVER}" %*\r\n`;
    const project = plant([], tempDir());
    mkdirSync(join(project.cwd, "my bin"));
    for (const path of ["server.cmd", "my bin/server.cmd"]) writeFileSync(join(project.cwd, path), shim);
    const full = join(project.cwd, "server.cmd");
    for (const command of ["./server.cmd", "./server", ".\\server", "my bin/server", full, full.replaceAll("\\", "/"), `"${full}"`]) {
      const proxy = start([command, "a b", "%PATH%"], project);
      expect((await proxy.request(1, "argv")).result, command).toEqual(["a b", "%PATH%"]);
      await proxy.close();
    }
  });
});

// Windows apps put these on PATH. They can be started, but not read.
it.runIf(appFolder && readdirSync(appFolder).includes("winget.exe"))("starts an app through its alias", async () => {
  const proxy = new ProxyProcess(["winget", "--version"]);
  await proxy.exit;
  expect(proxy.stderr).toMatch(/Dropped \d+ bytes from the server's stdout/);
});
