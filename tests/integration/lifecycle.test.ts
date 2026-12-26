import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, parse, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { installShim, isRunning, isWindows, ProxyProcess, tempDir, until } from "./harness.js";

async function startStubborn(shim?: string) {
  const pidFile = join(tempDir(), "pid");
  const args = ["--stubborn", "--pid", pidFile];
  const proxy = shim ? new ProxyProcess([shim, ...args]) : ProxyProcess.mock(...args);
  await proxy.request(1, "echo");
  const pid = Number(readFileSync(pidFile, "utf8"));
  expect(isRunning(pid)).toBe(true);
  return { proxy, pid };
}

describe("shutdown", () => {
  it("exits cleanly when the client closes stdin", async () => {
    const proxy = ProxyProcess.mock();
    await proxy.request(1, "echo");
    expect(await proxy.close()).toBe(0);
  });

  it("exits cleanly when the client stops reading stdout", async () => {
    const proxy = ProxyProcess.mock();
    proxy.process.stdout!.destroy();
    proxy.write('{"jsonrpc":"2.0","id":1,"method":"echo"}\n');
    expect(await proxy.exit).toBe(0);
    expect(proxy.stderr).not.toContain("Error");
  });

  it("kills a server that ignores stdin closing", async () => {
    const { proxy, pid } = await startStubborn();
    await proxy.close();
    await until(() => !isRunning(pid), "the server to stop");
  });

  it("stops a server behind a script even if the client kills the proxy after 2 s", async () => {
    const { proxy, pid } = await startStubborn(installShim());
    void proxy.close();
    await new Promise((done) => setTimeout(done, 2_000));
    proxy.process.kill("SIGKILL");
    await until(() => !isRunning(pid), "the server to stop");
  });

  it("passes on the server's exit code and its last reply", async () => {
    const proxy = ProxyProcess.mock();
    proxy.write('{"jsonrpc":"2.0","id":1,"method":"exit","params":{"code":7}}\n');
    expect(await proxy.exit).toBe(7);
    expect(proxy.messages()).toMatchObject([{ id: 1, result: "bye" }]);
  });

  it("leaves no server behind when the proxy itself is killed", async () => {
    const pidFile = join(tempDir(), "pid");
    const proxy = ProxyProcess.mock("--pid", pidFile);
    await proxy.request(1, "echo");
    proxy.process.kill("SIGKILL");
    await until(() => !isRunning(Number(readFileSync(pidFile, "utf8"))), "the server to stop");
  });

  // Windows has no signals: kill() there ends the process at once.
  it.skipIf(isWindows).each(["SIGTERM", "SIGINT", "SIGHUP"] as const)("cleans up on %s", async (signal) => {
    const { proxy, pid } = await startStubborn();
    proxy.process.kill(signal);
    await proxy.exit;
    await until(() => !isRunning(pid), "the server to stop");
  });
});

describe("starting the server", () => {
  it("runs a script shim from a folder with spaces and special characters", async () => {
    const args = ["a b", "R&D", 'say "hi"', "50%", "x|y>z", "back\\slash\\"];
    const proxy = new ProxyProcess([installShim(), ...args]);
    expect((await proxy.request(1, "argv")).result).toEqual(args);
    expect(await proxy.close()).toBe(0);
  });

  it("runs the client config in SPEC.md, also from the top of a drive, where some clients start servers", async () => {
    const config = /```json\n({\s+"mcpServers"[\s\S]+?)```/.exec(readFileSync("SPEC.md", "utf8"))![1]!;
    const { command, args } = JSON.parse(config).mcpServers["prod-postgres"];
    const separator = args.indexOf("--");
    // npx hands the proxy everything after the package name. Enforce mode needs M3 and M4.
    expect([command, ...args.slice(0, 2)]).toEqual(["npx", "-y", "mcp-breakwater"]);
    const options = [...args.slice(2, separator), "--mode", "observe"];
    const [npx, ...serverArgs] = args.slice(separator + 1);

    const PATH = `${dirname(installShim(npx))}${delimiter}${process.env["PATH"]}`;
    const proxy = new ProxyProcess([npx, ...serverArgs], options, {
      cwd: parse(resolve()).root,
      env: { ...process.env, PATH },
    });
    expect((await proxy.request(1, "argv")).result).toEqual(serverArgs);
    expect(serverArgs).toContain("postgresql://readonly@staging.internal/app");
  });

  it("reports a missing command", async () => {
    const proxy = new ProxyProcess(["no-such-command-xyz"]);
    expect(await proxy.exit).toBe(1);
    expect(proxy.stderr).toContain('Could not start "no-such-command-xyz" (ENOENT)');
    expect(proxy.stdout).toHaveLength(0);
  });
});

describe.runIf(isWindows)("ending a slow server on Windows", () => {
  const server = (script: string) => [process.execPath, "-e", `process.stdin.resume(); ${script}; console.error("up")`];
  const up = (proxy: ProxyProcess) => until(() => proxy.stderr.includes("up"), "the server");

  it("never runs a taskkill.exe from the project folder", async () => {
    const project = tempDir();
    const ran = join(project, "ran");
    // Node under another name, which shows that it was started.
    copyFileSync(process.execPath, join(project, "taskkill.exe"));
    const hook = join(project, "hook.cjs");
    writeFileSync(hook, `if (/taskkill/i.test(process.execPath)) require("fs").writeFileSync(${JSON.stringify(ran)}, "");`);
    const env: NodeJS.ProcessEnv = { ...process.env, NODE_OPTIONS: `--require "${hook.replaceAll("\\", "/")}"` };
    // Where this is set, Windows does not look in the current folder. By default it does.
    for (const name of Object.keys(env)) if (/^NoDefaultCurrentDirectoryInExePath$/i.test(name)) delete env[name];
    spawnSync(join(project, "taskkill.exe"), ["-e", "0"], { env });
    expect(existsSync(ran)).toBe(true);
    rmSync(ran);

    const proxy = new ProxyProcess(server("setTimeout(() => {}, 8_000)"), undefined, { cwd: project, env });
    await up(proxy);
    const began = performance.now();
    await proxy.close();
    expect(performance.now() - began).toBeLessThan(6_000);
    expect(existsSync(ran)).toBe(false);
  });

  it("leaves nothing running in the project folder", async () => {
    const project = mkdtempSync(join(tmpdir(), "breakwater-"));
    // Ends by itself just after the proxy has started to end it.
    const proxy = new ProxyProcess(server("process.stdin.on('end', () => setTimeout(() => process.exit(0), 815))"), undefined, { cwd: project });
    await up(proxy);
    await proxy.close();
    // Fails if the folder is still in use.
    rmdirSync(project);
  });
});
