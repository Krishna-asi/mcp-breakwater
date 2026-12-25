import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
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

  it("reports a missing command", async () => {
    const proxy = new ProxyProcess(["no-such-command-xyz"]);
    expect(await proxy.exit).toBe(1);
    expect(proxy.stderr).toContain('Could not start "no-such-command-xyz" (ENOENT)');
    expect(proxy.stdout).toHaveLength(0);
  });

  it("refuses unknown options instead of ignoring them", async () => {
    const pidFile = join(tempDir(), "pid");
    const proxy = new ProxyProcess([process.execPath, "tests/fixtures/mock-server.mjs", "--pid", pidFile], ["--policy", "p.yaml"]);
    expect(await proxy.exit).toBe(2);
    expect(existsSync(pidFile)).toBe(false);
  });
});
