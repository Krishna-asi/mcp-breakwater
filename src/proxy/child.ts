import type { ChildProcess } from "node:child_process";
import { spawn as spawnPlain } from "node:child_process";
import { constants } from "node:os";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";
import spawn from "cross-spawn";

const isWindows = process.platform === "win32";

export type ServerProcess = ChildProcess & { stdin: Writable; stdout: Readable };

export interface StartOptions {
  env?: NodeJS.ProcessEnv;
  cwd?: string | undefined;
  stderr?: "inherit" | "pipe";
}

/** Starts an MCP server. By default its stderr goes straight to ours, since it is not MCP traffic. */
export function startServer(command: string, args: readonly string[], { env, cwd, stderr = "inherit" }: StartOptions = {}): ServerProcess {
  // cross-spawn runs Windows .cmd shims such as npx and escapes their arguments.
  return spawn(command, [...args], {
    env,
    cwd,
    stdio: ["pipe", "pipe", stderr],
    windowsHide: true,
    // Own process group on POSIX, so that children of wrappers like npx can be stopped too.
    detached: !isWindows,
  }) as ServerProcess;
}

/** Signals the server and its descendants. Windows has no signals, so there it always kills. */
export function killTree(child: ChildProcess, signal: "SIGTERM" | "SIGKILL"): void {
  if (child.pid === undefined) return;
  if (isWindows) {
    // The PID may already belong to another process.
    if (child.exitCode !== null) return;
    // By its full path, because Windows looks for programs in the current folder first, and a project could
    // contain a taskkill.exe. It also runs outside that folder, which it would otherwise keep in use.
    const system = join(process.env["SystemRoot"] ?? "C:\\Windows", "System32");
    spawnPlain(join(system, "taskkill.exe"), ["/pid", String(child.pid), "/T", "/F"], {
      cwd: system,
      stdio: "ignore",
      windowsHide: true,
      // Must finish even if the client kills this proxy first.
      detached: true,
    }).on("error", () => child.kill());
    return;
  }
  try {
    process.kill(-child.pid, signal);
  } catch {
    // The group has already exited.
  }
}

/** Maps a child exit to an exit code, using the shell convention for signals. */
export function toExitCode(code: number | null, signal: NodeJS.Signals | null): number {
  return code ?? (signal ? 128 + constants.signals[signal] : 1);
}
