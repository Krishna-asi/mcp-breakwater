import type { ChildProcess } from "node:child_process";
import { spawn as spawnPlain } from "node:child_process";
import { closeSync, lstatSync, openSync, readSync } from "node:fs";
import { constants } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import type { Readable, Writable } from "node:stream";
import spawn from "cross-spawn";

const isWindows = process.platform === "win32";

export type ServerProcess = ChildProcess & { stdin: Writable; stdout: Readable };

export interface StartOptions {
  env?: NodeJS.ProcessEnv;
  cwd?: string | undefined;
  stderr?: "inherit" | "pipe";
}

/** Starts an MCP server. By default its stderr goes straight to ours, since it is not MCP traffic. Throws if there is no such command. */
export function startServer(command: string, args: readonly string[], { env, cwd, stderr = "inherit" }: StartOptions = {}): ServerProcess {
  if (isWindows) {
    [command, args] = locate(command, args, env ?? process.env, cwd);
    // The same rule for cmd.exe, because npm's .cmd files start "node" by its name.
    env = { ...(env ?? process.env), NoDefaultCurrentDirectoryInExePath: "1" };
  }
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

/**
 * Finds the program on PATH, as Linux and macOS do. Windows and cross-spawn look in the current folder first,
 * which is often a project whose files could then replace npx or node.
 */
function locate(command: string, args: readonly string[], env: NodeJS.ProcessEnv, cwd = process.cwd()): [string, readonly string[]] {
  // cmd.exe ignores quotes, and cross-spawn removes them.
  const name = command.replaceAll('"', "");
  const file = findProgram(name, env, cwd);
  // A script without an extension names its program in its first line.
  const [program, ...options] = (!/\.(?:exe|com|cmd|bat)[. ]*$/i.test(file) && readShebang(file)) || [];
  return program === undefined ? [file, args] : [findProgram(program, env, cwd), [...options, file, ...args]];
}

function findProgram(name: string, env: NodeJS.ProcessEnv, cwd: string): string {
  // If a name is there twice, Node passes on the first in this order.
  const read = (key: string) => env[Object.keys(env).sort().find((each) => each.toUpperCase() === key) ?? key];
  const extensions = (read("PATHEXT") || ".COM;.EXE;.BAT;.CMD").split(";");
  if (name.includes(".")) extensions.unshift("");
  // A relative folder on PATH would again depend on the current one.
  const folders = /[\\/]/.test(name)
    ? [cwd]
    : (read("PATH") ?? "").split(";").map((folder) => folder.replace(/^"(.*)"$/, "$1")).filter(isAbsolute);
  for (const endings of [extensions, [""]]) {
    for (const folder of folders) {
      for (const ending of endings) {
        const file = resolve(folder, name + ending);
        if (isFile(file)) return file;
      }
    }
  }
  throw Object.assign(new Error(`spawn ${name} ENOENT`), { code: "ENOENT", syscall: `spawn ${name}` });
}

function isFile(path: string): boolean {
  try {
    // Not statSync, which fails for the aliases of Windows apps, such as winget.
    return !lstatSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** The program and options in a line such as "#!/usr/bin/env node". */
function readShebang(path: string): string[] | undefined {
  const start = Buffer.alloc(150);
  try {
    const file = openSync(path, "r");
    try {
      readSync(file, start, 0, start.length, 0);
    } finally {
      closeSync(file);
    }
  } catch {
    return undefined;
  }
  const line = start.toString().split(/[\r\n\0]/, 1)[0]!;
  if (!line.startsWith("#!")) return undefined;
  const [interpreter = "", ...rest] = line.slice(2).trim().split(/ +/);
  const program = interpreter.split("/").at(-1)!;
  return program === "env" ? rest : [program, ...rest];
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
