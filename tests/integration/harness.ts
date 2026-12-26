import { type ChildProcess, spawn, type SpawnOptions } from "node:child_process";
import { once } from "node:events";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach } from "vitest";

export const isWindows = process.platform === "win32";
export const CLI = resolve("dist/cli.js");
export const MOCK_SERVER = resolve("tests/fixtures/mock-server.mjs");
/** Forwards everything unchanged, for tests that are not about the policy. */
export const TRANSPARENT = ["--preset", "pii-only", "--mode", "observe"];

const cleanups: (() => void)[] = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
});

export function tempDir(prefix = "breakwater-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  return dir;
}

/** Links to a folder. The link itself is removed first, so that deleting a temp folder can never reach the target. */
export function linkFolder(target: string, path: string): void {
  symlinkSync(target, path, "junction");
  cleanups.push(() => unlinkSync(path));
}

/** The built CLI running as a real process, with its output collected. */
export class ProxyProcess {
  readonly process: ChildProcess;
  readonly exit: Promise<number | null>;
  /** A separate pipe, so a line can arrive after the reply it belongs to. Close the proxy before checking it. */
  stderr = "";
  readonly #chunks: Buffer[] = [];
  readonly #messages: any[] = [];
  /** Output not parsed yet. */
  #unread: Buffer[] = [];

  constructor(serverCommand: string[], options: string[] = TRANSPARENT, spawnOptions: SpawnOptions = {}) {
    this.process = spawn(process.execPath, [CLI, ...options, "--", ...serverCommand], spawnOptions);
    this.process.stdout!.on("data", (chunk: Buffer) => {
      this.#chunks.push(chunk);
      this.#unread.push(chunk);
    });
    this.process.stderr!.on("data", (chunk: Buffer) => (this.stderr += chunk));
    this.exit = once(this.process, "close").then(([code]) => code as number | null);
    cleanups.push(() => this.process.kill("SIGKILL"));
  }

  static mock(...serverArgs: string[]): ProxyProcess {
    return new ProxyProcess([process.execPath, MOCK_SERVER, ...serverArgs]);
  }

  write(data: string | Buffer): void {
    this.process.stdin!.write(data);
  }

  request(id: number | string, method: string, params: unknown = {}): Promise<any> {
    this.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return this.reply(id);
  }

  /** Everything on stdout so far. */
  get stdout(): Buffer {
    return Buffer.concat(this.#chunks);
  }

  /** Every message so far. Throws if a line is not JSON-RPC. Parses each line once, because tests poll this. */
  messages(): any[] {
    const unread = Buffer.concat(this.#unread);
    const end = unread.lastIndexOf(10) + 1;
    this.#unread = [unread.subarray(end)];
    for (const line of unread.subarray(0, end).toString().split("\n").slice(0, -1)) {
      const message = JSON.parse(line);
      if (message.jsonrpc !== "2.0") throw new Error(`not JSON-RPC: ${line}`);
      this.#messages.push(message);
    }
    return this.#messages;
  }

  async reply(id: number | string | null): Promise<any> {
    return until(
      () => this.messages().find((message) => message.id === id),
      () => `a reply to ${id}, after ${this.messages().length} messages; stderr: ${this.stderr}`,
    );
  }

  /** Closes stdin, as a client does to shut a server down. */
  close(): Promise<number | null> {
    this.process.stdin!.end();
    return this.exit;
  }
}

/** Installs the mock server behind a script, as npm does, in a folder with awkward characters. */
export function installShim(name = "server"): string {
  const dir = join(tempDir(), "R&D (50%) it's");
  mkdirSync(dir);
  copyFileSync(MOCK_SERVER, join(dir, "server.mjs"));
  const shim = join(dir, isWindows ? `${name}.cmd` : name);
  const node = process.execPath;
  // No exec on POSIX: the server must be a grandchild of the proxy, as it is under npx.
  writeFileSync(
    shim,
    isWindows
      ? `@"${node}" "%~dp0server.mjs" %*\r\n`
      : `#!/bin/sh\n"${node}" "$(dirname "$0")/server.mjs" "$@"\nexit $?\n`,
  );
  chmodSync(shim, 0o755);
  return shim;
}

export async function until<T>(
  probe: () => T | undefined | false,
  what: string | (() => string),
  timeoutMs = 10_000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = probe();
    if (value !== undefined && value !== false) return value;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${typeof what === "string" ? what : what()}`);
    await new Promise((done) => setTimeout(done, 5));
  }
}

export function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}
