// The "audit" command: prints the audit log as a table, or as JSON Lines.
import { createReadStream } from "node:fs";
import { printable } from "../approval/gate.js";
import { LineFramer } from "../proxy/framer.js";
import { ACTIONS, type AuditAction, type AuditRecord } from "./log.js";

export interface ViewOptions {
  /** How many of the newest matching lines to show. */
  tail?: number | undefined;
  blocked?: boolean | undefined;
  redacted?: boolean | undefined;
  json?: boolean | undefined;
}

const PASSED: AuditAction[] = ["allow", "approved", "cancelled"];
const MAX_LINE = 268_435_456;
const HEADERS = ["TIME (UTC)", "ACTION", "TOOL", "RULE", "MASKED", "MS"];

/** Returns the text to print, and the number of lines that are not audit records. Throws if the file cannot be read. */
export async function view(path: string, options: ViewOptions): Promise<{ output: string; damaged: number }> {
  const { tail = Infinity, blocked, redacted, json } = options;
  const found: string[][] = [];
  let damaged = 0;
  // Not readline: it also splits at U+2028, which a tool name can contain, and would skip that line.
  for await (const line of readLines(path)) {
    if (!line.trim()) continue;
    const record = parse(line);
    if (!record) {
      damaged++;
      continue;
    }
    const isWanted = (blocked && !PASSED.includes(record.action)) || (redacted && record.redactions_count > 0);
    if ((blocked || redacted) && !isWanted) continue;
    found.push(json ? [line] : toRow(record));
    // Not at every line, because shift is slow on a long list.
    if (found.length > tail * 2 + 1_000) found.splice(0, found.length - tail);
  }
  const rows = found.slice(-tail);
  if (json) return { output: rows.map(([line]) => `${line}\n`).join(""), damaged };
  return { output: rows.length > 0 ? toTable([HEADERS, ...rows]) : "", damaged };
}

async function* readLines(path: string): AsyncGenerator<string> {
  const framer = new LineFramer(MAX_LINE);
  for await (const chunk of createReadStream(path)) {
    for (const line of framer.push(chunk as Buffer)) yield line.toString();
  }
  yield framer.end()?.toString() ?? "";
}

function parse(line: string): AuditRecord | undefined {
  try {
    const record = JSON.parse(line) as AuditRecord;
    const { timestamp, tool, action, rule_id, redactions_count, latency_ms } = record;
    const isValid =
      [timestamp, tool, rule_id].every((value) => typeof value === "string") &&
      ACTIONS.includes(action) &&
      [redactions_count, latency_ms].every((value) => typeof value === "number");
    return isValid ? record : undefined;
  } catch {
    return undefined;
  }
}

function toRow({ timestamp, tool, action, rule_id, redactions_count, latency_ms }: AuditRecord): string[] {
  const time = timestamp.slice(0, 19).replace("T", " ");
  return [time, action, tool, rule_id, String(redactions_count), latency_ms.toFixed(1)].map((cell) =>
    printable(cell).replaceAll("\n", "\\n"),
  );
}

function toTable(rows: string[][]): string {
  const widths = HEADERS.map((_, i) => rows.reduce((width, row) => Math.max(width, row[i]!.length), 0));
  const isNumber = (i: number) => i >= 4;
  return rows
    .map((row) => row.map((cell, i) => (isNumber(i) ? cell.padStart(widths[i]!) : cell.padEnd(widths[i]!))).join("  "))
    .map((line) => `${line.trimEnd()}\n`)
    .join("");
}
