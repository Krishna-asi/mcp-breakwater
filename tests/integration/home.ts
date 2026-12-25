// Gives each test file a home folder of its own, so that tests never write to the user's audit log.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll } from "vitest";

const home = mkdtempSync(join(tmpdir(), "breakwater-home-"));
process.env["HOME"] = process.env["USERPROFILE"] = home;
afterAll(() => rmSync(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
