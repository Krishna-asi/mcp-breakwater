// Gives each test file a home folder of its own, so that tests never touch the user's audit log or client configs.
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll } from "vitest";

// On macOS, the temp folder is behind a link, and a process started in it sees the real path.
const home = realpathSync(mkdtempSync(join(tmpdir(), "breakwater-home-")));
process.env["HOME"] = process.env["USERPROFILE"] = home;
process.env["APPDATA"] = join(home, "AppData", "Roaming");
process.env["LOCALAPPDATA"] = join(home, "AppData", "Local");
process.env["XDG_CONFIG_HOME"] = join(home, ".config");
afterAll(() => rmSync(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
