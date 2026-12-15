import { parseWireGuard } from "../src/main/vpn/profiles.js";
import { addClient, buildServerConfig, createServer } from "../src/main/vpn/server.js";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DG_TEST_SECURE_STORAGE = "1";
const root = mkdtempSync(join(tmpdir(), "wgdbg-"));

// Point the store somewhere writable without Electron's app.getPath.
process.env.XDG_DATA_HOME = root;

const { setAppDataRoot } = await import("../src/main/paths.js");
setAppDataRoot(root);

createServer({ endpoint: "vpn.example.com" });
addClient("Laptop");
addClient("Phone");

const config = buildServerConfig()!;
console.log("=== generated server config ===");
console.log(config);
console.log("\n=== parsed ===");
const parsed = parseWireGuard(config);
console.log("ok:", parsed.ok);
for (const issue of parsed.issues) {
  console.log(`  [${issue.severity}] ${issue.message}`);
}