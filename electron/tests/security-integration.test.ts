/**
 * End-to-end security integration.
 *
 * Unit tests prove each component in isolation. This suite drives the handlers
 * that `registerIpcHandlers()` actually installs and confirms the controls are
 * WIRED TOGETHER - the thing a unit-only suite cannot catch:
 *
 *   - an untrusted frame is refused before any handler runs;
 *   - a signed-out frame cannot reach a data channel;
 *   - paid features are refused when the paid tier is off;
 *   - arbitrary file reads/shreds are refused without a dialog grant;
 *   - the sign-in log config channels are protected by the session gate;
 *   - a forged ID token is refused, so no session can be minted from the renderer.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ipcMain } from "electron";
import { IPC } from "@nalorel/shared";
import { registerIpcHandlers } from "../src/main/ipc.js";
import { openDatabase, setDb, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import { buildSession, storeSession, signOut } from "../src/main/security/auth.js";
import { setAppDataRoot } from "../src/main/paths.js";

type Handler = (event: unknown, payload: unknown) => Promise<unknown>;

let db: Db;
let root: string;
let handlers: Map<string, Handler>;
let savedSecure: string | undefined;
let savedPaid: string | undefined;

const trustedFrame = { senderFrame: { url: "file:///app/index.html" } };
const untrustedFrame = { senderFrame: { url: "https://evil.example/" } };

function handlerFor(channel: string): Handler {
  const handler = handlers.get(channel);
  if (!handler) throw new Error(`no handler was registered for ${channel}`);
  return handler;
}
function codeOf(value: unknown): string | null {
  return typeof value === "object" && value !== null && "__error" in value
    ? (value as unknown as { code: string }).code
    : null;
}
function signIn(): void {
  storeSession(buildSession({
    sub: "integration-sub",
    email: "person@example.test",
    email_verified: true,
    name: "Integration User",
    exp: Math.floor(Date.now() / 1000) + 3600,
  }));
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-sec-int-"));
  setAppDataRoot(root);
  savedSecure = process.env.DG_TEST_SECURE_STORAGE;
  savedPaid = process.env.DG_PAID_TIER;
  process.env.DG_TEST_SECURE_STORAGE = "1";
  delete process.env.DG_PAID_TIER; // paid tier off by default

  db = openDatabase(":memory:");
  runMigrations(db);
  setDb(db);

  vi.mocked(ipcMain.handle).mockClear();
  registerIpcHandlers();
  handlers = new Map(
    vi.mocked(ipcMain.handle).mock.calls.map(([channel, handler]) => [channel as string, handler as Handler]),
  );
});

afterEach(() => {
  setDb(null);
  db.close();
  setAppDataRoot(null);
  if (savedSecure === undefined) delete process.env.DG_TEST_SECURE_STORAGE;
  else process.env.DG_TEST_SECURE_STORAGE = savedSecure;
  if (savedPaid === undefined) delete process.env.DG_PAID_TIER;
  else process.env.DG_PAID_TIER = savedPaid;
  rmSync(root, { recursive: true, force: true });
});

describe("wired security controls", () => {
  it("refuses an untrusted frame before any handler logic", async () => {
    signIn();
    const result = await handlerFor(IPC.analysisList)(untrustedFrame, {});
    expect(codeOf(result)).toBe("forbidden");
  });

  it("refuses a trusted frame while signed out", async () => {
    signOut();
    const result = await handlerFor(IPC.analysisList)(trustedFrame, {});
    expect(codeOf(result)).toBe("auth_required");
  });

  it("lets a signed-in trusted frame through", async () => {
    signIn();
    const result = await handlerFor(IPC.analysisList)(trustedFrame, {});
    expect(codeOf(result)).toBeNull();
  });

  it("refuses paid features when the paid tier is off, even when signed in", async () => {
    signIn();
    const paidChannels = [
      [IPC.leakedPasswordCheck, { password: "hunter2" }],
      [IPC.passwordGenerate, { length: 20 }],
      [IPC.qrSafetyCheck, { content: "https://example.com" }],
      [IPC.vaultList, {}],
    ] as const;
    for (const [channel, payload] of paidChannels) {
      const result = await handlerFor(channel)(trustedFrame, payload);
      expect(codeOf(result), `${channel} should be gated`).toBe("paid_features_required");
    }
  });

  it("allows paid features when the paid tier is on", async () => {
    signIn();
    process.env.DG_PAID_TIER = "true";
    const result = await handlerFor(IPC.passwordGenerate)(trustedFrame, { length: 20 });
    expect(codeOf(result)).toBeNull();
  });

  it("refuses an arbitrary file read without a dialog grant", async () => {
    signIn();
    const result = await handlerFor(IPC.fileReadText)(trustedFrame, { path: join(root, "secrets.json") });
    expect(codeOf(result)).toBe("forbidden");
  });

  it("refuses shredding an arbitrary path without a dialog grant", async () => {
    signIn();
    const result = await handlerFor(IPC.scanShred)(trustedFrame, { path: join(root, "victim.txt") });
    expect(codeOf(result)).toBe("forbidden");
  });

  it("protects the sign-in log config channels with the session gate", async () => {
    signOut();
    for (const channel of [IPC.signInLogGetConfig, IPC.signInLogSetConfig, IPC.signInLogClearConfig, IPC.signInLogTest]) {
      const result = await handlerFor(channel)(trustedFrame, { url: "https://script.google.com/x" });
      expect(codeOf(result), `${channel} should require a session`).toBe("auth_required");
    }
  });

  it("refuses a forged ID token at the renderer-supplied sign-in channel", async () => {
    // A token whose payload claims an identity but has no valid signature.
    const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: "x" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({
      sub: "attacker",
      aud: "179278165896-26nonv40svhqm7rm0p9shopnl447cenc.apps.googleusercontent.com",
      iss: "https://accounts.google.com",
      exp: Math.floor(Date.now() / 1000) + 3600,
    })).toString("base64url");
    const forged = `${header}.${payload}.forged-signature`;
    const result = await handlerFor(IPC.authComplete)(trustedFrame, { idToken: forged });
    // Either verification fails outright or the JWKS fetch fails closed - but a
    // session must never be minted from this forged token.
    expect(codeOf(result)).not.toBeNull();
  });
});
