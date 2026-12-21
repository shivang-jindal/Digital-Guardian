/**
 * The access-control gate.
 *
 * Sign-in is required: every IPC channel except a small bootstrap set refuses
 * to run without a Google session. These tests cover both halves of that claim,
 * because each half fails in a different and silent way:
 *
 *   - the POLICY (which side of the line a channel sits on) is a list someone
 *     can edit without noticing they opened a hole;
 *   - the MECHANISM (the registered handler actually consulting it) is the part
 *     a policy-only test would never reach - a `channelRequiresSession()` that
 *     nothing calls still passes every test about itself while the application
 *     ships wide open.
 *
 * So the enforcement half drives the handlers that `registerIpcHandlers()`
 * really installs, captured from the mocked `ipcMain`.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ipcMain } from "electron";
import { IPC } from "@nalorel/shared";
import { channelRequiresSession, registerIpcHandlers } from "../src/main/ipc.js";
import { openDatabase, setDb, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import { buildSession, storeSession, signOut } from "../src/main/security/auth.js";
import { setAppDataRoot } from "../src/main/paths.js";

type Handler = (event: unknown, payload: unknown) => Promise<unknown>;

let db: Db;
let root: string;
let handlers: Map<string, Handler>;
let savedSecureStorage: string | undefined;

/** Production loads file://, so this is a frame the application trusts. */
const trustedFrame = { senderFrame: { url: "file:///app/index.html" } };
const untrustedFrame = { senderFrame: { url: "https://evil.example/" } };

function handlerFor(channel: string): Handler {
  const handler = handlers.get(channel);
  if (!handler) throw new Error(`no handler was registered for ${channel}`);
  return handler;
}

/** The error envelope shape the renderer sees. */
function isEnvelope(value: unknown): value is { __error: true; code: string; message: string } {
  return typeof value === "object" && value !== null && "__error" in value;
}

function codeOf(value: unknown): string | null {
  return isEnvelope(value) ? value.code : null;
}

/** Put a valid, unexpired session on disk. */
function signInForTest(): void {
  storeSession(
    buildSession({
      sub: "google-sub-for-tests",
      email: "person@example.test",
      email_verified: true,
      name: "Test Person",
      exp: Math.floor(Date.now() / 1000) + 3_600,
    }),
  );
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-guard-"));
  setAppDataRoot(root);

  // The credential store must report encryption as available, or the session
  // cannot be written at all and every test would assert the same state.
  savedSecureStorage = process.env.DG_TEST_SECURE_STORAGE;
  process.env.DG_TEST_SECURE_STORAGE = "1";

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
  if (savedSecureStorage === undefined) delete process.env.DG_TEST_SECURE_STORAGE;
  else process.env.DG_TEST_SECURE_STORAGE = savedSecureStorage;
  rmSync(root, { recursive: true, force: true });
});

describe("policy - which channels need a session", () => {
  it("requires a session for every data-bearing channel", () => {
    const protectedChannels = [
      IPC.analysisSubmit,
      IPC.analysisList,
      IPC.analysisGet,
      IPC.analysisDelete,
      IPC.analysisStats,
      IPC.reportList,
      IPC.reportGet,
      IPC.reportExportText,
      IPC.settingsGet,
      IPC.settingsUpdate,
      IPC.dataExportAll,
      IPC.dataClearHistory,
      IPC.providersStatus,
      IPC.credentialsStatus,
      IPC.credentialsSet,
      IPC.moderationListCases,
      IPC.checklistGet,
      IPC.vpnListProfiles,
      IPC.scanPaths,
      IPC.scanShred,
      IPC.emailAnalyseText,
      IPC.logsExport,
      IPC.fileReadText,
      // Added October 2026: the activity log, media inspection, the
      // authenticator and the exposure check. Every one of them reads data that
      // only exists for a signed-in user, so none belongs on the bootstrap list.
      IPC.activityList,
      IPC.mediaInspect,
      IPC.totpStatus,
      IPC.totpAdd,
      IPC.totpList,
      IPC.totpCode,
      IPC.totpRemove,
      IPC.totpRename,
      IPC.networkExposure,
      // Redeeming a coupon activates an entitlement and changes state, so it is
      // not a bootstrap channel - sign in first, like every other feature.
      IPC.redeemCoupon,
    ];

    for (const channel of protectedChannels) {
      expect(channelRequiresSession(channel), `${channel} must require a session`).toBe(true);
    }
  });

  it("leaves open only the sign-in flow and the lock screen", () => {
    const openChannels = [
      // Enough to render the shell and explain why it is locked.
      IPC.appVersion,
      IPC.appStatus,
      IPC.licenseStatus,
      // Sign-in and configuring the Firebase project it needs.
      IPC.authStatus,
      IPC.authConfigGet,
      IPC.authConfigSet,
      IPC.authConfigClear,
      IPC.authBegin,
      IPC.authComplete,
      IPC.authSignOut,
      // Offline unlock bootstrap: no account and no network needed.
      IPC.localAuthStatus,
      IPC.localAuthSetup,
      IPC.localAuthUnlock,
      IPC.localAuthClear,
      // Opening Google's consent page.
      IPC.openExternal,
    ];

    for (const channel of openChannels) {
      expect(channelRequiresSession(channel), `${channel} must be reachable signed out`).toBe(false);
    }
  });

  it("defaults to deny for a channel nobody has classified", () => {
    // The property that survives someone adding a feature: it is protected
    // until they deliberately decide otherwise, rather than protected only if
    // they remember to come back and edit a list.
    expect(channelRequiresSession("channel:added-tomorrow")).toBe(true);
  });
});

describe("enforcement - what the registered handlers actually do", () => {
  it("refuses a data channel when there is no session", async () => {
    const result = await handlerFor(IPC.analysisList)(trustedFrame, {});

    expect(codeOf(result)).toBe("auth_required");
    expect(isEnvelope(result) && result.message).toMatch(/sign in/i);
  });

  it("refuses EVERY registered session-required channel while signed out (no bypass)", async () => {
    // The strongest form of "there are no workarounds": enumerate every handler
    // that registerIpcHandlers() actually installed, and drive it with a trusted
    // frame while signed out. Any channel the gate does not protect - because
    // someone registered it directly, or mis-classified it as bootstrap - fails
    // here. This tests the MECHANISM across the whole surface, not a hand-written
    // list of the channels we happened to think of.
    const gated = [...handlers.keys()].filter((channel) => channelRequiresSession(channel));
    // Guard against an empty/partial enumeration silently passing.
    expect(gated.length).toBeGreaterThan(20);

    for (const channel of gated) {
      const result = await handlerFor(channel)(trustedFrame, {});
      expect(codeOf(result), `${channel} must be gated while signed out`).toBe("auth_required");
    }
  });

  it("keeps every pre-auth channel answering while signed out", async () => {
    const status = await handlerFor(IPC.authStatus)(trustedFrame, {});
    expect(codeOf(status)).toBeNull();
    expect(status).toMatchObject({ signedIn: false });

    const version = await handlerFor(IPC.appVersion)(trustedFrame, {});
    expect(codeOf(version)).toBeNull();

    const licence = await handlerFor(IPC.licenseStatus)(trustedFrame, {});
    expect(codeOf(licence)).toBeNull();
  });

  it("lets a data channel through once a session exists", async () => {
    signInForTest();

    const result = await handlerFor(IPC.analysisList)(trustedFrame, {});

    expect(codeOf(result)).toBeNull();
  });

  it("locks the application again the moment the session is removed", async () => {
    signInForTest();
    expect(codeOf(await handlerFor(IPC.analysisList)(trustedFrame, {}))).toBeNull();

    signOut();

    expect(codeOf(await handlerFor(IPC.analysisList)(trustedFrame, {}))).toBe("auth_required");
  });

  it("fails closed when the stored session cannot be decrypted", async () => {
    // A session file exists, but the OS reports encryption unavailable - the
    // exact condition `readEncrypted` refuses to work around. The application
    // must treat "cannot read the session" as "no session", never as "assume
    // they were signed in", because the latter turns an encryption failure
    // into an access grant.
    signInForTest();
    delete process.env.DG_TEST_SECURE_STORAGE;

    expect(codeOf(await handlerFor(IPC.analysisList)(trustedFrame, {}))).toBe("auth_required");
  });

  it("rejects an untrusted frame before it ever reaches the session check", async () => {
    signInForTest();

    const result = await handlerFor(IPC.analysisList)(untrustedFrame, {});

    // "forbidden", not "auth_required": the caller is not the application
    // window at all, and saying otherwise would leak which check failed first.
    expect(codeOf(result)).toBe("forbidden");
  });

  it("refuses a signed-out frame even for a pre-auth channel it does trust", async () => {
    // Guards against the allowlist being applied before the sender check, which
    // would let an arbitrary page start sign-in flows.
    const result = await handlerFor(IPC.authConfigSet)(untrustedFrame, {});
    expect(codeOf(result)).toBe("forbidden");
  });
});
