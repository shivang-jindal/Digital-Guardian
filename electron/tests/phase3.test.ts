/**
 * Phase 3 engine safeguards: report contents, signature verification,
 * suppression, cancellation state and the explicit termination guard.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot } from "../src/main/paths.js";
import { verifySignatureSet, getSignatureDatabase, setSignatures } from "../src/main/ourav/signatures.js";
import { addSuppression, removeSuppression, applySuppressions, listSuppressions } from "../src/main/ourav/suppressions.js";
import { buildSecurityReport } from "../src/main/ourav/report.js";
import { cancelOurScan, getOurEngineStats } from "../src/main/ourav/engine.js";
import type { Detection } from "../src/main/ourav/engine.js";

vi.mock("node:child_process", () => ({
  execFile: (_file: string, _args: unknown, _opts: unknown, cb?: (...a: unknown[]) => void) => {
    const callback = typeof _opts === "function" ? _opts : cb;
    if (callback) callback(null, "");
    return undefined;
  },
  execFileSync: vi.fn(),
}));

const { terminateFlaggedProcess } = await import("../src/main/ourav/service.js");

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-phase3-"));
  setAppDataRoot(root);
});
afterEach(() => {
  setAppDataRoot(null);
  rmSync(root, { recursive: true, force: true });
});

const signature: Detection = {
  path: "/tmp/eicar", name: "EICAR", sha256: "a".repeat(64),
  rule: "signature:275a021bbfb6", severity: "malicious", detail: "exact match",
  source: "signature",
};
const heuristic: Detection = {
  path: "/tmp/setup.exe", name: "setup.exe", sha256: "b".repeat(64),
  rule: "pe-packer-section", severity: "suspicious", detail: "packed section",
  source: "heuristic",
};

describe("signature update verification", () => {
  it("computes a stable digest and rejects malformed updates", () => {
    const valid = verifySignatureSet([{
      sha256: "c".repeat(64), name: "Test", severity: "malicious", description: "d", source: "test",
    } as never]);
    expect(valid.ok).toBe(true);
    expect(valid.digest).toMatch(/^[a-f0-9]{64}$/);
    expect(verifySignatureSet([{ ...valid, sha256: "bad" } as never]).ok).toBe(false);
    const db = getSignatureDatabase();
    expect(db.digest).toMatch(/^[a-f0-9]{64}$/);
    expect(() => setSignatures([{ sha256: "invalid" } as never])).toThrow(/rejected/i);
  });
});

describe("false-positive suppression", () => {
  it("suppresses heuristics but never exact signature matches", () => {
    expect(applySuppressions([signature, heuristic]).length).toBe(2);
    expect(addSuppression("PE-PACKER-SECTION", "legitimate installer").ok).toBe(true);
    expect(listSuppressions().length).toBe(1);
    const after = applySuppressions([signature, heuristic]);
    expect(after).toEqual([signature]);
    removeSuppression(listSuppressions()[0]!.id);
    expect(applySuppressions([signature, heuristic]).length).toBe(2);
  });

  it("suppresses by file hash", () => {
    addSuppression("b".repeat(64), "known good file");
    expect(applySuppressions([heuristic])).toEqual([]);
    expect(applySuppressions([signature])).toEqual([signature]);
  });
});

describe("security report", () => {
  it("explains each finding and its reversibility", () => {
    const report = buildSecurityReport([signature, heuristic], []);
    expect(report.items).toHaveLength(2);
    const sigItem = report.items[0]!;
    expect(sigItem.confidence).toBe("high");
    expect(sigItem.executed).toBe("none");
    expect(sigItem.rule).toContain("signature:");
    expect(sigItem.restoreInstruction).toMatch(/nothing to restore/i);
    expect(report.limitations.length).toBeGreaterThan(0);
  });

  it("marks a quarantined file as executed and gives a restore path", () => {
    const report = buildSecurityReport([signature], [{
      id: "q1", originalName: "eicar", originalPath: "/tmp/eicar", size: 1,
      sha256: "a".repeat(64), quarantinedAt: new Date().toISOString(), reason: "signature",
    }]);
    expect(report.items[0]!.executed).toBe("quarantined");
    expect(report.items[0]!.restoreInstruction).toContain("q1");
  });
});

describe("scanner state safeguards", () => {
  it("reports the rules version and refuses to cancel an idle scan", () => {
    expect(getOurEngineStats().rulesVersion).toBeGreaterThan(0);
    expect(cancelOurScan().ok).toBe(false);
  });
});

describe("explicit termination guard", () => {
  it("refuses termination without confirmation", async () => {
    const result = await terminateFlaggedProcess(4321, false);
    expect(result.ok).toBe(false);
    expect(result.message).toMatch(/explicit user confirmation/i);
  });
});
