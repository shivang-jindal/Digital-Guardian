/**
 * The background protection monitor.
 *
 * It is started fire-and-forget from the application entry point, so anything
 * it lets escape becomes an unhandled rejection rather than a visible error.
 * The engine probe is an OS call and can fail; that must leave the monitor
 * stopped, not crash the process's promise chain.
 */

import { describe, expect, it, vi } from "vitest";

vi.mock("../src/main/scan/engine.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/main/scan/engine.js")>();
  return {
    ...actual,
    engineStatus: vi.fn(async () => {
      throw new Error("engine probe failed");
    }),
  };
});

import { startProtectionMonitor } from "../src/main/scan/antivirus.js";

describe("protection monitor", () => {
  it("survives a failed engine probe instead of rejecting into the void", async () => {
    await expect(startProtectionMonitor()).resolves.toBeUndefined();
  });
});
