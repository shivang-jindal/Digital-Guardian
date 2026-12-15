/**
 * The build must not ship source.
 *
 * This suite exists because the failure it prevents is silent. Re-adding
 * `sourcemap: true`, or dropping the `*.map` exclusion from electron-builder,
 * compiles and passes every other test in this repository - the application
 * starts, all 450-odd assertions pass, and the full original TypeScript is
 * quietly sitting in the package. Nothing else would ever notice.
 *
 * On 25 October 2026 that was the actual state: `minify: false` on main and
 * preload, `sourcemap: true` on all three bundles, and 661,877 characters of
 * original source embedded in `sourcesContent` next to every build.
 *
 * So these assertions are about the shipped artifact rather than about
 * behaviour, and they deliberately cover both halves: production must be
 * closed, and development must stay open. A guard that only checked
 * "sourcemaps off" would be satisfied by deleting debugging from the project
 * outright, which is not the goal.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import mainViteConfig from "../vite.main.config.js";
import preloadViteConfig from "../vite.preload.config.js";

type BuildSettings = {
  build?: { sourcemap?: unknown; minify?: unknown };
};

/**
 * The vite configs export `defineConfig(fn)`, which is an identity function -
 * so the default export is the function itself and can be evaluated directly.
 * Typed loosely on purpose: `ConfigEnv` gains fields between Vite versions and
 * these configs only ever read `mode`.
 */
type ConfigFn = (env: { command: string; mode: string }) => BuildSettings;

function buildSettings(config: unknown, mode: string): BuildSettings {
  return (config as ConfigFn)({ command: "build", mode });
}

/** Read a file from the electron workspace root. */
function fromElectron(...parts: string[]): string {
  return readFileSync(join(__dirname, "..", ...parts), "utf8");
}

/** Read a file from the repository root. */
function fromRepoRoot(...parts: string[]): string {
  return readFileSync(join(__dirname, "..", "..", ...parts), "utf8");
}

describe("production output carries no source", () => {
  it("minifies the main bundle and emits no source map", () => {
    const build = buildSettings(mainViteConfig, "production").build;

    expect(build?.sourcemap).toBe(false);
    expect(build?.minify).toBe(true);
  });

  it("minifies the preload bundle and emits no source map", () => {
    const build = buildSettings(preloadViteConfig, "production").build;

    expect(build?.sourcemap).toBe(false);
    expect(build?.minify).toBe(true);
  });

  it("emits no renderer source map in production", () => {
    const source = fromRepoRoot("client", "vite.config.ts");

    expect(source).toContain("sourcemap: mode !== \"production\"");
    // An explicit `sourcemap: true` in CODE anywhere in this file is the
    // regression. Anchored to a code line so the comment above, which
    // deliberately quotes the bad setting, does not trip it.
    expect(source).not.toMatch(/^\s*sourcemap:\s*true/m);
  });
});

describe("development stays debuggable", () => {
  it("keeps source maps and unminified output under --mode development", () => {
    const main = buildSettings(mainViteConfig, "development").build;
    const preload = buildSettings(preloadViteConfig, "development").build;

    expect(main?.sourcemap).toBe(true);
    expect(main?.minify).toBe(false);
    expect(preload?.sourcemap).toBe(true);
    expect(preload?.minify).toBe(false);
  });
});

describe("the package cannot contain a map file", () => {
  it("excludes every *.map from the packaged files", () => {
    const config = fromElectron("electron-builder.yml");

    expect(config).toContain('"!**/*.map"');
  });

  it("wires the fuse-hardening hook", () => {
    const config = fromElectron("electron-builder.yml");

    expect(config).toContain("afterPack: scripts/afterPack.cjs");
  });
});

describe("the shipped binary cannot be turned into a tool for reading its own code", () => {
  const hook = fromElectron("scripts", "afterPack.cjs");

  it("disables RunAsNode, NODE_OPTIONS injection and the inspect switch", () => {
    expect(hook).toContain("[FuseV1Options.RunAsNode]: false");
    expect(hook).toContain("[FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false");
    expect(hook).toContain("[FuseV1Options.EnableNodeCliInspectArguments]: false");
  });

  it("enables asar integrity validation", () => {
    expect(hook).toContain("[FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true");
  });

  it("fails the pack rather than silently leaving a new fuse unset", () => {
    // Without this, an Electron upgrade that adds a fuse ships it at whatever
    // the default happens to be, which is how a hardening list quietly rots.
    expect(hook).toContain("strictlyRequireAllFuses: true");
  });

  it("keeps file:// privileges, which the packaged renderer depends on", () => {
    expect(hook).toContain("[FuseV1Options.GrantFileProtocolExtraPrivileges]: true");
  });

  it("does not open DevTools in a packaged build", () => {
    const windowSource = fromElectron("src", "main", "window.ts");

    expect(windowSource).toContain("devTools: !app.isPackaged");
  });
});
