import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

/**
 * `node:sqlite` is a Node builtin, but Vite statically resolves import
 * specifiers and does not recognise it - it strips the `node:` prefix and looks
 * for an npm package called "sqlite", which fails before a single test runs.
 *
 * Production code imports the builtin directly and Electron's runtime resolves
 * it normally. Only the test runner needs the detour, so the alias lives here
 * and nowhere else.
 */
export default defineConfig({
  resolve: {
    alias: {
      "node:sqlite": fileURLToPath(new URL("./tests/sqlite-shim.mjs", import.meta.url)),
    },
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.ts"],
    // Stubs out the `electron` runtime for modules that import it at load time.
    setupFiles: ["tests/setup.ts"],
    testTimeout: 30_000,
    hookTimeout: 30_000,
    // node:sqlite is a per-process resource and the database tests share one
    // in-memory instance, so files must not run concurrently.
    pool: "forks",
    fileParallelism: false,
  },
});