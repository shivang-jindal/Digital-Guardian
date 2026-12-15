import { defineConfig } from "vite";

/**
 * Preload bundle.
 *
 * MUST be CommonJS: a sandboxed preload script is loaded by Electron's
 * sandboxed runtime, which does not support ES modules. `sandbox: true` is not
 * negotiable - it is what stops a compromised renderer from reaching Node.
 */
export default defineConfig(({ mode }) => ({
  build: {
    outDir: "dist/preload",
    emptyOutDir: true,

    // Production: minified, no source map. See vite.main.config.ts for the
    // full reasoning - a map with `sourcesContent` is a copy of the original
    // source, and this preload is small enough that the shipped file was
    // previously readable line for line. `--mode development` keeps both.
    minify: mode !== "development",
    sourcemap: mode !== "production",

    target: "node20",
    lib: {
      entry: "src/preload/index.ts",
      formats: ["cjs"],
      fileName: () => "index.cjs",
    },
    rollupOptions: {
      external: ["electron"],
    },
  },
}));