import { builtinModules } from "node:module";
import { defineConfig } from "vite";

/**
 * Main-process bundle.
 *
 * Emitted as CommonJS on purpose. Electron's ESM entry support works, but CJS
 * is what electron-builder, the preload bridge and `sandbox: true` preload
 * scripts are all tested against, so CJS is the combination with the fewest
 * platform-specific surprises. `main` in package.json points at this file.
 */
export default defineConfig(({ mode }) => ({
  build: {
    outDir: "dist/main",
    emptyOutDir: true,

    /*
     * Production output is minified and carries NO source map, in that order of
     * importance.
     *
     * A source map is not a debugging convenience here - `build.sourcemap`
     * defaults to embedding `sourcesContent`, which is a byte-for-byte copy of
     * the original TypeScript. On 25 October 2026 the main bundle's map was
     * 958 KB against a 428 KB bundle and held 661,877 characters of original
     * source, file-header comments included. Excluding `*.map` from the
     * package (electron-builder.yml) only helps if that exclusion is never
     * edited; generating them at all means the source exists on disk next to
     * every build.
     *
     * So: maps exist only for `--mode development`, which `npm run dev` uses.
     * `vite build` alone is production and emits none. Minification then
     * removes the documentation comments that make the shipped bundle
     * readable as design documentation - they stay in the repository, where
     * they belong.
     */
    minify: mode !== "development",
    sourcemap: mode !== "production",

    target: "node20",
    lib: {
      entry: "src/main/index.ts",
      formats: ["cjs"],
      fileName: () => "index.cjs",
    },
    rollupOptions: {
      // Electron and Node built-ins are provided by the runtime. Everything
      // else, including @dg/shared, is bundled so the packaged app has no
      // module-resolution dependency on the source tree.
      external: [
        "electron",
        ...builtinModules,
        ...builtinModules.map((m) => `node:${m}`),
      ],
    },
  },
}));