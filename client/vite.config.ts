import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

/**
 * Renderer build.
 *
 * `base: "./"` is essential, not cosmetic: the packaged app is loaded over
 * `file://`, where absolute `/assets/...` paths resolve to the filesystem root
 * and the window comes up blank.
 *
 * The build lands inside the Electron package so main and renderer ship as one
 * unit and the preload path (`__dirname/../preload/index.cjs`) resolves
 * correctly inside the asar.
 */
export default defineConfig(({ mode }) => ({
  plugins: [react()],
  base: "./",
  build: {
    outDir: "../electron/dist/renderer",
    emptyOutDir: true,
    // Electron ships its own Chromium; a modern target avoids bloating the
    // bundle with transforms for browsers this app will never run on.
    target: "chrome128",

    // No source map in a production build. The renderer bundle is already
    // minified by default, but `sourcemap: true` writes a ~2 MB `.map` beside
    // it containing `sourcesContent` - a complete copy of every screen and
    // component in the original TSX. Development builds keep it.
    sourcemap: mode !== "production",
  },
  server: {
    port: 5173,
    strictPort: true,
  },
}));