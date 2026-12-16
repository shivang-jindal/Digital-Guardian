import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/**
 * Inject a strict Content-Security-Policy into PRODUCTION html only.
 *
 * In development Vite serves inline scripts for React refresh, which a strict
 * policy would block, so the meta tag is added at build time and never reaches
 * the dev server.
 *
 * `connect-src` is limited to the account sign-in endpoints the renderer's SDK
 * uses; everything else the app needs runs in the main process. `object-src`,
 * `base-uri` and `form-action` are closed because nothing here needs plugins,
 * a <base> tag, or form submission.
 */
function cspPlugin(): Plugin {
  const csp = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: https:",
    "font-src 'self'",
    "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://firebaseinstallations.googleapis.com",
    "media-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-src 'none'",
  ].join("; ");

  return {
    name: "dg-csp",
    apply: "build",
    transformIndexHtml(html) {
      return html.replace(
        "<head>",
        `<head>\n    <meta http-equiv="Content-Security-Policy" content="${csp}" />`,
      );
    },
  };
}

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
  plugins: [react(), cspPlugin()],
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