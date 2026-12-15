#!/usr/bin/env node
/**
 * Icon generator.
 *
 * Produces the application mark at several sizes and packs them into a Windows
 * .ico plus PNGs for macOS and Linux.
 *
 * Written as code rather than committed as a binary blob so the asset is
 * reviewable and diffable, and so a fresh clone is never missing an icon.
 *
 * Usage:
 *   node scripts/make-icons.mjs                  default: NexHigh knot mark
 *   node scripts/make-icons.mjs --variant shield    legacy teal shield
 *   node scripts/make-icons.mjs --variant wordmark  DG letters
 *
 * The `wordmark` variant drops the shield entirely and renders the letters DG in
 * a rounded tile. It exists because a mark that has to survive being shrunk to
 * 16 pixels in a taskbar is not always the right mark for a product; this is
 * the alternative without needing a separate asset pipeline.
 */

import { deflateSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { renderLogo } from "./logo-raster.mjs";

const OUT_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "electron", "build");

const variant = process.argv.includes("--variant")
  ? process.argv[process.argv.indexOf("--variant") + 1]
  : "nexhigh";

// --- PNG encoding ------------------------------------------------------------

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body), 0);
  return Buffer.concat([length, body, crc]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const raw = Buffer.alloc(height * (width * 4 + 1));
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (width * 4 + 1);
    raw[rowStart] = 0; // filter: None
    rgba.copy(raw, rowStart + 1, y * width * 4, (y + 1) * width * 4);
  }

  return Buffer.concat([signature, chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw, { level: 9 })), chunk("IEND", Buffer.alloc(0))]);
}

// --- 5x7 bitmap font, enough for the two letters -----------------------------

/**
 * Minimal glyphs for D and G. A full font would be a large table for two
 * characters; this is small, legible at 16px, and obvious in review.
 */
const GLYPHS = {
  D: ["11110", "10001", "10001", "10001", "10001", "10001", "11110"],
  G: ["01111", "10000", "10000", "10111", "10001", "10001", "01111"],
};

// --- Variants ----------------------------------------------------------------

/** Coverage 0..1 of the mark at a point in -1..1 space. */
function coverage(nx, ny) {
  if (variant === "wordmark") {
    // Rounded square tile.
    const r = 0.34;
    const dx = Math.max(Math.abs(nx) - (0.86 - r), 0);
    const dy = Math.max(Math.abs(ny) - (0.86 - r), 0);
    const dist = Math.hypot(dx, dy) - r;
    return Math.max(0, Math.min(1, 0.5 - dist * 40));
  }

  // Default: a shield with a rounded top tapering to a point.
  const top = -0.78;
  const shoulder = 0.05;
  const tip = 0.86;
  const halfWidth = 0.62;
  const cornerRadius = 0.22;

  if (ny < top || ny > tip) return 0;

  const taper = ny <= shoulder ? 1 : 1 - (ny - shoulder) / (tip - shoulder);
  const hw = halfWidth * taper;

  if (ny < top + cornerRadius) {
    const cy = top + cornerRadius;
    const dx = Math.abs(nx) - (halfWidth - cornerRadius);
    const dy = ny - cy;
    if (dx > 0 && dy < 0 && Math.hypot(dx, dy) > cornerRadius) return 0;
  }
  if (Math.abs(nx) > hw) return 0;

  const edge = hw - Math.abs(nx);
  return Math.max(0, Math.min(1, edge * 90 + 0.5));
}

/**
 * Precompute the pixels the lettering occupies.
 *
 * The wordmark is drawn on an integer pixel grid rather than as vector strokes,
 * so the letters stay crisp at 16px instead of turning to mush. The grid is
 * chosen so that the two glyphs plus a gap fill an integer number of cells,
 * centred exactly - which is what keeps the letters symmetric.
 */
function glyphGrid(size) {
  const cells = new Set();
  if (variant !== "wordmark") return cells;

  // 2 letters x 5 columns + 2 columns of gap = 12 columns, 7 rows.
  const cols = 12;
  const rows = 7;
  // Largest whole-cell size that still fits, leaving a margin.
  const cell = Math.max(1, Math.floor((size * 0.66) / cols));

  const originX = Math.floor((size - cols * cell) / 2);
  const originY = Math.floor((size - rows * cell) / 2);

  const letters = [
    { glyph: GLYPHS.D, offset: 0 },
    { glyph: GLYPHS.G, offset: 7 }, // 5 columns + 2 of gap
  ];

  for (const { glyph, offset } of letters) {
    for (let row = 0; row < rows; row += 1) {
      for (let col = 0; col < 5; col += 1) {
        if (glyph[row][col] !== "1") continue;
        for (let dy = 0; dy < cell; dy += 1) {
          for (let dx = 0; dx < cell; dx += 1) {
            cells.add(`${originX + (offset + col) * cell + dx},${originY + row * cell + dy}`);
          }
        }
      }
    }
  }

  return cells;
}

function render(size) {
  if (variant === "nexhigh") return renderLogo(size);

  const rgba = Buffer.alloc(size * size * 4);
  const scale = 1 / size;
  const isWordmark = variant === "wordmark";
  const cells = glyphGrid(size);

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const nx = (x + 0.5) * scale * 2 - 1;
      const ny = (y + 0.5) * scale * 2 - 1;

      const alpha = coverage(nx, ny);
      const i = (y * size + x) * 4;

      if (alpha <= 0) {
        rgba[i] = rgba[i + 1] = rgba[i + 2] = rgba[i + 3] = 0;
        continue;
      }

      let r = 0x25;
      let g = 0x7b;
      let b = 0x87;

      if (isWordmark && cells.has(`${x},${y}`)) {
        // Lettering is knocked out to near-white so it stays legible.
        r = 0xf8;
        g = 0xfa;
        b = 0xfc;
      } else if (!isWordmark && Math.abs(nx) < 0.46 && ny > -0.6 && ny < 0.6) {
        // Inner highlight band on the shield.
        r = 0x72;
        g = 0xb4;
        b = 0xbd;
      }

      rgba[i] = r;
      rgba[i + 1] = g;
      rgba[i + 2] = b;
      rgba[i + 3] = Math.round(alpha * 255);
    }
  }

  return rgba;
}

// --- ICO container -----------------------------------------------------------

function buildIco(entries) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(entries.length, 4);

  const directory = Buffer.alloc(16 * entries.length);
  let offset = header.length + directory.length;

  entries.forEach((entry, index) => {
    const base = index * 16;
    directory[base] = entry.size >= 256 ? 0 : entry.size; // 0 means 256
    directory[base + 1] = entry.size >= 256 ? 0 : entry.size;
    directory[base + 2] = 0;
    directory[base + 3] = 0;
    directory.writeUInt16LE(1, base + 4);
    directory.writeUInt16LE(32, base + 6);
    directory.writeUInt32LE(entry.data.length, base + 8);
    directory.writeUInt32LE(offset, base + 12);
    offset += entry.data.length;
  });

  return Buffer.concat([header, directory, ...entries.map((e) => e.data)]);
}

// --- Emit --------------------------------------------------------------------

const ICO_SIZES = [16, 24, 32, 48, 64, 128, 256];

mkdirSync(join(OUT_DIR, "icons"), { recursive: true });

writeFileSync(
  join(OUT_DIR, "icon.ico"),
  buildIco(ICO_SIZES.map((size) => ({ size, data: encodePng(size, size, render(size)) }))),
);

for (const size of [256, 512, 1024]) {
  writeFileSync(join(OUT_DIR, "icons", `${size}x${size}.png`), encodePng(size, size, render(size)));
}

writeFileSync(
  join(OUT_DIR, "icons", "README.txt"),
  "Generated by scripts/make-icons.mjs - do not edit by hand.\r\n" +
    `Variant: ${variant}\r\n` +
    "Regenerate with: node scripts/make-icons.mjs [--variant nexhigh|shield|wordmark]\r\n\r\n" +
    "For macOS, build an .icns from the PNGs:\r\n" +
    "  mkdir icon.iconset\r\n" +
    "  for n in 16 32 128 256 512; do\r\n" +
    "    sips -z $n $n ${n}x${n}.png --out icon.iconset/icon_${n}x${n}.png\r\n" +
    "  done\r\n" +
    "  iconutil -c icns icon.iconset\r\n",
);

console.log(`Wrote ${variant} icon.ico (${ICO_SIZES.join(", ")}) and PNGs to ${OUT_DIR}`);