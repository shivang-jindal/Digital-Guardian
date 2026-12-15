/**
 * Rasteriser for the NexHigh Accounts mark supplied as SVG.
 *
 * The source art is a 64x64 viewBox: a black hexagonal field with a green
 * stroke, six 60-degree rotations of one green band, and a black central core.
 * Rendering it in code keeps the icons reproducible and reviewable without an
 * image pipeline. Supersampled edges stay legible down to 16px.
 */

const HEXAGON = [[32, 2], [59, 17], [59, 47], [32, 62], [5, 47], [5, 17]];
const BAND = [[32, 8], [43, 15], [35, 29], [24, 22]];
const GREEN = [0x22, 0xc5, 0x5e];
const BLACK = [0x00, 0x00, 0x00];
const CORE_RADIUS = 4.5;

function rotate([x, y], degrees) {
  const rad = (degrees * Math.PI) / 180;
  const cos = Math.cos(rad);
  const sin = Math.sin(rad);
  const dx = x - 32;
  const dy = y - 32;
  return [32 + dx * cos - dy * sin, 32 + dx * sin + dy * cos];
}

const BANDS = [0, 60, 120, 180, 240, 300].map((deg) => BAND.map((p) => rotate(p, deg)));

function inPolygon(x, y, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

function distanceToSegment(px, py, ax, ay, bx, by) {
  const dx = bx - ax;
  const dy = by - ay;
  const lengthSquared = dx * dx + dy * dy;
  if (lengthSquared === 0) return Math.hypot(px - ax, py - ay);
  let t = ((px - ax) * dx + (py - ay) * dy) / lengthSquared;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

/** Returns an RGBA Buffer of size x size for the supplied mark. */
export function renderLogo(size) {
  const out = Buffer.alloc(size * size * 4);
  const ss = size <= 64 ? 4 : 2;
  const step = 64 / (size * ss);

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let covered = 0;
      let r = 0;
      let g = 0;
      let b = 0;

      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const px = (x * ss + sx + 0.5) * step;
          const py = (y * ss + sy + 0.5) * step;

          let color = null;
          if (inPolygon(px, py, HEXAGON)) color = BLACK;

          // Green 2-unit stroke centred on each hexagon edge.
          for (let i = 0; i < HEXAGON.length; i++) {
            const [ax, ay] = HEXAGON[i];
            const [bx, by] = HEXAGON[(i + 1) % HEXAGON.length];
            if (distanceToSegment(px, py, ax, ay, bx, by) <= 1) {
              color = GREEN;
              break;
            }
          }

          for (const band of BANDS) {
            if (inPolygon(px, py, band)) {
              color = GREEN;
              break;
            }
          }

          if (Math.hypot(px - 32, py - 32) <= CORE_RADIUS) color = BLACK;

          if (color) {
            covered++;
            r += color[0];
            g += color[1];
            b += color[2];
          }
        }
      }

      const i = (y * size + x) * 4;
      if (covered === 0) continue;
      out[i] = Math.round(r / covered);
      out[i + 1] = Math.round(g / covered);
      out[i + 2] = Math.round(b / covered);
      out[i + 3] = Math.round((covered / (ss * ss)) * 255);
    }
  }
  return out;
}
