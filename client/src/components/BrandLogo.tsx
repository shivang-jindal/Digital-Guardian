/**
 * The supplied knot mark, rendered inline so it can be used without an asset
 * request. The six bands are drawn directly rather than via <use> so multiple
 * instances on one page cannot collide on a shared element id.
 */
export function BrandLogo({ size = 36 }: { size?: number }) {
  return (
    <svg
      viewBox="0 0 64 64"
      width={size}
      height={size}
      role="img"
      aria-label="Digital Guardian"
      aria-hidden="true"
    >
      <path
        d="M32 2 L59 17 V47 L32 62 L5 47 V17 Z"
        fill="#000000"
        stroke="#22C55E"
        strokeWidth={2}
      />
      {[0, 60, 120, 180, 240, 300].map((degrees) => (
        <path
          key={degrees}
          d="M32 8 L43 15 L35 29 L24 22 Z"
          fill="#22C55E"
          transform={`rotate(${degrees} 32 32)`}
        />
      ))}
      <circle cx={32} cy={32} r={4.5} fill="#000000" />
    </svg>
  );
}
