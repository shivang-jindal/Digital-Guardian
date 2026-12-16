/**
 * Interval choices for scheduled scans.
 *
 * Two pages edit the same saved setting (Scan and Antivirus). Keeping the list
 * here means they cannot drift apart, and a value already stored by an older
 * build is still displayed instead of silently showing an empty select.
 */

export const SCAN_INTERVAL_HOURS: readonly number[] = [1, 6, 12, 24, 72, 168];

export function scanIntervalLabel(hours: number): string {
  if (hours === 168) return "Every week";
  if (hours === 72) return "Every 3 days";
  return `Every ${hours} hour${hours === 1 ? "" : "s"}`;
}

/** The offered intervals plus whatever is currently saved. */
export function scanIntervalChoices(current: number): number[] {
  return [...new Set([...SCAN_INTERVAL_HOURS, current])].sort((a, b) => a - b);
}
