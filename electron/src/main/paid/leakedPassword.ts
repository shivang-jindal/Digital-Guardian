/**
 * Leaked password check using Have I Been Pwned (HIBP) k-Anonymity API.
 *
 * The password is never sent anywhere. Only the first 5 hex characters of its
 * SHA-1 hash are uploaded to HIBP, which returns all breach hashes sharing
 * that prefix. The match happens locally, so HIBP never learns the password.
 *
 * DESIGN NOTES
 *
 * This runs in the main process behind an IPC channel, so the password does
 * cross the renderer/main boundary. That is unavoidable for a network call -
 * the renderer cannot fetch HIBP directly (it has no network access in the
 * sandbox) and the alternative of shipping a breach corpus would be a
 * multi-gigabyte binary. The trade-off is stated on the UI page: the password
 * is held in main-process memory only for the duration of the check and is
 * never logged, stored or returned.
 *
 * HIBP requires a User-Agent header. The app identifies itself honestly.
 */

import { createHash } from "node:crypto";
import { logger } from "../logger.js";

const HIBP_BASE = "https://api.pwnedpasswords.com/range/";

/** First 5 hex chars of a SHA-1 hash, uppercase as HIBP expects. */
export function hashPrefix(password: string): string {
  const sha1 = createHash("sha1").update(password).digest("hex").toUpperCase();
  return sha1.slice(0, 5);
}

/** Remaining 35 hex chars of the hash, for local comparison. */
function hashSuffix(password: string): string {
  const sha1 = createHash("sha1").update(password).digest("hex").toUpperCase();
  return sha1.slice(5);
}

interface PwnedLine {
  hash: string;
  count: number;
}

async function fetchRange(prefix: string): Promise<PwnedLine[]> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);

  try {
    const response = await fetch(`${HIBP_BASE}${prefix}`, {
      signal: controller.signal,
      headers: {
        "User-Agent": "Digital Guardian (https://github.com/digitalguardian)",
      },
    });

    if (!response.ok) {
      if (response.status === 429) {
        throw new Error("Have I Been Pwned is rate-limiting. Try again shortly.");
      }
      throw new Error(`Breach check failed (HTTP ${response.status}).`);
    }

    const text = await response.text();
    return text
      .split("\n")
      .filter((line) => line.trim().length > 0)
      .map((line) => {
        const [hash = "", count = "0"] = line.split(":");
        return { hash: hash.trim(), count: Number(count) || 0 };
      });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Check a password against HIBP. Returns whether it appears in any breach,
 * how many breaches, and example breach names (HIBP's k-Anonymity API returns
 * counts, not names - breach names require a second call per hash which we
 * deliberately avoid to keep this a single round trip).
 */
export async function checkLeakedPassword(password: string): Promise<{
  prefix: string;
  found: boolean;
  count: number;
  breaches: string[];
  checkedAt: string;
  limitations: string[];
}> {
  const prefix = hashPrefix(password);
  const suffix = hashSuffix(password);

  let lines: PwnedLine[];
  try {
    lines = await fetchRange(prefix);
  } catch (err) {
    logger.error("leaked password check failed", { error: err instanceof Error ? err.message : String(err) });
    throw new Error(
      err instanceof Error
        ? err.message
        : "Could not check whether this password has appeared in a breach.",
    );
  }

  const match = lines.find((line) => line.hash === suffix);
  const found = Boolean(match);
  const count = match ? match.count : 0;

  return {
    prefix,
    found,
    count,
    // HIBP range API returns hash suffixes and counts, not breach names. We
    // report the count and note that names are not available without a second
    // call, which we avoid for privacy.
    breaches: [],
    checkedAt: new Date().toISOString(),
    limitations: [
      "This check tells you whether a password appears in a known breach corpus - not whether your specific account was breached.",
      "Have I Been Pwned receives the first 5 characters of a SHA-1 hash, not the password. It cannot learn your password from this request.",
      "Breach names are not returned by the k-Anonymity endpoint, so this check reports a count rather than a list of sites.",
      "A clear result means the password is not in HIBP's corpus - it does not mean the password has never been breached anywhere.",
    ],
  };
}
