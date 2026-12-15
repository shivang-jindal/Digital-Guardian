/**
 * Protection service: filter-list ownership, page scanning, system filtering.
 *
 * The renderer never holds a filter set, never parses HTML, and never touches
 * the hosts file. It asks for a scan and gets a report back. That keeps the
 * filtering rules in one place and means a compromised renderer cannot rewrite
 * the system hosts file - it can only ask for the operation the main process
 * already validates.
 */

import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CleanedPage } from "@nalorel/shared";
import { FilterSet } from "./filterList.js";
import { buildSeedFilters } from "./seedList.js";
import { analyzePage, hostnamesForSystemBlock, stripBlocked } from "./engine.js";
import { appDataRoot } from "../paths.js";
import { logger } from "../logger.js";

/**
 * The active filter set.
 *
 * Seed plus any user-imported lists. Cached because parsing a large EasyList on
 * every scan would be visibly slow; invalidated whenever a list is added.
 */
let active: FilterSet | null = null;

function set(): FilterSet {
  if (active) return active;
  active = buildSeedFilters();
  return active;
}

/**
 * Merge a user-supplied list into the active set.
 *
 * Rejects oversized input: this is a local file the user chose, but a 200 MB
 * "filter list" would exhaust memory and take the app down with it.
 */
export async function addFilterList(text: string, label: string): Promise<{ rules: number; skipped: number }> {
  const MAX_BYTES = 12 * 1024 * 1024;
  if (text.length > MAX_BYTES) {
    throw new Error(
      `That filter list is too large (${(text.length / 1024 / 1024).toFixed(1)} MB). ` +
        "The limit is 12 MB, which is comfortably above every published list.",
    );
  }

  const parsed = FilterSet.parse(text);
  const merged = new FilterSet([...set().all(), ...parsed.all()], {
    compiled: set().stats.compiled + parsed.stats.compiled,
    comments: parsed.stats.comments,
    unsupported: parsed.stats.unsupported,
    exceptions: parsed.stats.exceptions,
  });

  active = merged;
  logger.info("filter list added", { label, rules: parsed.stats.compiled });

  return { rules: parsed.stats.compiled, skipped: parsed.stats.unsupported };
}

export function analyseHtml(html: string, pageUrl: string): CleanedPage {
  const filters = set();
  const report = analyzePage(html, pageUrl, filters);
  const cleaned = stripBlocked(html, report);

  return {
    report,
    html: cleaned,
    // Derived from the CLEANED document, so text belonging to a blocked element
    // cannot leak into what the user reads.
    text: htmlToText(cleaned),
  };
}

/**
 * Minimal HTML to text.
 *
 * Duplicated rather than imported from secureFetch so this service has no
 * dependency on the fetch path - importing it would drag the network stack and
 * its settings into the protection module.
 */
function htmlToText(html: string, maxChars = 200_000): string {
  let text = html.slice(0, maxChars * 3);
  text = text.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ");
  text = text.replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ");
  text = text.replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, " ");
  text = text.replace(/<!--[\s\S]*?-->/g, " ");
  text = text.replace(/<\/(p|div|br|li|tr|h[1-6]|section|article)>/gi, "\n");
  text = text.replace(/<[^>]+>/g, " ");
  text = text
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#(\d+);/g, (_m, d: string) => String.fromCharCode(Number(d)))
    .replace(/&[a-z]+;/gi, " ");
  return text.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim().slice(0, maxChars);
}

/** Hostnames a system-wide filter would block, plus what it cannot express. */
export function systemHostnames(): { hosts: string[]; unrepresentable: number } {
  return hostnamesForSystemBlock(set());
}

/** Reset the cached set. Used by tests and by Settings after an edit. */
export function resetFilters(): void {
  active = null;
}

export { readFile, join, appDataRoot };