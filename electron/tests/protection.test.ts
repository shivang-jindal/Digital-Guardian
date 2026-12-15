/**
 * Protection engine tests.
 *
 * The false-positive cases matter more than the true-positive ones here. A
 * blocker that removes one ad is a feature. A blocker that breaks a bank
 * login teaches the user to turn it off, and then it protects nothing - while
 * still appearing to be switched on, which is worse.
 */

import { describe, expect, it } from "vitest";
import { FilterSet, matchUrl, parseFilterList, sameSite } from "../src/main/protection/filterList.js";
import { buildSeedFilters, NEVER_BLOCK, seedHostnames } from "../src/main/protection/seedList.js";
import { analyzePage, hostnamesForSystemBlock, stripBlocked } from "../src/main/protection/engine.js";

const PAGE = "https://news.example.com/article";

describe("filter list parsing", () => {
  it("parses the header, comments and body", () => {
    const { filters, stats } = parseFilterList(
      ["[Adblock Plus 2.0]", "! a comment", "||ads.example^", "/banner/*"].join("\n"),
    );

    expect(filters).toHaveLength(2);
    expect(stats.comments).toBe(1);
    expect(stats.compiled).toBe(2);
  });

  it("reads a domain anchor as a host suffix", () => {
    const { filters } = parseFilterList("||tracker.example^$third-party");
    expect(filters[0]?.hostSuffix).toBe("tracker.example");
    expect(filters[0]?.thirdPartyOnly).toBe(true);
  });

  it("splits a host anchor from its path", () => {
    const { filters } = parseFilterList("||cdn.example^/assets/");
    expect(filters[0]?.hostSuffix).toBe("cdn.example");
    expect(filters[0]?.pathFragment).toBe("/assets/");
  });

  it("treats a bare fragment as path-only", () => {
    const { filters } = parseFilterList("/sponsor-banner/*");
    expect(filters[0]?.hostSuffix).toBe("");
    // The trailing wildcard is stripped, the trailing slash is significant:
    // "/sponsor-banner/" matches a directory, "/sponsor-banner" would also
    // match "/sponsor-banners".
    expect(filters[0]?.pathFragment).toBe("/sponsor-banner/");
  });

  it("marks exceptions", () => {
    const { filters, stats } = parseFilterList("@@||allowed.example^");
    expect(filters[0]?.isException).toBe(true);
    expect(stats.exceptions).toBe(1);
  });

  it("skips cosmetic rules rather than misapplying them", () => {
    // ##rules hide elements. Applying them as network rules would block the
    // wrong things entirely.
    const { filters, stats } = parseFilterList("example.com##.ad-banner");
    expect(filters).toHaveLength(0);
    expect(stats.unsupported).toBe(1);
  });

  it("skips rules using options it does not implement", () => {
    const { filters, stats } = parseFilterList("||x.example^$redirect=noop.js");
    expect(filters).toHaveLength(0);
    expect(stats.unsupported).toBe(1);
  });

  it("survives a huge list without discarding it", () => {
    const lines = Array.from({ length: 5_000 }, (_, i) => `||ads${i}.example^$third-party`);
    const { filters } = parseFilterList(lines.join("\n"));
    expect(filters).toHaveLength(5_000);
  });
});

describe("hostname matching", () => {
  const set = FilterSet.parse(["||example.com^$third-party"].join("\n"));

  it("matches a subdomain through the anchor", () => {
    // The anchor means "this domain and everything under it".
    expect(matchUrl(set, "https://ads.example.com/x.js", "other.test").blocked).toBe(true);
    expect(matchUrl(set, "https://deep.ads.example.com/x.js", "other.test").blocked).toBe(true);
  });

  it("does not match a lookalike domain", () => {
    expect(matchUrl(set, "https://notexample.com/x.js", "other.test").blocked).toBe(false);
    expect(matchUrl(set, "https://example.com.evil.test/x.js", "other.test").blocked).toBe(false);
  });

  it("does not match a bare public-suffix rule", () => {
    const broad = FilterSet.parse(["||com^"].join("\n"));
    expect(matchUrl(broad, "https://example.com/", "other.test").blocked).toBe(false);
  });

  it("respects $third-party", () => {
    expect(matchUrl(set, "https://example.com/x.js", "example.com").blocked).toBe(false);
  });

  it("lets an exception override a blocking rule", () => {
    const withException = FilterSet.parse(["||example.com^$third-party", "@@||safe.example.com^"].join("\n"));
    expect(matchUrl(withException, "https://example.com/a.js", "other.test").blocked).toBe(true);
    expect(matchUrl(withException, "https://safe.example.com/a.js", "other.test").blocked).toBe(false);
  });

  it("respects $domain", () => {
    const scoped = FilterSet.parse(["||widget.example^$domain=news.example.com"].join("\n"));
    expect(matchUrl(scoped, "https://widget.example/x", "news.example.com").blocked).toBe(true);
    expect(matchUrl(scoped, "https://widget.example/x", "other.test").blocked).toBe(false);
  });

  it("only applies a path fragment when the path matches", () => {
    const path = FilterSet.parse(["||cdn.example^/tracker/"].join("\n"));
    expect(matchUrl(path, "https://cdn.example/tracker/a.js", "other.test").blocked).toBe(true);
    expect(matchUrl(path, "https://cdn.example/content/a.js", "other.test").blocked).toBe(false);
  });

  it("does not throw on an unparseable URL", () => {
    expect(matchUrl(set, "not a url", "other.test").blocked).toBe(false);
  });
});

describe("same-site detection", () => {
  it("treats www and apex as the same site", () => {
    expect(sameSite("www.example.com", "example.com")).toBe(true);
    expect(sameSite("example.com", "www.example.com")).toBe(true);
  });

  it("does not treat lookalikes as the same site", () => {
    expect(sameSite("example.com.evil.test", "example.com")).toBe(false);
    expect(sameSite("notexample.com", "example.com")).toBe(false);
  });
});

describe("the built-in list", () => {
  it("blocks well-known trackers on someone else's page", () => {
    const report = analyzePage(
      `<script src="https://www.googletagmanager.com/gtm.js"></script>
       <script src="https://connect.facebook.net/en_US/fbevents.js"></script>`,
      PAGE,
      buildSeedFilters(),
    );

    expect(report.blockedCount).toBe(2);
    expect(report.trackersPresent).toBe(true);
  });

  it("never blocks a CDN, however prominent", () => {
    // The classic over-blocking failure. Breaking the page teaches users to
    // disable the blocker entirely.
    for (const cdn of NEVER_BLOCK) {
      const report = analyzePage(`<script src="https://${cdn}/lib.js"></script>`, PAGE, buildSeedFilters());
      expect(report.blockedCount).toBe(0);
    }
  });

  it("does not block a first-party use of a tracker host", () => {
    // analytics.example.com is the page itself, so blocking it would break the
    // site with no privacy benefit.
    const report = analyzePage(
      `<script src="https://www.google-analytics.com/analytics.js"></script>`,
      "https://www.google-analytics.com/analytics.js",
      buildSeedFilters(),
    );
    expect(report.blockedCount).toBe(0);
  });

  it("leaves the page's own scripts alone", () => {
    const report = analyzePage(`<script src="/assets/app.js"></script>`, PAGE, buildSeedFilters());
    expect(report.blockedCount).toBe(0);
    expect(report.requests[0]?.thirdParty).toBe(false);
  });

  it("handles a page with no third parties at all", () => {
    const report = analyzePage(
      `<script src="/a.js"></script><img src="/logo.png"><link href="/style.css" href="/style.css">`,
      PAGE,
      buildSeedFilters(),
    );
    expect(report.requests).toHaveLength(3);
    expect(report.blockedCount).toBe(0);
    expect(report.thirdParties).toHaveLength(0);
  });

  it("resolves relative URLs against the page", () => {
    const report = analyzePage(`<script src="//cdn.ads.example.com/x.js"></script>`, PAGE, buildSeedFilters());
    expect(report.requests[0]?.host).toBe("cdn.ads.example.com");
  });

  it("ignores inline data URIs", () => {
    const report = analyzePage(`<img src="data:image/gif;base64,R0lGOD">`, PAGE, buildSeedFilters());
    expect(report.requests).toHaveLength(0);
  });

  it("does not crash on an unparseable page URL", () => {
    const report = analyzePage(`<script src="https://x.example/a.js"></script>`, "nonsense", buildSeedFilters());
    expect(report.requests).toHaveLength(0);
    expect(report.blockedCount).toBe(0);
  });
});

describe("stripping", () => {
  const html = `<html><body>
      <h1>The actual article</h1>
      <script src="https://www.googletagmanager.com/gtm.js"></script>
      <img src="https://doubleclick.net/ad.gif">
      <script src="/assets/app.js"></script>
    </body></html>`;

  it("removes blocked subresources", () => {
    const filters = buildSeedFilters();
    const report = analyzePage(html, PAGE, filters);
    const stripped = stripBlocked(html, report);

    expect(stripped).not.toContain("googletagmanager");
    expect(stripped).not.toContain("doubleclick");
  });

  it("keeps the page's own content and scripts", () => {
    const filters = buildSeedFilters();
    const report = analyzePage(html, PAGE, filters);
    const stripped = stripBlocked(html, report);

    // Removing the article text would be a catastrophic false positive.
    expect(stripped).toContain("The actual article");
    expect(stripped).toContain("/assets/app.js");
  });

  it("says what it removed rather than deleting silently", () => {
    const filters = buildSeedFilters();
    const report = analyzePage(html, PAGE, filters);
    const stripped = stripBlocked(html, report);

    expect(stripped).toContain("nalorel: blocked");
  });

  it("returns the input unchanged when nothing was blocked", () => {
    const clean = `<html><body><p>Nothing here</p></body></html>`;
    const report = analyzePage(clean, PAGE, buildSeedFilters());
    expect(stripBlocked(clean, report)).toBe(clean);
  });
});

describe("honest reporting", () => {
  it("always states that gaps are not hidden", () => {
    // The single most misleading thing a blocker can do is remove an ad and
    // leave a clean-looking hole while implying the page is untouched.
    const report = analyzePage(`<img src="https://doubleclick.net/a.gif">`, PAGE, buildSeedFilters());
    expect(report.limitations.join(" ")).toMatch(/space they occupied is not hidden/i);
  });

  it("reports trackers that were not blocked", () => {
    const report = analyzePage(
      `<script src="https://www.googletagmanager.com/gtm.js"></script>`,
      PAGE,
      FilterSet.parse(""),
    );
    expect(report.blockedCount).toBe(0);
    // Blocked nothing, but the page still tracks the user. Saying only
    // "0 blocked" would be technically true and actively misleading.
    expect(report.trackersPresent).toBe(true);
  });

  it("warns when a script or stylesheet was blocked", () => {
    const report = analyzePage(
      `<script src="https://www.googletagmanager.com/gtm.js"></script>`,
      PAGE,
      buildSeedFilters(),
    );
    expect(report.limitations.join(" ")).toMatch(/page looks broken/i);
  });
});

describe("system-wide hosts export", () => {
  it("includes only hostname-expressible rules", () => {
    const filters = FilterSet.parse(
      ["||ads.example^$third-party", "||tracker.example^$third-party", "/banner/*"].join("\n"),
    );
    const { hosts, unrepresentable } = hostnamesForSystemBlock(filters);

    expect(hosts).toEqual(["ads.example", "tracker.example"]);
    // A path rule cannot be expressed in DNS. Reporting the count keeps the
    // in-app and system-wide numbers honestly comparable.
    expect(unrepresentable).toBe(1);
  });

  it("never exports a CDN", () => {
    const { hosts } = hostnamesForSystemBlock(buildSeedFilters());
    for (const host of NEVER_BLOCK) {
      expect(hosts).not.toContain(host);
    }
  });

  it("exports the whole built-in list", () => {
    const { hosts } = hostnamesForSystemBlock(buildSeedFilters());
    expect(hosts.length).toBeGreaterThan(30);
  });

  it("agrees with the seed hostname list", () => {
    const { hosts } = hostnamesForSystemBlock(buildSeedFilters());
    expect(hosts.length).toBeLessThanOrEqual(seedHostnames().length);
  });
});