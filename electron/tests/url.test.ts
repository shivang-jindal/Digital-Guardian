/**
 * SSRF guard tests.
 *
 * These are the highest-value tests in the project: the outbound fetcher is the
 * only place where a user can aim the application at an arbitrary network address.
 */

import { describe, expect, it } from "vitest";
import { classifyIp, isPortAllowed, parseIpv6 } from "../src/providers/ipGuard.js";
import { validateTarget } from "../src/providers/secureFetch.js";
import {
  detectMixedScript,
  editDistance,
  findBrandLookalikes,
  registrableDomain,
  analyzeUrlStructure,
  isIpLiteral,
  parseUrl,
} from "@nalorel/shared";

describe("classifyIp - loopback and private ranges", () => {
  const blocked = [
    "127.0.0.1",
    "127.1.2.3",
    "10.0.0.1",
    "10.255.255.254",
    "172.16.0.1",
    "172.31.255.254",
    "192.168.1.1",
    "192.168.0.1",
    "169.254.169.254", // AWS/Azure/GCP metadata
    "100.64.0.1", // CGNAT
    "0.0.0.0",
    "224.0.0.1", // multicast
    "255.255.255.255",
  ];

  for (const ip of blocked) {
    it(`blocks ${ip}`, () => {
      expect(classifyIp(ip).safe).toBe(false);
    });
  }
});

describe("classifyIp - IPv6", () => {
  it("blocks loopback", () => {
    expect(classifyIp("::1").safe).toBe(false);
  });

  it("blocks the unspecified address", () => {
    expect(classifyIp("::").safe).toBe(false);
  });

  it("blocks unique local addresses", () => {
    expect(classifyIp("fd00::1").safe).toBe(false);
    expect(classifyIp("fc00::1").safe).toBe(false);
  });

  it("blocks link-local", () => {
    expect(classifyIp("fe80::1").safe).toBe(false);
  });

  it("blocks multicast", () => {
    expect(classifyIp("ff02::1").safe).toBe(false);
  });

  /**
   * The classic bypass: an IPv4 address dressed up as an IPv6 literal. If this
   * were allowed, every IPv4 blocklist rule would be sidestepped.
   */
  it("blocks IPv4-mapped loopback ::ffff:127.0.0.1", () => {
    expect(classifyIp("::ffff:127.0.0.1").safe).toBe(false);
  });

  it("blocks IPv4-mapped private ::ffff:10.0.0.1", () => {
    expect(classifyIp("::ffff:10.0.0.1").safe).toBe(false);
  });

  it("blocks IPv4-mapped metadata endpoint", () => {
    expect(classifyIp("::ffff:169.254.169.254").safe).toBe(false);
  });

  it("blocks NAT64-wrapped loopback", () => {
    expect(classifyIp("64:ff9b::7f00:1").safe).toBe(false);
  });

  it("allows ordinary public addresses", () => {
    expect(classifyIp("1.1.1.1").safe).toBe(true);
    expect(classifyIp("8.8.8.8").safe).toBe(true);
    expect(classifyIp("2606:4700:4700::1111").safe).toBe(true);
  });

  it("treats an unparseable address as unsafe", () => {
    expect(classifyIp("not-an-ip").safe).toBe(false);
    expect(classifyIp("").safe).toBe(false);
    expect(classifyIp("999.999.999.999").safe).toBe(false);
  });

  it("rejects leading-zero IPv4 octets, a known filter bypass", () => {
    // Some resolvers treat 010 as octal, others as decimal. Rejecting the
    // ambiguity outright is the only safe response.
    expect(classifyIp("010.0.0.1").safe).toBe(false);
  });
});

describe("parseIpv6", () => {
  it("expands compressed notation", () => {
    expect(parseIpv6("::1")).toEqual([0, 0, 0, 0, 0, 0, 0, 1]);
    expect(parseIpv6("2001:db8::1")).toEqual([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]);
  });

  it("rejects malformed input", () => {
    expect(parseIpv6("1::2::3")).toBeNull();
    expect(parseIpv6("gggg::1")).toBeNull();
    expect(parseIpv6("not-ipv6")).toBeNull();
  });

  it("strips a zone index", () => {
    expect(parseIpv6("fe80::1%eth0")).toEqual([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
  });
});

describe("isPortAllowed", () => {
  it("allows the standard web ports", () => {
    expect(isPortAllowed(80)).toBe(true);
    expect(isPortAllowed(443)).toBe(true);
    expect(isPortAllowed(null)).toBe(true);
  });

  it("blocks internal service ports", () => {
    for (const port of [22, 445, 3306, 5432, 6379, 27017, 9200, 11211]) {
      expect(isPortAllowed(port)).toBe(false);
    }
  });
});

describe("validateTarget", () => {
  it("allows ordinary https URLs", () => {
    expect(validateTarget("https://example.com/page").url).not.toBeNull();
  });

  it("rejects non-http schemes", () => {
    for (const url of [
      "file:///etc/passwd",
      "gopher://example.com",
      "ftp://example.com",
      "data:text/html,<script>alert(1)</script>",
      "javascript:alert(1)",
    ]) {
      expect(validateTarget(url).url).toBeNull();
    }
  });

  it("rejects loopback and internal hostnames before any DNS lookup", () => {
    for (const host of [
      "http://localhost/",
      "http://localhost:8080/",
      "http://app.internal/",
      "http://something.local/",
      "http://metadata.google.internal/",
      "http://169.254.169.254/latest/meta-data/",
    ]) {
      expect(validateTarget(host).url).toBeNull();
    }
  });

  it("rejects literal loopback, private and mapped addresses before any DNS lookup", () => {
    // Node never calls the custom `lookup` for an IP literal, so the address
    // guard cannot cover these: validateTarget must classify them itself.
    for (const target of [
      "http://127.0.0.1/",
      "http://127.0.0.1:80/admin",
      "http://10.0.0.5/",
      "http://192.168.1.1/",
      "http://[::1]/",
      "http://[fd00::1]/",
      "http://[::ffff:127.0.0.1]/",
      "http://169.254.169.254/",
    ]) {
      expect(validateTarget(target).url, target).toBeNull();
    }
  });

  it("rejects internal service ports", () => {
    expect(validateTarget("http://example.com:22/").url).toBeNull();
    expect(validateTarget("http://example.com:6379/").url).toBeNull();
  });

  it("returns a user-safe reason rather than throwing", () => {
    const result = validateTarget("http://localhost/");
    expect(result.url).toBeNull();
    expect(result.reason).toMatch(/cannot be checked/i);
  });
});

describe("parseUrl", () => {
  it("assumes https for a bare hostname", () => {
    const result = parseUrl("example.com");
    expect(result.ok).toBe(true);
    expect(result.url?.protocol).toBe("https:");
  });

  it("refuses unsafe schemes", () => {
    expect(parseUrl("javascript:alert(1)").ok).toBe(false);
    expect(parseUrl("data:text/html,x").ok).toBe(false);
  });
});

describe("isIpLiteral", () => {
  it("recognises the notations browsers accept", () => {
    expect(isIpLiteral("192.168.0.1")).toBe(true);
    expect(isIpLiteral("2130706433")).toBe(true);
    expect(isIpLiteral("0x7f000001")).toBe(true);
  });

  it("does not treat a hostname as an IP", () => {
    expect(isIpLiteral("example.com")).toBe(false);
    expect(isIpLiteral("1.2.3.4.5")).toBe(false);
  });
});

describe("registrableDomain", () => {
  it("returns the last two labels", () => {
    expect(registrableDomain("login.example.com")).toBe("example.com");
  });

  it("understands multi-label public suffixes", () => {
    expect(registrableDomain("shop.example.co.uk")).toBe("example.co.uk");
    expect(registrableDomain("a.b.c.example.com.au")).toBe("example.com.au");
  });

  it("leaves an IP alone", () => {
    expect(registrableDomain("1.2.3.4")).toBe("1.2.3.4");
  });
});

describe("detectMixedScript", () => {
  it("flags a Greek letter hidden in a Latin hostname", () => {
    const result = detectMixedScript("paypa\u03bb.com");
    expect(result.mixed).toBe(true);
  });

  it("does not flag an all-Latin hostname", () => {
    expect(detectMixedScript("paypal.com").mixed).toBe(false);
  });

  it("flags a Cyrillic lookalike", () => {
    expect(detectMixedScript("g\u043eogle.com").mixed).toBe(true);
  });
});

describe("findBrandLookalikes", () => {
  it("flags a character-substituted brand", () => {
    const result = findBrandLookalikes("paypa1-secure.com");
    expect(result.some((r) => r.brand === "paypal.com")).toBe(true);
  });

  it("marks an exact match as identical rather than a lookalike", () => {
    const result = findBrandLookalikes("paypal.com");
    expect(result[0]?.identical).toBe(true);
  });

  it("does not flag an unrelated domain", () => {
    expect(findBrandLookalikes("some-random-blog.example").some((r) => r.brand === "paypal.com")).toBe(false);
  });
});

describe("editDistance", () => {
  it("measures a single substitution as 1", () => {
    expect(editDistance("paypal", "paypa1")).toBe(1);
  });

  it("returns max+1 for wildly different lengths", () => {
    expect(editDistance("a", "abcdefghijklmnop", 4)).toBeGreaterThan(4);
  });
});

describe("analyzeUrlStructure", () => {
  it("raises a high finding for a brand impersonation", () => {
    const report = analyzeUrlStructure("https://paypa1-verify-account.example/login");
    const finding = report?.signals.find((s) => s.id === "url.brand_lookalike");
    expect(finding?.severity).toBe("high");
    expect(finding?.isSignal).toBe(true);
  });

  it("raises a finding for embedded credentials", () => {
    const report = analyzeUrlStructure("https://paypal.com@evil.example/");
    expect(report?.signals.some((s) => s.id === "url.userinfo")).toBe(true);
  });

  it("warns about plain HTTP", () => {
    const report = analyzeUrlStructure("http://example.com/");
    expect(report?.signals.some((s) => s.id === "url.insecure")).toBe(true);
  });

  it("flags a shortener as hiding the destination", () => {
    const report = analyzeUrlStructure("https://bit.ly/abc123");
    expect(report?.isShortener).toBe(true);
  });

  it("treats an unusual port as context, not a signal", () => {
    const report = analyzeUrlStructure("https://example.com:8443/");
    const port = report?.signals.find((s) => s.id === "url.port");
    expect(port?.isSignal).toBe(false);
  });

  it("returns null for input that is not a URL", () => {
    expect(analyzeUrlStructure("hello world")).toBeNull();
  });

  it("returns a report rather than throwing on a hostile-looking URL", () => {
    // Must not throw, and must not claim a verdict.
    const report = analyzeUrlStructure("https://\u0430mazon.com.example/\u043f\u0430\u0439");
    expect(report).not.toBeNull();
    expect(report?.signals.every((s) => typeof s.explanation === "string")).toBe(true);
  });
});
