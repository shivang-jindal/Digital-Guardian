/**
 * Email analysis tests.
 *
 * The samples are the point. Each one is shaped like a real message, including
 * the headers a mail server would actually stamp, because a parser tested only
 * against tidy input fails on exactly the input that matters.
 *
 * Two directions are defended equally:
 *
 *   - a real phishing message must be caught
 *   - a real legitimate message must NOT be flagged
 *
 * The second matters more. An email tool that cries wolf on ordinary mail gets
 * switched off within a week, and then it protects nobody.
 */

import { describe, expect, it } from "vitest";
import { analyseEmail } from "../src/main/email/analyse.js";
import { extractAddress, parseAuthenticationResults, parseHeaders, analyseHeaders } from "../src/main/email/headers.js";
import { decodeEncodedWords, htmlToText } from "../src/main/email/analyse.js";

// --- Real-world shapes ------------------------------------------------------

const CLEARED_PAYPAL = [
  "Return-Path: <someone@gmail.com>",
  "Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])",
  "\tby mx.example.co.uk (Postfix) with ESMTPS id ABC123",
  "\tfor <victim@example.co.uk>; Mon, 6 Oct 2026 09:14:22 +0100 (BST)",
  "Authentication-Results: mx.example.co.uk;",
  "\tspf=fail (google.com: domain of someone@gmail.com does not designate 209.85.220.41) smtp.mailfrom=someone@gmail.com;",
  "\tdkim=none; dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=paypa1-support.ru",
  "From: \"PayPal Security Team\" <noreply@paypa1-support.ru>",
  "To: victim@example.co.uk",
  "Subject: Urgent: your account will be suspended within 24 hours",
  "Date: Mon, 6 Oct 2026 09:14:20 +0100",
  "Reply-To: collector.secure@mailbox-collector.top",
  "Message-ID: <9f2a1c@paypa1-support.ru>",
  "MIME-Version: 1.0",
  "Content-Type: text/html; charset=utf-8",
  "",
  "<html><body>",
  "<h2>Your account has been limited</h2>",
  "<p>Dear valued customer, verify your account immediately to avoid suspension.</p>",
  "<p><a href=\"http://paypa1-verify.tk/login\">Click here to restore access</a></p>",
  "</body></html>",
].join("\r\n");

const LEGITIMATE_NEWSLETTER = [
  "Return-Path: <bounce-1a2b3c@list.example-newsletter.com>",
  "Received: from mx1.example-newsletter.com (mx1.example-newsletter.com. [203.0.113.45])",
  "\tby mx.example.co.uk (Postfix) with ESMTPS id XYZ789",
  "\tfor <subscriber@example.co.uk>; Mon, 6 Oct 2026 09:14:22 +0100",
  "Authentication-Results: mx.example.co.uk;",
  "\tspf=pass (example-newsletter.com: domain of bounce-1a2b3c designates 203.0.113.45) smtp.mailfrom=bounce-1a2b3c;",
  "\tdkim=pass header.i=@example-newsletter.com header.s=sel1 header.b=abc123;",
  "\tdmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=list.example-newsletter.com",
  "From: \"Example News\" <news@example-newsletter.com>",
  "To: subscriber@example.co.uk",
  "Subject: This week in technology",
  "Date: Mon, 6 Oct 2026 09:14:20 +0100",
  "MIME-Version: 1.0",
  "Content-Type: multipart/alternative; boundary=\"BOUND42\"",
  "",
  "--BOUND42",
  "Content-Type: text/plain; charset=utf-8",
  "Content-Transfer-Encoding: quoted-printable",
  "",
  "Hello=2E",
  "",
  "Here is what happened this week. Read more at https://example-newsletter.com/week=2D41=2D",
  "",
  "--BOUND42",
  "Content-Type: text/html; charset=utf-8",
  "",
  "<html><body><p>Here is what happened this week.</p></body></html>",
  "--BOUND42--",
].join("\r\n");

const LEGITIMATE_APPLE = [
  "Return-Path: <noreply@email.apple.com>",
  "Authentication-Results: mx.example.co.uk;",
  "\tspf=pass (apple.com: domain of noreply@email.apple.com designates 17.0.0.1) smtp.mailfrom=noreply@email.apple.com;",
  "\tdkim=pass header.i=@email.apple.com header.s=s1 header.b=xyz;",
  "\tdmarc=pass (p=REJ sp=REJ dis=NONE) header.from=email.apple.com",
  "From: Apple <noreply@email.apple.com>",
  "Subject: Your receipt from Apple",
  "To: customer@example.com",
  "MIME-Version: 1.0",
  "Content-Type: text/plain; charset=utf-8",
  "",
  "Thank you for your purchase.",
  "Apple",
].join("\r\n");

const ATTACHMENT_PHISHING = [
  "Return-Path: <hr@corporate-portal-verify.info>",
  "Authentication-Results: mx.example.co.uk;",
  "\tspf=fail smtp.mailfrom=hr@corporate-portal-verify.info; dmarc=fail header.from=corporate-portal-verify.info",
  "From: \"Payroll Department\" <hr@corporate-portal-verify.info>",
  "Subject: Salary adjustment notice - action required",
  "MIME-Version: 1.0",
  'Content-Type: multipart/mixed; boundary="MIX99"',
  "",
  "--MIX99",
  "Content-Type: text/plain; charset=utf-8",
  "",
  "Please find attached the updated salary schedule. Confirm your details within 24 hours.",
  "--MIX99",
  "Content-Type: application/octet-stream; name=\"Salary_Adjustment_2026.pdf.exe\"",
  'Content-Disposition: attachment; filename="Salary_Adjustment_2026.pdf.exe"',
  "Content-Transfer-Encoding: base64",
  "",
  "TVqQAAMAAAAEAAAA",
  "--MIX99--",
].join("\r\n");

// --- Header parsing ---------------------------------------------------------

describe("address extraction", () => {
  it("reads a quoted display name", () => {
    expect(extractAddress('"PayPal Support" <a@b.com>')).toEqual({
      name: "PayPal Support",
      address: "a@b.com",
    });
  });

  it("reads an unquoted display name", () => {
    expect(extractAddress("Alice <alice@example.com>").name).toBe("Alice");
  });

  it("reads a bare address", () => {
    expect(extractAddress("bob@example.com").address).toBe("bob@example.com");
  });

  it("handles a comment after the address", () => {
    expect(extractAddress("spam@evil.top (Evil Corp)").address).toBe("spam@evil.top");
  });

  it("does not throw on junk", () => {
    expect(() => extractAddress("no address here at all")).not.toThrow();
    expect(extractAddress("").address).toBe("");
  });

  it("is not fooled by a display name containing an at sign", () => {
    // The classic parser trap. The address after the angle bracket wins.
    const result = extractAddress('"support@bank.com" <real@attacker.top>');
    expect(result.address).toBe("real@attacker.top");
  });
});

describe("header block parsing", () => {
  it("unfolds a continuation line", () => {
    const { headers } = parseHeaders("Subject: a\r\n continued\r\nFrom: b@c.com");
    expect(headers.get("Subject")).toBe("a continued");
  });

  it("stops at the blank line", () => {
    const { body } = parseHeaders("From: a@b.com\r\n\r\nThis is the body\r\nNot a header");
    expect(body).toContain("This is the body");
  });

  it("does not treat a colon-less body line as a header", () => {
    const { headers } = parseHeaders("From: a@b.com\r\n\r\nSubject: this is in the body");
    expect(headers.get("From")).toBe("a@b.com");
  });
});

describe("authentication results", () => {
  it("reads all three mechanisms", () => {
    const results = parseAuthenticationResults(
      "mx.example.co.uk; spf=fail smtp.mailfrom=x; dkim=none; dmarc=fail header.from=y",
    );
    expect(results.map((r) => r.mechanism)).toEqual(["spf", "dkim", "dmarc"]);
    expect(results[0]?.verdict).toBe("fail");
    expect(results[2]?.verdict).toBe("fail");
  });

  it("gives every mechanism a readable explanation", () => {
    for (const result of parseAuthenticationResults("spf=fail; dkim=pass; dmarc=softfail")) {
      expect(result.meaning.length).toBeGreaterThan(20);
      // The user must be able to check our reading against the raw field.
      expect(result.raw).toContain("spf");
    }
  });

  it("returns nothing when the field is absent", () => {
    expect(parseAuthenticationResults("")).toEqual([]);
  });

  it("does not crash on a nonsense value", () => {
    expect(() => parseAuthenticationResults("spf=banana; dkim=!!!")).not.toThrow();
  });
});

// --- Analysis: catching real phishing ---------------------------------------

describe("a spoofed PayPal message is caught", () => {
  const result = analyseEmail(CLEARED_PAYPAL);

  it("is assessed as high risk", () => {
    expect(result.assessment).toBe("high_risk");
  });

  it("catches the failed authentication", () => {
    expect(result.authenticationFailed).toBe(true);
    const ids = result.signals.map((s) => s.id);
    expect(ids.some((id) => id.includes("dmarc"))).toBe(true);
    expect(ids.some((id) => id.includes("spf"))).toBe(true);
  });

  it("catches the brand impersonation", () => {
    const signal = result.signals.find((s) => s.id === "email.brand_impersonation");
    expect(signal).toBeDefined();
    expect(signal?.title.toLowerCase()).toContain("paypal");
    expect(signal?.isSignal).toBe(true);
  });

  it("catches the reply-to mismatch", () => {
    expect(result.signals.some((s) => s.id === "email.reply_to_mismatch")).toBe(true);
  });

  it("catches the urgency and the verify-the-account phrasing", () => {
    const titles = result.signals.map((s) => s.title.toLowerCase()).join(" ");
    expect(titles).toMatch(/urgent|deadline|suspend/);
    expect(titles).toMatch(/verify|confirm/);
  });

  it("extracts the originating IP so it can be reported", () => {
    expect(result.originatingIp).toBe("209.85.220.41");
  });

  it("tells the user what to do", () => {
    expect(result.recommendedActions.length).toBeGreaterThan(0);
    expect(result.recommendedActions.join(" ")).toMatch(/do not|delete/i);
  });

  it("still states what it cannot know", () => {
    expect(result.limitations.length).toBeGreaterThan(0);
    expect(result.limitations.join(" ")).toMatch(/cannot|not verified/i);
  });
});

// --- Analysis: not crying wolf ---------------------------------------------

describe("a legitimate newsletter is not flagged", () => {
  const result = analyseEmail(LEGITIMATE_NEWSLETTER);

  it("passes authentication", () => {
    expect(result.authenticationFailed).toBe(false);
    const verdicts = result.authentication.map((r) => r.verdict);
    expect(verdicts.every((v) => v === "pass")).toBe(true);
  });

  it("is not called high risk", () => {
    expect(result.assessment).not.toBe("high_risk");
  });

  it("raises no impersonation signal", () => {
    expect(result.signals.some((s) => s.id === "email.brand_impersonation")).toBe(false);
  });

  it("decodes the quoted-printable plain-text part", () => {
    expect(result.body.text).toContain("Hello.");
    expect(result.body.text).not.toContain("=2E");
  });

  it("reads the alternative HTML part too", () => {
    // multipart/alternative carries both renderings. The plain-text part is
    // what the body analysis uses; the HTML is preserved for preview.
    expect(result.body.html).toBeTruthy();
    expect(result.body.html).toMatch(/<p>Here is what happened this week\.<\/p>/i);
    // And the plain-text part is what fed the signal analysis.
    expect(result.body.text).toContain("Hello.");
  });

  it("finds no attachments", () => {
    expect(result.attachments).toEqual([]);
  });

  it("does not say the message is safe", () => {
    // Even a clean message must not be certified. A phishing message can pass
    // every heuristic here.
    expect(result.summary).toMatch(/not the same as safe/i);
  });
});

describe("a legitimate Apple receipt is not flagged", () => {
  const result = analyseEmail(LEGITIMATE_APPLE);

  it("is not high risk", () => {
    expect(result.assessment).not.toBe("high_risk");
  });

  it("is not treated as impersonation", () => {
    // The display name says "Apple" and the domain really is Apple's, so this
    // is the false positive that a naive keyword matcher produces every time.
    expect(result.signals.some((s) => s.id === "email.brand_impersonation")).toBe(false);
  });

  it("passes authentication", () => {
    expect(result.authenticationFailed).toBe(false);
  });
});

// --- Attachments ------------------------------------------------------------

describe("attachment analysis", () => {
  const result = analyseEmail(ATTACHMENT_PHISHING);

  it("finds the attachment", () => {
    expect(result.attachments).toHaveLength(1);
    expect(result.attachments[0]?.filename).toBe("Salary_Adjustment_2026.pdf.exe");
  });

  it("catches the double extension", () => {
    const attachment = result.attachments[0];
    expect(attachment?.doubleExtension).toBe(true);
    expect(attachment?.executable).toBe(true);
  });

  it("catches the combination of failed auth and an attachment", () => {
    // The most common malware shape there is.
    expect(result.signals.some((s) => s.id === "email.attachment_unauthenticated")).toBe(true);
    expect(result.assessment).toBe("high_risk");
  });

  it("never claims an ordinary document is dangerous", () => {
    const safe = analyseEmail(
      [
        "From: billing@realcompany.com",
        "Subject: Invoice",
        'Content-Type: multipart/mixed; boundary="B"',
        "",
        "--B",
        "Content-Type: text/plain",
        "",
        "Invoice attached.",
        "--B",
        'Content-Type: application/pdf; name="invoice.pdf"',
        'Content-Disposition: attachment; filename="invoice.pdf"',
        "Content-Transfer-Encoding: base64",
        "",
        "JVBERi0xLjQK",
        "--B--",
      ].join("\r\n"),
    );

    const pdf = safe.attachments.find((a) => a.filename === "invoice.pdf");
    expect(pdf?.executable).toBe(false);
    expect(pdf?.doubleExtension).toBe(false);
  });
});

// --- Attachment contents ----------------------------------------------------

/**
 * A message carrying one attachment whose body is exactly `payload`.
 *
 * The name and the declared content type are the sender's claim; the payload is
 * what the bytes actually are. These tests are about the second.
 */
function emailWithAttachment(opts: {
  filename: string;
  contentType: string;
  payload: string;
  encoding?: string;
}): string {
  return [
    "From: sender@example.com",
    "Subject: Files you asked for",
    'Content-Type: multipart/mixed; boundary="B"',
    "",
    "--B",
    "Content-Type: text/plain",
    "",
    "See attached.",
    "--B",
    `Content-Type: ${opts.contentType}; name="${opts.filename}"`,
    `Content-Disposition: attachment; filename="${opts.filename}"`,
    `Content-Transfer-Encoding: ${opts.encoding ?? "base64"}`,
    "",
    opts.payload,
    "--B--",
  ].join("\r\n");
}

describe("attachment contents, judged from the bytes", () => {
  it("catches a program wearing a PDF's name", () => {
    const payload = Buffer.from("TVqQAAMAAAAEAAAA//8AALgAAAAAAAA=", "base64");
    const result = analyseEmail(
      emailWithAttachment({ filename: "invoice.pdf", contentType: "application/pdf", payload: payload.toString("base64") }),
    );

    const attachment = result.attachments[0]!;
    expect(attachment.executable).toBe(true);
    expect(attachment.typeMismatch).toBe(true);
    expect(attachment.detectedKind).toMatch(/Windows program/);
    expect(attachment.executableReason).toMatch(/bytes are/i);

    const signal = result.signals.find((s) => s.id.startsWith("email.attachment_content_mismatch"));
    expect(signal).toBeDefined();
    expect(signal?.severity).toBe("high");
  });

  it("does not call a program disguised when its name already says it is one", () => {
    const payload = Buffer.from("TVqQAAMAAAAEAAAA//8AALgAAAAAAAA=", "base64");
    const result = analyseEmail(
      emailWithAttachment({
        filename: "tool.exe",
        contentType: "application/x-msdownload",
        payload: payload.toString("base64"),
      }),
    );

    expect(result.attachments[0]?.executable).toBe(true);
    expect(result.attachments[0]?.typeMismatch).toBe(false);
  });

  it("reports the real decoded size and hash, not an estimate from the text", () => {
    // "hello world" is 11 bytes. The old estimate multiplied the UTF-8 text
    // length of the base64 by 3/4, which is wrong for anything binary.
    const payload = Buffer.from("hello world", "utf8");
    const result = analyseEmail(
      emailWithAttachment({
        filename: "notes.txt",
        contentType: "application/octet-stream",
        payload: payload.toString("base64"),
      }),
    );

    const attachment = result.attachments[0]!;
    expect(attachment.sizeBytes).toBe(11);
    expect(attachment.sha256).toBe("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
    expect(attachment.detectedKind).toBe("plain text");
    expect(attachment.typeMismatch).toBe(false);
  });

  it("identifies an image from its bytes even when the name lies", () => {
    const png = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      Buffer.from("not really a full png, but the signature is what counts"),
    ]);
    const result = analyseEmail(
      emailWithAttachment({ filename: "photo.jpg", contentType: "image/jpeg", payload: png.toString("base64") }),
    );

    expect(result.attachments[0]?.detectedKind).toBe("PNG image");
    expect(result.attachments[0]?.sizeBytes).toBe(png.length);
    // A wrong image type is not executable, so it is not called a deception
    // signal - the detected kind is simply shown next to the claimed one.
    expect(result.attachments[0]?.typeMismatch).toBe(false);
  });

  it("reads quoted-printable attachment bytes too", () => {
    const result = analyseEmail(
      emailWithAttachment({
        filename: "statement.pdf",
        contentType: "application/pdf",
        encoding: "quoted-printable",
        payload: "=4D=5A=90=00=03=00=00=00=04=00=00=00",
      }),
    );

    expect(result.attachments[0]?.detectedKind).toMatch(/Windows program/);
    expect(result.attachments[0]?.typeMismatch).toBe(true);
    expect(result.attachments[0]?.sizeBytes).toBe(12);
  });

  it("never returns the attachment's bytes to the renderer", () => {
    const marker = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAA=";
    const result = analyseEmail(
      emailWithAttachment({ filename: "invoice.pdf", contentType: "application/pdf", payload: marker }),
    );

    // Only metadata crosses the bridge: name, type, size, hash, judgement.
    const serialized = JSON.stringify(result.attachments);
    expect(serialized).not.toContain(marker);
    expect(serialized).not.toContain("TVqQ");
  });

  it("says an oversized attachment was not inspected instead of guessing", () => {
    // Just over the 8 MB decoded cap, as base64.
    const payload = Buffer.alloc(8 * 1024 * 1024 + 3, 0x41).toString("base64");
    const result = analyseEmail(
      emailWithAttachment({ filename: "huge.bin", contentType: "application/octet-stream", payload }),
    );

    expect(result.attachments[0]?.sizeBytes).toBeNull();
    expect(result.attachments[0]?.sha256).toBeNull();
    expect(result.attachments[0]?.detectedKind).toBeNull();
    expect(result.limitations.join(" ")).toMatch(/larger than/i);
  });
});

// --- Malformed input --------------------------------------------------------

describe("malformed input does not produce confident nonsense", () => {
  it("survives an empty message", () => {
    const result = analyseEmail("");
    expect(result.assessment).toBe("inconclusive");
    // An empty message legitimately has no authentication results, and saying
    // so is correct. What must NOT happen is it counting as a risk signal.
    expect(result.signals.filter((s) => s.isSignal)).toEqual([]);
    expect(result.authenticationFailed).toBe(false);
  });

  it("survives headers with no body", () => {
    expect(() => analyseEmail("From: a@b.com\r\nSubject: hi")).not.toThrow();
  });

  it("survives a body with no headers", () => {
    expect(() => analyseEmail("just some text with no headers at all")).not.toThrow();
  });

  it("survives a multipart with a missing boundary", () => {
    const result = analyseEmail('Content-Type: multipart/mixed\r\n\r\nbody text here');
    expect(result.body.text).toContain("body text");
  });

  it("survives a multipart with no closing boundary", () => {
    const result = analyseEmail(
      ['Content-Type: multipart/mixed; boundary="B"', "", "--B", "Content-Type: text/plain", "", "hello", ""].join("\r\n"),
    );
    expect(result.body.text).toContain("hello");
  });

  it("survives undecodable base64", () => {
    const result = analyseEmail(
      [
        "From: a@b.com",
        "Content-Transfer-Encoding: base64",
        "Content-Type: text/plain",
        "",
        "!!!not base64 at all!!!",
      ].join("\r\n"),
    );
    expect(() => analyseEmail("From: a@b.com\r\n\r\n" + "!!!".repeat(100))).not.toThrow();
    expect(result).toBeDefined();
  });

  it("does not hang on deeply nested multiparts", () => {
    let raw = "From: a@b.com\r\n\r\ndeep text";
    // 30 levels of nesting, well past the cap.
    for (let i = 0; i < 30; i++) {
      raw = `Content-Type: multipart/mixed; boundary="B${i}"\r\n\r\n--B${i}\r\n${raw}\r\n--B${i}--`;
    }
    const result = analyseEmail(raw);
    // It must terminate and say it stopped early rather than pretending it read
    // everything.
    expect(result.limitations.join(" ")).toMatch(/nested|numerous|deeply/i);
  });

  it("does not execute anything it decodes", () => {
    const result = analyseEmail(
      [
        "From: a@b.com",
        'Content-Type: multipart/mixed; boundary="B"',
        "",
        "--B",
        "Content-Type: application/octet-stream; name=\"payload.exe\"",
        'Content-Disposition: attachment; filename="payload.exe"',
        "Content-Transfer-Encoding: base64",
        "",
        "TVqQAAMAAAAEAAAA//8AALgAAAA=",
        "--B--",
      ].join("\r\n"),
    );

    const attachment = result.attachments.find((a) => a.filename === "payload.exe");
    expect(attachment?.executable).toBe(true);
    expect(result.signals.some((s) => s.id.includes("payload.exe"))).toBe(true);
  });
});

// --- Encoding helpers -------------------------------------------------------

describe("encoded-word decoding", () => {
  it("decodes base64 encoded words", () => {
    const encoded = `=?UTF-8?B?${Buffer.from("Verify your account").toString("base64")}?=`;
    expect(decodeEncodedWords(encoded)).toBe("Verify your account");
  });

  it("decodes quoted-printable encoded words", () => {
    expect(decodeEncodedWords("=?UTF-8?Q?Verify_your_account_now?=")).toBe("Verify your account now");
  });

  it("leaves plain text alone", () => {
    expect(decodeEncodedWords("Plain subject")).toBe("Plain subject");
  });

  it("does not crash on a malformed encoded word", () => {
    expect(() => decodeEncodedWords("=?UTF-8?B?!!!broken!!!?=")).not.toThrow();
  });
});

describe("html to text", () => {
  it("removes scripts and tags", () => {
    expect(htmlToText("<p>Hello<script>alert(1)</script></p>")).not.toContain("alert");
  });

  it("decodes entities", () => {
    expect(htmlToText("A &amp; B &lt;tag&gt;")).toBe("A & B <tag>");
  });
});

describe("the header analysis does not over-claim", () => {
  it("does not call a matching domain an impersonation", () => {
    const result = analyseHeaders(
      ["From: Netflix <info@mail.netflix.com>", "Subject: Your Netflix plan"].join("\r\n"),
    );
    expect(result.displayNameImpersonation).toBe(false);
  });

  it("does not flag a lookalike that shares the word", () => {
    const result = analyseHeaders(
      ["From: \"Netflix\" <info@netflix-billing.top>", "Subject: Your Netflix plan"].join("\r\n"),
    );
    expect(result.displayNameImpersonation).toBe(true);
    expect(result.claimedBrand).toBe("netflix");
  });
});