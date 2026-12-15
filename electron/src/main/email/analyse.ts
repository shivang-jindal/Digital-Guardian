/**
 * .eml parsing and scam analysis.
 *
 * -----------------------------------------------------------------------
 * SCOPE, STATED UP FRONT
 *
 * This reads an email file you already have. It does not connect to a mailbox,
 * does not download anything, and does not open attachments. A phishing
 * message that has already reached your inbox is what you are looking at, and
 * the question is whether to trust it.
 *
 * -----------------------------------------------------------------------
 * WHY HEADERS FIRST, TEXT SECOND
 *
 * Both matter, but they fail differently. Scam text is easy to defeat with
 * "Dear valued customer, verify your account immediately" - which is also what
 * real banks sometimes say. Header authentication cannot be rewritten by the
 * sender, so a DMARC failure is worth more than any amount of alarming prose.
 *
 * The body is therefore analysed too, but a clean body never cancels a failed
 * authentication result. Real phishing does sometimes write perfectly, and
 * "professional tone" is not evidence of legitimacy.
 *
 * -----------------------------------------------------------------------
 * DEFENSIVE PARSING
 *
 * Email is one of the most hostile text formats in existence: arbitrary nesting,
 * encoded payloads, deliberate ambiguity between RFC 5322 and RFC 2047, and
 * senders who actively try to get naive parsers to disagree. So:
 *
 *   - MIME depth is capped, because deeply nested multiparts are a parser-kill
 *   - base64 and quoted-printable are size-capped
 *   - nothing is ever executed. Attachment bytes ARE read, to identify what
 *     they really are rather than believing the name - but they are never
 *     unpacked, opened or run
 *   - malformed input produces a partial result plus a stated limitation,
 *     never a crash and never a confident verdict from half the file
 */

import { createHash } from "node:crypto";
import { analyseHeaders, type HeaderAnalysis } from "./headers.js";
import { sniff } from "../media/inspect.js";

export interface EmailAttachment {
  filename: string;
  contentType: string;
  /** Declared size, where known. */
  sizeBytes: number | null;
  /** Whether this file type is one used to deliver malware. */
  executable: boolean;
  executableReason: string | null;
  /**
   * Whether the name uses a double extension, which exists purely to make
   * "invoice.pdf.exe" look like a PDF in the file list.
   */
  doubleExtension: boolean;
  /** Filenames are user-visible, so they are treated as data, never as paths. */
  fromDisplayName: string;
  /**
   * SHA-256 of the decoded bytes, when they were read. Null when the
   * attachment was over the inspection cap - never a made-up hash.
   */
  sha256: string | null;
  /** What the bytes actually are, e.g. "Windows program (PE/EXE or DLL)". */
  detectedKind: string | null;
  /** The bytes are a program while the name claims something that is not. */
  typeMismatch: boolean;
}

export interface EmailBody {
  text: string;
  html: string | null;
}

export interface EmailSignal {
  id: string;
  /** Human-facing group. */
  category: "phishing" | "spoofing" | "malware" | "urgency";
  severity: "info" | "low" | "medium" | "high";
  title: string;
  explanation: string;
  evidence: string | null;
  recommendedAction: string | null;
  /** Only signals move the risk band. Context never cancels a signal. */
  isSignal: boolean;
}

export interface EmailAnalysis {
  /** What the sender claims to be, for display. */
  headers: {
    from: string;
    fromAddress: string;
    subject: string;
    date: string;
    to: string;
    replyTo: string | null;
    returnPath: string | null;
  };
  authentication: HeaderAnalysis["authentication"];
  /** True when at least one auth check failed outright. */
  authenticationFailed: boolean;
  originatingIp: string | null;
  body: EmailBody;
  attachments: EmailAttachment[];
  signals: EmailSignal[];
  /**
   * Overall read.
   *
   * Deliberately NOT a percentage and NOT a binary verdict. "likely_phishing"
   * on an email is a judgement the user still has to make; this reports what is
   * wrong and lets them decide.
   */
  assessment: "high_risk" | "suspicious" | "no_obvious_triggers" | "inconclusive";
  summary: string;
  /** What could not be determined. Always populated when relevant. */
  limitations: string[];
  recommendedActions: string[];
}

const MAX_PARTS = 200;
const MAX_MIME_DEPTH = 12;
const MAX_BODY_CHARS = 400_000;
const MAX_DECODED_BYTES = 8 * 1024 * 1024;

/** File types that exist to run code. */
const EXECUTABLE_TYPES = new Set([
  "application/x-msdownload",
  "application/x-executable",
  "application/x-msdos-program",
  "application/vnd.microsoft.portable-executable",
  "application/x-sh",
  "application/x-bat",
  "application/x-msi",
  "application/x-java-archive",
  "application/java-archive",
  "application/x-csh",
  "application/javascript",
  "text/javascript",
  "application/x-ms-shortcut",
  "application/vnd.ms-office.activex+xml",
  "application/x-python-code",
  "application/x-dosexec",
]);

const EXECUTABLE_EXTENSIONS = new Set([
  ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse", ".vbs", ".vbe",
  ".wsf", ".wsh", ".ps1", ".psm1", ".msi", ".jar", ".hta", ".cpl", ".lnk",
  ".reg", ".apk", ".app", ".dmg", ".pkg", ".sh", ".py", ".pl", ".rb",
]);

/** Types that are genuinely common in phishing, even though not executable. */
const ARCHIVE_TYPES = new Set([
  "application/zip", "application/x-zip-compressed", "application/x-rar-compressed",
  "application/x-7z-compressed", "application/gzip",
]);

interface MimePart {
  headers: Map<string, string>;
  body: string;
  depth: number;
}

function getHeader(part: MimePart, name: string): string {
  return part.headers.get(name.toLowerCase()) ?? "";
}

/**
 * Split a raw message into header block and body, then walk the MIME tree.
 */
function splitParts(raw: string): { headers: Map<string, string>; body: string } {
  const match = raw.match(/\r?\n\r?\n/);
  if (!match || match.index === undefined) {
    return { headers: new Map(), body: raw };
  }
  const headerBlock = raw.slice(0, match.index);
  const body = raw.slice(match.index + match[0].length);

  const headers = new Map<string, string>();
  const lines = headerBlock.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const colon = line.indexOf(":");
    if (colon === -1) continue;

    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    while (i + 1 < lines.length && /^[ \t]/.test(lines[i + 1] ?? "")) {
      i++;
      headers.set(name, `${headers.get(name) ?? value} ${(lines[i] ?? "").trim()}`.trim());
      continue;
    }
    if (!headers.has(name)) headers.set(name, value);
  }

  return { headers, body };
}

function parseBoundary(contentType: string): string | null {
  const match = contentType.match(/boundary\s*=\s*"?([^";\s]+)"?/i);
  return match?.[1] ?? null;
}

function decodeQuotedPrintable(input: string): string {
  // Soft line breaks first: `=` at end of line is a continuation.
  const joined = input.replace(/=\r?\n/g, "");
  return joined.replace(/=([0-9A-Fa-f]{2})/g, (_m, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
}

function decodeBase64(input: string): string | null {
  try {
    const clean = input.replace(/\s+/g, "");
    if (clean.length === 0) return "";
    if (clean.length > MAX_DECODED_BYTES) return null;
    return Buffer.from(clean, "base64").toString("utf8");
  } catch {
    return null;
  }
}

/**
 * The bytes an attachment actually carries.
 *
 * Base64 is the normal case and decodes exactly. Quoted-printable encodes one
 * byte at a time as `=XX`, so it is decoded to a binary string and read as
 * latin1 - that preserves every byte whatever the charset. Anything else is
 * raw: UTF-8 for text parts, latin1 for binary ones.
 *
 * Returns null when the part is over the cap. The caller reports that as "not
 * inspected" rather than pretending it looked.
 */
function decodeAttachmentBytes(body: string, encoding: string, contentType: string): Buffer | null {
  const enc = encoding.toLowerCase().trim();
  if (enc === "base64") {
    const clean = body.replace(/\s+/g, "");
    if (clean.length === 0) return Buffer.alloc(0);
    // Check the decoded size before allocating anything.
    if ((clean.length * 3) / 4 > MAX_DECODED_BYTES) return null;
    return Buffer.from(clean, "base64");
  }

  // The CRLF before the next MIME boundary is framing, not attachment content.
  const content = body.replace(/\r?\n$/, "");
  if (content.length > MAX_DECODED_BYTES) return null;
  if (enc === "quoted-printable") return Buffer.from(decodeQuotedPrintable(content), "latin1");
  return Buffer.from(content, /^text\//i.test(contentType) ? "utf8" : "latin1");
}

function decodeBody(body: string, encoding: string): { text: string; truncated: boolean } {
  const enc = encoding.toLowerCase().trim();
  if (enc === "quoted-printable") {
    return { text: decodeQuotedPrintable(body).slice(0, MAX_BODY_CHARS), truncated: body.length > MAX_BODY_CHARS };
  }
  if (enc === "base64") {
    const decoded = decodeBase64(body);
    return {
      text: decoded === null ? "" : decoded.slice(0, MAX_BODY_CHARS),
      truncated: decoded === null,
    };
  }
  return { text: body.slice(0, MAX_BODY_CHARS), truncated: body.length > MAX_BODY_CHARS };
}

/** Strip HTML down to readable text, preserving links' targets. */
export function htmlToText(html: string): string {
  return html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<\/(p|div|br|tr|li|h[1-6])>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#(\d+);/g, (_m, d: string) => String.fromCharCode(Number(d)))
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/**
 * Decode RFC 2047 encoded words, so a subject written entirely in base64 to
 * evade a keyword filter is still readable.
 */
export function decodeEncodedWords(input: string): string {
  return input.replace(
    /=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g,
    (_m, charset: string, encoding: string, data: string) => {
      try {
        if (encoding.toUpperCase() === "B") {
          return Buffer.from(data, "base64").toString("utf8");
        }
        // Q-encoding: underscores are spaces.
        const q = data.replace(/_/g, " ").replace(/=([0-9A-Fa-f]{2})/g, (_x, hex: string) =>
          String.fromCharCode(parseInt(hex, 16)),
        );
        return q;
      } catch {
        return _m;
      }
    },
  );
}

interface Walked {
  text: string;
  html: string | null;
  attachments: EmailAttachment[];
  truncated: boolean;
  hitPartCap: boolean;
  /** At least one attachment was over the cap and its bytes were not read. */
  oversizedAttachment: boolean;
}

function walkMime(
  headers: Map<string, string>,
  body: string,
  depth: number,
  state: { count: number; truncated: boolean; hitPartCap: boolean },
): Walked {
  const result: Walked = {
    text: "",
    html: null,
    attachments: [],
    truncated: false,
    hitPartCap: false,
    oversizedAttachment: false,
  };

  if (depth > MAX_MIME_DEPTH) {
    state.hitPartCap = true;
    return result;
  }

  const contentType = getHeader({ headers, body, depth }, "content-type") || "text/plain";
  const encoding = getHeader({ headers, body, depth }, "content-transfer-encoding");

  const isMultipart = /^multipart\//i.test(contentType);

  if (isMultipart) {
    const boundary = parseBoundary(contentType);
    if (!boundary) {
      result.text = htmlToText(body);
      return result;
    }

    const segments = body.split(new RegExp(`--${boundary.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:--)?\\s*\\r?\\n?`));

    for (const segment of segments) {
      if (state.count >= MAX_PARTS) {
        state.hitPartCap = true;
        break;
      }
      if (segment.trim() === "" || segment.startsWith("--")) continue;

      state.count++;
      const sub = splitParts(segment);
      const walked = walkMime(sub.headers, sub.body, depth + 1, state);

      if (walked.text) result.text += (result.text ? "\n\n" : "") + walked.text;
      if (walked.html && !result.html) result.html = walked.html;
      result.attachments.push(...walked.attachments);
      if (walked.truncated) result.truncated = true;
      if (walked.hitPartCap) result.hitPartCap = true;
      if (walked.oversizedAttachment) result.oversizedAttachment = true;
    }

    return result;
  }

  const decoded = decodeBody(body, encoding);

  if (/^text\/plain/i.test(contentType)) {
    result.text = decoded.text;
  } else if (/^text\/html/i.test(contentType)) {
    result.html = decoded.text;
    // Also expose the readable text, so body analysis works on HTML-only mail.
    result.text = htmlToText(decoded.text);
  } else {
    const filename = decodeEncodedWords(getHeader({ headers, body, depth }, "content-disposition").match(/filename="?([^";]+)"?/i)?.[1] ?? "")
      || decodeEncodedWords(getHeader({ headers, body, depth }, "x-filename") ?? "")
      || "(unnamed)";

    const declaredType = contentType.split(";")[0]?.trim().toLowerCase() ?? "application/octet-stream";

    // Read the bytes to find out what this really is. The name and the
    // declared type are written by the sender; the bytes are not.
    const payload = decodeAttachmentBytes(body, encoding, contentType);
    if (payload === null) result.oversizedAttachment = true;
    const detected = payload ? sniff(payload) : null;

    const attachment: EmailAttachment = {
      filename,
      contentType: declaredType,
      sizeBytes: payload ? payload.length : null,
      executable: false,
      executableReason: null,
      doubleExtension: false,
      fromDisplayName: filename,
      sha256: payload ? createHash("sha256").update(payload).digest("hex") : null,
      detectedKind: detected?.kind ?? null,
      typeMismatch: false,
    };

    const ext = (filename.match(/\.[a-z0-9]+$/i)?.[0] ?? "").toLowerCase();
    if (EXECUTABLE_TYPES.has(attachment.contentType)) {
      attachment.executable = true;
      attachment.executableReason = "This file type is designed to run code when opened.";
    } else if (EXECUTABLE_EXTENSIONS.has(ext)) {
      attachment.executable = true;
      attachment.executableReason = `".${ext.slice(1)}" files can run code when opened.`;
    }

    // "invoice.pdf.exe" - the extension that matters is the last one.
    if (/\.[a-z0-9]{1,5}\.(exe|scr|bat|cmd|com|pif|vbs|js|jar|msi|ps1|hta|lnk)$/i.test(filename)) {
      attachment.executable = true;
      attachment.doubleExtension = true;
      attachment.executableReason =
        "The filename has two extensions, so it looks like a document but ends in something that runs code.";
    }

    // The bytes say program, the name says document. That is deception, and it
    // is the one judgement here that does not depend on trusting the sender at
    // all - so it outranks the name-based checks above.
    if (detected?.executable) {
      const nameAlreadySaidSo = attachment.executable;
      attachment.executable = true;
      if (!nameAlreadySaidSo) {
        attachment.typeMismatch = true;
        attachment.executableReason = `The bytes are ${detected.kind}, whatever the name says.`;
      }
    }

    if (ARCHIVE_TYPES.has(attachment.contentType)) {
      attachment.executableReason =
        (attachment.executableReason ? attachment.executableReason + " " : "") +
        "Archives hide their contents until extracted, so the file inside cannot be checked here.";
    }

    result.attachments.push(attachment);
  }

  if (decoded.truncated) result.truncated = true;
  return result;
}

// --- Body signals ----------------------------------------------------------

const URGENCY_PATTERNS: { re: RegExp; title: string }[] = [
  { re: /\bwithin\s+(?:24|48|72)?\s*hours?\b/i, title: "A deadline of hours" },
  { re: /\b(?:account|subscription|service)\s+(?:will\s+be|m\s+be)\s+(?:suspended|closed|terminated|cancelled)\b/i, title: "Threatened account closure" },
  { re: /\bfinal\s+(?:notice|warning|reminder)\b/i, title: "Language of a final notice" },
  { re: /\burgent(?:ly)?\b/i, title: "Urgency" },
  { re: /\bact\s+(?:now|immediately)\b/i, title: "Demands immediate action" },
  { re: /\bavoid\s+suspension\b/i, title: "Threatened suspension" },
  { re: /\bverify\s+(?:your|your\s+account|your\s+identity|now)\b/i, title: "Asks you to verify" },
  { re: /\bconfirm\s+(?:your\s+)?(?:account|identity|details|password|information)\b/i, title: "Asks you to confirm details" },
  { re: /\byou\s+(?:have\s+)?been\s+selected|claim\s+your\s+(?:prize|reward|won)\b/i, title: "Unexpected prize" },
  { re: /\bwire\s+transfer|gift\s+card|bitcoin|crypto\s+currency\b/i, title: "Unusual payment method" },
  { re: /\bdo\s+not\s+(?:tell|share\s+with)\s+(?:anyone|anyone\s+else)\b/i, title: "Asks for secrecy" },
  { re: /\blog\s*in\s+(?:now|here|via)\s+this\s+link\b/i, title: "Tells you to log in via a link" },
];

/**
 * Analyse a raw .eml.
 */
export function analyseEmail(raw: string): EmailAnalysis {
  const limitations: string[] = [
    "Header results were produced by the receiving mail server and can be read but not verified independently.",
  ];

  if (raw.length > MAX_DECODED_BYTES * 4) {
    limitations.push("This message is very large; only the beginning of its body was analysed.");
  }

  const headerAnalysis = analyseHeaders(raw);
  const { headers, body } = splitParts(raw);

  const state = { count: 0, truncated: false, hitPartCap: false };
  const walked = walkMime(headers, body, 0, state);

  if (state.hitPartCap) {
    limitations.push(
      `This message has unusually deeply nested or numerous parts. Only the first ${MAX_PARTS} were examined.`,
    );
  }
  if (walked.truncated) {
    limitations.push("The body was longer than the analysis limit, so only its beginning was read.");
  }
  if (walked.oversizedAttachment) {
    limitations.push(
      `An attachment was larger than ${MAX_DECODED_BYTES / 1_048_576} MB. Its size and contents were not read, so it was judged by its name only.`,
    );
  }

  const subject = decodeEncodedWords(headerAnalysis.subject);
  const displayName = decodeEncodedWords(headerAnalysis.fromDisplayName);
  const bodyText = `${subject}\n${displayName}\n${walked.text}`;

  const signals: EmailSignal[] = [];
  const add = (signal: EmailSignal) => signals.push(signal);

  // --- Authentication ---------------------------------------------------
  const auth = headerAnalysis.authentication;
  const authFailed = auth.some((a) => a.verdict === "fail" || a.verdict === "softfail");

  for (const result of auth) {
    if (result.verdict === "fail" || result.verdict === "softfail") {
      add({
        id: `email.auth_${result.mechanism}_${result.verdict}`,
        category: "spoofing",
        severity: result.mechanism === "dmarc" ? "high" : "medium",
        isSignal: true,
        title: `${result.mechanism.toUpperCase()} ${result.verdict}`,
        explanation: result.meaning,
        evidence: result.raw.slice(0, 300),
        recommendedAction:
          "Treat the sender as unverified. Do not use links or attachments until you have confirmed this through a channel you already trust.",
      });
    }
  }

  if (auth.length === 0) {
    add({
      id: "email.no_authentication",
      category: "spoofing",
      severity: "low",
      isSignal: false,
      title: "No authentication results",
      explanation:
        "This message carries no SPF, DKIM or DMARC results. That is unusual for a business, but not proof of anything: forwarded and older messages sometimes lose them.",
      evidence: null,
      recommendedAction: null,
    });
  }

  // --- Impersonation ---------------------------------------------------
  if (headerAnalysis.displayNameImpersonation && headerAnalysis.claimedBrand) {
    add({
      id: "email.brand_impersonation",
      category: "phishing",
      severity: "high",
      isSignal: true,
      title: `Pretends to be ${headerAnalysis.claimedBrand}`,
      explanation: `The sender's display name and subject mention "${headerAnalysis.claimedBrand}", but the message actually came from ${headerAnalysis.fromAddress || "an address that is not theirs"}. Anyone can set a display name; the address is the part that identifies the sender.`,
      evidence: headerAnalysis.from,
      recommendedAction:
        "Do not use any link in this message. If you need to reach them, open their website yourself or use a number you already had.",
    });
  }

  // --- Reply-To mismatch ------------------------------------------------
  if (headerAnalysis.replyTo && headerAnalysis.replyTo !== headerAnalysis.fromAddress) {
    add({
      id: "email.reply_to_mismatch",
      category: "phishing",
      severity: "high",
      isSignal: true,
      title: "Replies go somewhere else",
      explanation:
        "The message appears to come from one address, but replying would send your response to a completely different one. This is a standard technique for harvesting replies from a convincing-looking message.",
      evidence: `From: ${headerAnalysis.fromAddress} / Reply-To: ${headerAnalysis.replyTo}`,
      recommendedAction: "Do not reply. Replying confirms your address is real and working.",
    });
  }

  // --- Body signals ------------------------------------------------------
  for (const pattern of URGENCY_PATTERNS) {
    const match = bodyText.match(pattern.re);
    if (match) {
      add({
        id: `email.body_${pattern.title.toLowerCase().replace(/[^a-z]+/g, "_")}`,
        category: "urgency",
        severity: "medium",
        isSignal: true,
        title: pattern.title,
        explanation:
          "Scammers rely on you acting before you think. Real organisations will not usually threaten to close an account within hours over email.",
        evidence: match[0],
        recommendedAction: "Slow down. Urgency is the single strongest reason to be suspicious.",
      });
    }
  }

  // --- Attachments -------------------------------------------------------
  for (const attachment of walked.attachments) {
    if (attachment.typeMismatch) {
      add({
        id: `email.attachment_content_mismatch_${attachment.filename}`,
        category: "malware",
        severity: "high",
        isSignal: true,
        title: `Attachment "${attachment.filename}" is not what it claims`,
        explanation:
          attachment.executableReason ??
          "The bytes of this attachment identify as a program while its name says it is something else.",
        evidence: `${attachment.filename}: the bytes are ${attachment.detectedKind ?? "a program"}`,
        recommendedAction: "Do not open it. Delete it - there is no legitimate reason to name a program like a document.",
      });
    } else if (attachment.doubleExtension) {
      add({
        id: `email.attachment_double_extension_${attachment.filename}`,
        category: "malware",
        severity: "high",
        isSignal: true,
        title: `Attachment "${attachment.filename}" is disguised`,
        explanation: attachment.executableReason ?? "This attachment uses a double extension to look like something it is not.",
        evidence: attachment.filename,
        recommendedAction: "Do not open it. Deleting it is always safe.",
      });
    } else if (attachment.executable) {
      add({
        id: `email.attachment_executable_${attachment.filename}`,
        category: "malware",
        severity: "high",
        isSignal: true,
        title: `Attachment "${attachment.filename}" can run code`,
        explanation: attachment.executableReason ?? "This file type can run code when opened.",
        evidence: `${attachment.filename} (${attachment.contentType})`,
        recommendedAction: "Do not open it. There is no legitimate reason for an unexpected email to run a program.",
      });
    } else if (attachment.executableReason) {
      add({
        id: `email.attachment_archive_${attachment.filename}`,
        category: "malware",
        severity: "low",
        isSignal: false,
        title: `Attachment "${attachment.filename}" is an archive`,
        explanation: attachment.executableReason,
        evidence: attachment.contentType,
        recommendedAction: "Extract it to a folder before opening anything inside, so a hidden executable is visible.",
      });
    }
  }

  if (walked.attachments.length > 0 && authFailed) {
    add({
      id: "email.attachment_unauthenticated",
      category: "malware",
      severity: "high",
      isSignal: true,
      title: "Unverified sender sent you a file",
      explanation:
        "This message failed authentication checks AND carries an attachment. That combination is the most common shape of a malware delivery.",
      evidence: walked.attachments.map((a) => a.filename).join(", "),
      recommendedAction: "Delete the message. If you were expecting a file, contact the sender through a number you already had.",
    });
  }

  // --- Assessment --------------------------------------------------------
  const highSignals = signals.filter((s) => s.isSignal && s.severity === "high").length;
  const mediumSignals = signals.filter((s) => s.isSignal && s.severity === "medium").length;
  const signalTotal = highSignals + mediumSignals;

  let assessment: EmailAnalysis["assessment"];
  if (walked.text.trim() === "" && headerAnalysis.fromAddress === "") {
    assessment = "inconclusive";
  } else if (highSignals >= 1) {
    assessment = "high_risk";
  } else if (mediumSignals >= 2) {
    assessment = "suspicious";
  } else if (signalTotal >= 1) {
    assessment = "suspicious";
  } else {
    assessment = "no_obvious_triggers";
  }

  const summary =
    assessment === "high_risk"
      ? `This message has ${highSignals} strong indicator${highSignals === 1 ? "" : "s"} of being an attack. Do not act on it.`
      : assessment === "suspicious"
        ? "This message has some warning signs. It is not proof, but it is not clean either."
        : assessment === "no_obvious_triggers"
          ? "Nothing obviously wrong was found. That is not the same as safe - a well-written scam can pass every check here."
          : "Not enough of this message could be read to say anything useful.";

  const recommendedActions: string[] = [];
  if (assessment === "high_risk") {
    recommendedActions.push("Do not click any link in this message.");
    recommendedActions.push("Do not open any attachment.");
    recommendedActions.push("Delete it. You lose nothing by deleting a message that is genuinely this bad.");
  } else if (assessment === "suspicious") {
    recommendedActions.push("Contact the organisation using a number you already have, not one from this message.");
  }
  if (assessment !== "inconclusive") {
    recommendedActions.push("If you were expecting this message, check with the sender before doing anything it asks.");
  }

  return {
    headers: {
      from: headerAnalysis.from,
      fromAddress: headerAnalysis.fromAddress,
      subject,
      date: headerAnalysis.date,
      to: headerAnalysis.to,
      replyTo: headerAnalysis.replyTo,
      returnPath: headerAnalysis.returnPath,
    },
    authentication: auth,
    authenticationFailed: authFailed,
    originatingIp: headerAnalysis.originatingIp,
    body: { text: walked.text, html: walked.html },
    attachments: walked.attachments,
    signals,
    assessment,
    summary,
    limitations,
    recommendedActions,
  };
}

export { EXECUTABLE_EXTENSIONS, EXECUTABLE_TYPES };