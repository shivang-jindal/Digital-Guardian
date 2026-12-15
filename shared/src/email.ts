/**
 * Email analysis types shared between the main process and the renderer.
 */

export type AuthVerdict = "pass" | "fail" | "softfail" | "neutral" | "none" | "tlderror" | "unknown";

export interface AuthenticationResult {
  mechanism: "spf" | "dkim" | "dmarc";
  verdict: AuthVerdict;
  /** The raw field, so the user can check our reading. */
  raw: string;
  /** Plain-language meaning. */
  meaning: string;
}

export interface EmailAttachment {
  filename: string;
  contentType: string;
  sizeBytes: number | null;
  executable: boolean;
  executableReason: string | null;
  /** "invoice.pdf.exe" - a double extension exists purely to deceive. */
  doubleExtension: boolean;
  /**
   * SHA-256 of the decoded attachment bytes, when they were read. Null when
   * the attachment was larger than the inspection cap - never a made-up hash.
   */
  sha256: string | null;
  /**
   * What the leading bytes actually are, e.g. "Windows program (PE/EXE or
   * DLL)". Null when nothing was recognised or nothing was read.
   */
  detectedKind: string | null;
  /**
   * The bytes are a program while the filename/content type claims something
   * that is not. This is the classic disguise, and it is judged from bytes the
   * sender cannot rename.
   */
  typeMismatch: boolean;
}

export interface EmailSignal {
  id: string;
  category: "phishing" | "spoofing" | "malware" | "urgency";
  severity: "info" | "low" | "medium" | "high";
  title: string;
  explanation: string;
  evidence: string | null;
  recommendedAction: string | null;
  /** Only signals move the risk band. Context never cancels a signal. */
  isSignal: boolean;
}

/**
 * Overall read.
 *
 * Deliberately not a percentage and not a binary verdict. Whether to trust a
 * message is still the user's decision; this reports what is wrong with it.
 */
export type EmailAssessment = "high_risk" | "suspicious" | "no_obvious_triggers" | "inconclusive";

export interface EmailAnalysis {
  headers: {
    from: string;
    fromAddress: string;
    subject: string;
    date: string;
    to: string;
    replyTo: string | null;
    returnPath: string | null;
  };
  authentication: AuthenticationResult[];
  /** True when at least one authentication check failed outright. */
  authenticationFailed: boolean;
  /** Originating IP, for reporting abuse. Never geolocated. */
  originatingIp: string | null;
  body: { text: string; html: string | null };
  attachments: EmailAttachment[];
  signals: EmailSignal[];
  assessment: EmailAssessment;
  summary: string;
  /** What could not be determined. */
  limitations: string[];
  recommendedActions: string[];
}