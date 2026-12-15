/**
 * Scan types shared between the main process and the renderer.
 */

/**
 * Live verification of the system-wide filter.
 *
 * This exists because a hosts-file filter can be installed, report itself as
 * installed, and be doing nothing at all. That happens when DNS-over-HTTPS is
 * enabled, and nothing errors - ads simply appear. A user's evidence that it
 * "works" is usually just not having seen an ad yet.
 */
export type FilterVerdict =
  | "blocking"
  | "not-blocking"
  | "no-filter-installed"
  | "inconclusive";

export interface FilterSelfTest {
  verdict: FilterVerdict;
  installed: boolean;
  /** Test hosts that still resolved to a real address. */
  leaked: string[];
  /** Test hosts that failed to resolve, as a working filter causes. */
  blocked: string[];
  /** Plain-language outcome. Never claims success it cannot evidence. */
  explanation: string;
  /** What to do next, when something is wrong. */
  remedy: string | null;
  /** DNS-over-HTTPS appears to be defeating the filter. */
  dohSuspected: boolean;
  checkedAt: number;
}

export type EngineKind = "defender" | "clamav" | "unavailable";
/**
 * Outcome of an antivirus scan.
 *
 * Distinct from `PatternScanResult` in the text module, which is about matching
 * phrases. Two meanings of "scan result" in one package is a reliable source of
 * confusion.
 */
export type ScanVerdict = "clean" | "detected" | "error" | "unavailable";

export interface Threat {
  path: string;
  name: string;
  detail: string;
  severity: "unknown";
}

export interface EngineStatus {
  kind: EngineKind;
  name: string;
  available: boolean;
  /** Why it is unavailable, in words the user can act on. */
  reason: string | null;
  realTimeProtection: boolean | null;
  signatureAgeDays: number | null;
  /**
   * Always false.
   *
   * Present so the interface can state the reason rather than omitting the
   * feature. A switch that appears enabled and protects nothing is worse than
   * an absent feature.
   */
  realTimeScanningAvailable: false;
  realTimeScanningReason: string;
}

export interface ScanResult {
  verdict: ScanVerdict;
  engine: EngineKind;
  scanned: number;
  threats: Threat[];
  durationMs: number;
  /** Plain-language outcome. Never "clean" when nothing scanned. */
  message: string;
  quarantined: string[];
}

export interface QuarantineItem {
  name: string;
  size: number;
  quarantinedAt: string;
}

export interface ScheduleSettings {
  enabled: boolean;
  intervalHours: number;
  targetPath: string | null;
  nextRunAt: string | null;
  lastRunAt: string | null;
  lastResult: string | null;
  /** Whether the schedule scans one target or the whole system. */
  mode: ScanScheduleMode;
}

export interface ActionResult {
  ok: boolean;
  message: string;
}

export interface ShredResult {
  ok: boolean;
  message: string;
  /** Whether overwrite-based shredding is meaningful on this filesystem. */
  reliable: boolean;
}

// --- Antivirus suite --------------------------------------------------------

/** A detection read from the real engine's own threat history. */
export interface ThreatRecord {
  id: string;
  name: string;
  severity: string;
  path: string | null;
  detectedAt: string;
  remediation: string | null;
  source: string;
}

export interface ThreatHistory {
  available: boolean;
  note: string;
  records: ThreatRecord[];
}

/** One real-time protection state change observed by the monitor. */
export interface ProtectionEvent {
  at: string;
  /** true when protection was on, false when it was found off. */
  realTimeProtection: boolean | null;
  message: string;
}

export interface AntivirusOverview {
  engine: EngineKind;
  engineName: string;
  available: boolean;
  reason: string | null;
  realTimeProtection: boolean | null;
  signatureAgeDays: number | null;
  /** Number of distinct AV products the OS reports, including third-party. */
  productCount: number;
  /** Recent detections from the engine's own history. */
  recentThreats: ThreatRecord[];
  /** Protection state changes the monitor has observed. */
  protectionEvents: ProtectionEvent[];
  checkedAt: string;
  /** Always states that this app is not itself the engine. */
  note: string;
}

export type FullScanState = "idle" | "running" | "completed" | "error";

export interface FullScanStatus {
  state: FullScanState;
  startedAt: string | null;
  finishedAt: string | null;
  message: string;
  threatsFound: number;
  /** The engine used for this run. */
  engine: EngineKind;
}

export interface SignatureUpdateResult {
  ok: boolean;
  message: string;
  engine: EngineKind;
}

/** A schedule can target one folder or the whole system. */
export type ScanScheduleMode = "target" | "system";

export interface AntivirusSchedule extends ScheduleSettings {
  mode: ScanScheduleMode;
}