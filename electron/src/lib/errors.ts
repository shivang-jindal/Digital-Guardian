/**
 * Application error taxonomy.
 *
 * The distinction the product depends on: a *completed analysis with worrying
 * findings*, an *inconclusive analysis*, a *failed analysis* and an
 * *unavailable provider* are four different states. They map to different
 * error classes here so the UI cannot accidentally render one as another.
 */

export type ErrorCode =
  | "bad_request"
  | "validation_failed"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "conflict"
  | "rate_limited"
  | "payload_too_large"
  | "plan_limit_reached"
  | "paid_features_required"
  | "provider_unavailable"
  | "provider_not_configured"
  | "analysis_failed"
  | "invalid_backup"
  | "backup_too_new"
  | "internal_error";

const STATUS_BY_CODE: Record<ErrorCode, number> = {
  bad_request: 400,
  validation_failed: 422,
  unauthorized: 401,
  forbidden: 403,
  not_found: 404,
  conflict: 409,
  rate_limited: 429,
  payload_too_large: 413,
  plan_limit_reached: 402,
  paid_features_required: 402,
  provider_unavailable: 503,
  provider_not_configured: 501,
  analysis_failed: 500,
  invalid_backup: 422,
  backup_too_new: 409,
  internal_error: 500,
};

export class AppError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly details?: unknown;
  /** Safe to show a user. Never include an upstream raw body or stack. */
  readonly userMessage: string;

  constructor(code: ErrorCode, userMessage: string, options?: { details?: unknown; cause?: unknown }) {
    super(userMessage, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "AppError";
    this.code = code;
    this.status = STATUS_BY_CODE[code];
    this.userMessage = userMessage;
    if (options?.details !== undefined) this.details = options.details;
  }
}

export const badRequest = (msg: string, details?: unknown) =>
  new AppError("bad_request", msg, { details });

export const unauthorized = (msg = "Sign in to continue.") => new AppError("unauthorized", msg);

export const forbidden = (msg = "You do not have access to this resource.") =>
  new AppError("forbidden", msg);

/** 404 that does not reveal whether the resource exists but is owned by someone else. */
export const notFound = (msg = "Not found.") => new AppError("not_found", msg);

export const conflict = (msg: string) => new AppError("conflict", msg);

export const providerNotConfigured = (provider: string) =>
  new AppError(
    "provider_not_configured",
    `The ${provider} integration is not configured on this server, so this check could not run.`,
  );

export const providerUnavailable = (provider: string) =>
  new AppError(
    "provider_unavailable",
    `The ${provider} service did not respond, so this check could not be completed.`,
  );

export const planLimitReached = (reason: string) => new AppError("plan_limit_reached", reason);

export function isAppError(err: unknown): err is AppError {
  return err instanceof AppError;
}
