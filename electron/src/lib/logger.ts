/**
 * Logger adapters for the provider layer.
 *
 * The provider modules were written against a pino-style logger and are reused
 * unchanged from the original service. Rather than rewrite every call site, this
 * module exposes both shapes and forwards to the Electron logger, which owns
 * redaction and file rotation.
 *
 * `logger`  - pino order: (meta, message)
 * `scopedLogger` - the plain order the shared `AnalysisDeps` contract uses.
 */

import { logger as appLogger } from "../main/logger.js";

export const logger = {
  debug: (meta: Record<string, unknown>, message: string) => appLogger.debug(message, { ...meta, scope: "provider" }),
  info: (meta: Record<string, unknown>, message: string) => appLogger.info(message, { ...meta, scope: "provider" }),
  warn: (meta: Record<string, unknown>, message: string) => appLogger.warn(message, { ...meta, scope: "provider" }),
  error: (meta: Record<string, unknown>, message: string) => appLogger.error(message, { ...meta, scope: "provider" }),
};

export function scopedLogger(scope: string) {
  return {
    info: (message: string, meta?: Record<string, unknown>) => appLogger.info(message, { ...meta, scope }),
    warn: (message: string, meta?: Record<string, unknown>) => appLogger.warn(message, { ...meta, scope }),
    error: (message: string, meta?: Record<string, unknown>) => appLogger.error(message, { ...meta, scope }),
  };
}