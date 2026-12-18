/**
 * Shared analysis-submission hook.
 *
 * All four module pages need the same thing: validate input, generate an
 * idempotency key, call the main process, surface the error envelope. Doing
 * that once means a bug in error handling cannot be fixed in three of four
 * modules and left behind in the fourth.
 */

import { useCallback, useState } from "react";
import type { AnalysisDetailView, Module, SubmitAnalysisRequest } from "@nalorel/shared";
import { ApiError, api } from "./api";

/**
 * What the caller supplies.
 *
 * `SubmitAnalysisRequest` is zod's *output* type, where a field carrying a
 * default becomes required. Callers should not have to restate defaults, so
 * those fields are optional again here and defaulted before the call.
 */
export type AnalysisPayload = Omit<
  SubmitAnalysisRequest,
  "idempotencyKey" | "allowExternalAi" | "saveReport"
> & {
  allowExternalAi?: boolean;
  saveReport?: boolean;
};

export interface AnalysisFormState {
  run: (payload: AnalysisPayload) => Promise<AnalysisDetailView | null>;
  result: AnalysisDetailView | null;
  error: string | null;
  fieldErrors: { field: string; message: string }[];
  busy: boolean;
  reset: () => void;
}

/**
 * A fresh key per submission attempt.
 *
 * It changes when the user presses the button again on purpose, but stays the
 * same across an automatic retry of the *same* attempt - which is what stops a
 * flaky connection costing two provider calls.
 */
function newIdempotencyKey(module: Module): string {
  return `${module}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

export function useAnalysis(): AnalysisFormState {
  const [result, setResult] = useState<AnalysisDetailView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<{ field: string; message: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [key, setKey] = useState(() => newIdempotencyKey("detect"));

  const run = useCallback(
    async (payload: AnalysisPayload) => {
      setBusy(true);
      setError(null);
      setFieldErrors([]);
      // The previous result must not stay on screen next to an error from a
      // newer submission - it would read as though the new input produced it.
      setResult(null);
      try {
        const { analysis } = await api.submitAnalysis({
          allowExternalAi: false,
          saveReport: false,
          ...payload,
          idempotencyKey: key,
        });
        setResult(analysis);
        // The next deliberate submission must be a genuinely new analysis.
        setKey(newIdempotencyKey(payload.module));
        return analysis;
      } catch (err) {
        if (err instanceof ApiError) {
          setError(err.message);
          setFieldErrors(err.fieldErrors());
        } else {
          setError("Something went wrong while running the analysis.");
        }
        return null;
      } finally {
        setBusy(false);
      }
    },
    [key],
  );

  const reset = useCallback(() => {
    setResult(null);
    setError(null);
    setFieldErrors([]);
    setKey(newIdempotencyKey("detect"));
  }, []);

  return { run, result, error, fieldErrors, busy, reset };
}
