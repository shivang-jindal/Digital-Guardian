/**
 * Per-analysis AI consent, seeded from the user's preference.
 *
 * The Settings page has a "Pre-tick sending a copy to my AI provider" option,
 * and the main process documents that setting as the default for the
 * per-analysis checkbox. Without this hook the renderer always started
 * unchecked, so the preference was stored and never read.
 *
 * The preference only seeds the checkbox before the user touches it: once
 * they toggle it, a late settings response must not overwrite their choice.
 * A settings read that fails leaves the checkbox off - the safe direction,
 * because it means no external AI call is made without an explicit tick.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api";

export function useAiConsent(): [boolean, (value: boolean) => void] {
  const [consented, setConsented] = useState(false);
  const touched = useRef(false);

  useEffect(() => {
    let alive = true;
    api
      .getSettings()
      .then((settings) => {
        if (alive && !touched.current) setConsented(settings.allowExternalAiByDefault);
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  const set = useCallback((value: boolean) => {
    touched.current = true;
    setConsented(value);
  }, []);

  return [consented, set];
}
