// SPDX-License-Identifier: AGPL-3.0-or-later
/** Filters, period, tab and selection live in the URL (portal spec, section 8). */
import { useCallback } from "react";
import { useSearchParams } from "react-router";

export function useUrlState() {
  const [params, setParams] = useSearchParams();

  const get = useCallback((key: string, fallback = "") => params.get(key) ?? fallback, [params]);
  const getAll = useCallback((key: string) => params.getAll(key), [params]);

  /** Set or clear values; replace the history entry so Back leaves the page, not each filter. */
  const set = useCallback(
    (changes: Record<string, string | string[] | null>) => {
      setParams(
        (current) => {
          const next = new URLSearchParams(current);
          for (const [key, value] of Object.entries(changes)) {
            next.delete(key);
            if (Array.isArray(value)) {
              value.forEach((v) => next.append(key, v));
            } else if (value !== null && value !== "") {
              next.set(key, value);
            }
          }
          return next;
        },
        { replace: true },
      );
    },
    [setParams],
  );

  return { params, get, getAll, set };
}
