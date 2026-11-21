// SPDX-License-Identifier: AGPL-3.0-or-later
/** Who is signed in, from GET /v1/me, and what the token may see. */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router";

import { api, ApiError, signOut, unwrap, type Schemas } from "../api/client";

export type Me = Schemas["Me"];

export const ME_KEY = ["me"] as const;

export function useMe() {
  return useQuery({
    queryKey: ME_KEY,
    queryFn: async () => unwrap(await api.GET("/v1/me")),
    staleTime: 60_000,
    retry: (failures, error) => !(error instanceof ApiError) && failures < 2,
  });
}

export function hasScope(me: Me | undefined, scope: string): boolean {
  return me?.scopes.includes(scope) ?? false;
}

/** The portal can show something with any of these (sign-in, "no read scopes" state). */
export const READ_SCOPES = [
  "entities:read",
  "findings:read",
  "incidents:read",
  "posture:read",
  "sources:read",
  "audit:read",
  "tokens:admin",
];

export function canReadAnything(me: Me): boolean {
  return READ_SCOPES.some((scope) => me.scopes.includes(scope));
}

/** "maria-soc" → "MS", "demo admin" → "DA". */
export function initials(name: string): string {
  const words = name.split(/[\s._-]+/u).filter(Boolean);
  const letters = (words.length > 1 ? [words[0], words[1]] : [name])
    .map((word) => Array.from(word ?? "")[0] ?? "")
    .join("");
  return letters.toUpperCase() || "?";
}

export function useSignOut() {
  const queries = useQueryClient();
  const navigate = useNavigate();
  return async () => {
    try {
      await signOut();
    } finally {
      queries.clear();
      await navigate("/sign-in", { replace: true });
    }
  };
}
