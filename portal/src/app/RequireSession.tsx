// SPDX-License-Identifier: AGPL-3.0-or-later
import { Navigate, Outlet, useLocation } from "react-router";

import { ApiError } from "../api/client";
import { LoadError, Loading } from "../components/BlockState";
import { useMe } from "./session";

/** Signed out (no or ended session): go to sign-in and come back here afterwards. */
export function RequireSession() {
  const me = useMe();
  const location = useLocation();
  if (me.isPending) {
    return <Loading label="Checking your session" rows={1} />;
  }
  if (me.isError) {
    if (me.error instanceof ApiError && me.error.status === 401) {
      const next = `${location.pathname}${location.search}`;
      return <Navigate to={`/sign-in?next=${encodeURIComponent(next)}`} replace />;
    }
    return <LoadError what="your session" error={me.error} onRetry={() => void me.refetch()} />;
  }
  return <Outlet />;
}
