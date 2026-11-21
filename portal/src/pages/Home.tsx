// SPDX-License-Identifier: AGPL-3.0-or-later
/** The overview, until it is built. With no sources yet, setup comes first (portal spec 4.2). */
import { Navigate } from "react-router";

import { hasScope, useMe } from "../app/session";
import { Loading } from "../components/BlockState";
import { useSources } from "./sources/data";
import { Planned } from "./Planned";

export function Home() {
  const me = useMe().data;
  const canRead = hasScope(me, "sources:read");
  const sources = useSources(canRead);
  if (canRead && sources.isPending) {
    return <Loading label="Loading the overview" rows={3} />;
  }
  if (sources.data?.items.length === 0 && hasScope(me, "sources:write")) {
    return <Navigate to="/setup" replace />;
  }
  return <Planned title="Overview" />;
}
