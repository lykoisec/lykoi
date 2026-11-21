// SPDX-License-Identifier: AGPL-3.0-or-later
import { createBrowserRouter, type RouteObject } from "react-router";

import { Planned } from "../pages/Planned";
import { RequireSession } from "./RequireSession";
import { Shell } from "./Shell";

// Every screen is its own chunk, loaded when it is first visited.
function planned(path: string, title: string): RouteObject {
  return { path, element: <Planned title={title} />, handle: { crumb: title } };
}

export const routes: RouteObject[] = [
  {
    path: "/sign-in",
    lazy: async () => ({ Component: (await import("../pages/SignIn")).SignIn }),
  },
  // The components gallery exists in development builds only; production drops it.
  ...(import.meta.env.DEV
    ? [
        {
          path: "/gallery",
          lazy: async () => ({ Component: (await import("../gallery/Gallery")).Gallery }),
        },
      ]
    : []),
  {
    element: <RequireSession />,
    children: [
      {
        element: <Shell />,
        children: [
          { ...planned("/", "Overview") },
          planned("/setup", "Setup"),
          planned("/incidents/*", "Incidents"),
          {
            path: "/findings",
            lazy: async () => ({
              Component: (await import("../pages/findings/Findings")).Findings,
            }),
            handle: { crumb: "Findings" },
          },
          {
            path: "/findings/groups/*",
            lazy: async () => ({
              Component: (await import("../pages/findings/ProblemPage")).ProblemPage,
            }),
            handle: { crumb: "Findings" },
          },
          {
            path: "/findings/:findingId",
            lazy: async () => ({
              Component: (await import("../pages/findings/FindingPage")).FindingPage,
            }),
            handle: { crumb: "Findings" },
          },
          {
            path: "/entities",
            lazy: async () => ({
              Component: (await import("../pages/entities/Inventory")).Inventory,
            }),
            handle: { crumb: "Inventory" },
          },
          {
            path: "/entities/:entityId",
            lazy: async () => ({
              Component: (await import("../pages/entities/EntityPage")).EntityPage,
            }),
            handle: { crumb: "Inventory" },
          },
          planned("/sources/*", "Sources"),
          planned("/settings/tokens/*", "Tokens"),
          planned("/settings/audit", "Audit log"),
          {
            path: "/settings/access",
            lazy: async () => ({ Component: (await import("../pages/Access")).Access }),
            handle: { crumb: "Your access" },
          },
          {
            path: "*",
            lazy: async () => ({ Component: (await import("../pages/NotFound")).NotFound }),
            handle: { crumb: "Not found" },
          },
        ],
      },
    ],
  },
];

export const router = createBrowserRouter(routes);
