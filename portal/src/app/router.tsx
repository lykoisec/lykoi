// SPDX-License-Identifier: AGPL-3.0-or-later
import { createBrowserRouter, type RouteObject } from "react-router";

import { RequireSession } from "./RequireSession";
import { Shell } from "./Shell";

// Every screen is its own chunk, loaded when it is first visited.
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
          {
            path: "/",
            lazy: async () => ({ Component: (await import("../pages/Home")).Home }),
            handle: { crumb: "Overview" },
          },
          {
            path: "/setup",
            lazy: async () => ({ Component: (await import("../pages/sources/Setup")).Setup }),
            handle: { crumb: "Set up" },
          },
          {
            path: "/incidents",
            lazy: async () => ({
              Component: (await import("../pages/incidents/Incidents")).Incidents,
            }),
            handle: { crumb: "Incidents" },
          },
          {
            path: "/incidents/:incidentId",
            lazy: async () => ({
              Component: (await import("../pages/incidents/IncidentPage")).IncidentPage,
            }),
            handle: { crumb: "Incidents" },
          },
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
          {
            path: "/sources",
            lazy: async () => ({ Component: (await import("../pages/sources/Sources")).Sources }),
            handle: { crumb: "Sources" },
          },
          {
            path: "/sources/new/:connector",
            lazy: async () => ({ Component: (await import("../pages/sources/Setup")).Setup }),
            handle: { crumb: "Sources" },
          },
          {
            path: "/sources/:sourceId",
            lazy: async () => ({
              Component: (await import("../pages/sources/SourcePage")).SourcePage,
            }),
            handle: { crumb: "Sources" },
          },
          {
            path: "/sources/:sourceId/settings",
            lazy: async () => ({
              Component: (await import("../pages/sources/SourceSettings")).SourceSettings,
            }),
            handle: { crumb: "Sources" },
          },
          {
            path: "/settings/tokens",
            lazy: async () => ({ Component: (await import("../pages/settings/Tokens")).Tokens }),
            handle: { crumb: "Tokens" },
          },
          {
            path: "/settings/tokens/new",
            lazy: async () => ({
              Component: (await import("../pages/settings/CreateToken")).CreateToken,
            }),
            handle: { crumb: "Tokens" },
          },
          {
            path: "/settings/audit",
            lazy: async () => ({ Component: (await import("../pages/settings/Audit")).Audit }),
            handle: { crumb: "Audit log" },
          },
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
