// SPDX-License-Identifier: AGPL-3.0-or-later
import { createBrowserRouter, type RouteObject } from "react-router";

import { Access } from "../pages/Access";
import { NotFound } from "../pages/NotFound";
import { Planned } from "../pages/Planned";
import { SignIn } from "../pages/SignIn";
import { RequireSession } from "./RequireSession";
import { Shell } from "./Shell";

function planned(path: string, title: string): RouteObject {
  return { path, element: <Planned title={title} />, handle: { crumb: title } };
}

export const routes: RouteObject[] = [
  { path: "/sign-in", element: <SignIn /> },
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
          planned("/findings/*", "Findings"),
          planned("/entities/*", "Inventory"),
          planned("/sources/*", "Sources"),
          planned("/settings/tokens/*", "Tokens"),
          planned("/settings/audit", "Audit log"),
          { path: "/settings/access", element: <Access />, handle: { crumb: "Your access" } },
          { path: "*", element: <NotFound />, handle: { crumb: "Not found" } },
        ],
      },
    ],
  },
];

export const router = createBrowserRouter(routes);
