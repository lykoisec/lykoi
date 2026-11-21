// SPDX-License-Identifier: AGPL-3.0-or-later
import "@fontsource/space-grotesk/400.css";
import "@fontsource/space-grotesk/500.css";
import "@fontsource/space-grotesk/600.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/600.css";
import "./styles/tokens.css";
import "./styles/base.css";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";

import { ToastProvider } from "./components/Feedback";
import { Placeholder } from "./Placeholder";

const queries = new QueryClient({
  defaultOptions: {
    queries: {
      // A 4xx will not fix itself; only retry what might be transient.
      retry: (failures, error) =>
        failures < 2 &&
        !(error instanceof Error && "status" in error && Number(error.status) < 500),
      refetchOnWindowFocus: false,
    },
  },
});

const router = createBrowserRouter([
  // The components gallery exists in development builds only; production drops it.
  ...(import.meta.env.DEV
    ? [
        {
          path: "/gallery",
          lazy: async () => ({ Component: (await import("./gallery/Gallery")).Gallery }),
        },
      ]
    : []),
  { path: "*", element: <Placeholder /> },
]);

const root = document.getElementById("root");
if (root === null) {
  throw new Error("The page has no #root element.");
}
createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={queries}>
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </QueryClientProvider>
  </StrictMode>,
);
