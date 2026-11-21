// SPDX-License-Identifier: AGPL-3.0-or-later
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The API serves the built portal on the same origin as /v1 (ADR 0007, ADR 0008).
// In development, Vite proxies /v1 to a local API so the session cookie works the same way.
const api = process.env.LYKOI_API_URL ?? "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/v1": { target: api, changeOrigin: false } },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
    assetsInlineLimit: 0, // every asset is a file, so the CSP needs no data: URLs
    rolldownOptions: {
      output: {
        // Libraries change less often than the portal: separate chunks stay cached across releases.
        codeSplitting: {
          groups: [
            {
              name: "react",
              test: /node_modules[\\/](react|react-dom|react-router|scheduler)[\\/]/,
            },
            {
              name: "react-aria",
              test: /node_modules[\\/](react-aria-components|react-aria|@react-aria|@react-stately|@react-types|@internationalized|@swc[\\/]helpers)[\\/]/,
            },
            { name: "query", test: /node_modules[\\/]@tanstack[\\/]/ },
          ],
        },
      },
    },
  },
  test: {
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    exclude: ["e2e/**", "node_modules/**"],
  },
});
