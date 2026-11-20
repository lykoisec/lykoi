# 7. Portal stack

Date: 2026-11-20

## Status

Accepted. Settles the portal row that [ADR 0002](0002-initial-stack.md) left open.

## Context

The portal is the web client of the Lykoi API: sign in, first-run assistant, overview, incident queue, findings grouped by problem, inventory, a 360 view of each entity with a relationship graph, sources, tokens and the audit log. It follows `DESIGN.md` and is a client like the CLI and the MCP server: no private endpoint, no database access (CLAUDE.md, principle 1).

What the screens ask of the stack:

- **Keyboard and accessibility first.** Every list row is a control, lists move with `J` and `K`, panels and menus close on Esc and restore focus, dialogs trap focus, everything works without a mouse, and axe must report no violations.
- **Many independent data blocks.** Each block on a page loads, fails and retries on its own; imports and running jobs are polled while visible; filters, period and tabs live in the URL.
- **A typed contract.** The OpenAPI schema in `api/openapi.json` is the contract (ADR 0005). The portal should break at build time, not at run time, when the contract changes.
- **Untrusted text.** Fields marked `x-lykoi-untrusted` must always be rendered as text.
- **Few moving parts.** A solo maintainer, and a Docker Compose install that must start in minutes.

The portal sits behind a sign-in and serves one organisation. Server-side rendering gives it nothing: no SEO, no public pages, no first-paint pressure.

## Decision

### Shape and serving

- The portal is a **single-page application built to static files**. No server-side rendering and no Node.js at run time.
- The **API container serves it**: the portal at `/`, the API at `/v1`, with a fallback to `index.html` for client-side routes. One origin means the session cookie (`POST /v1/sessions`, `SameSite=Strict`) works without CORS, and no new service is added. The API Dockerfile gets a Node.js build stage; the final image does not contain Node.js.
- During development, the Vite dev server proxies `/v1` to a local API, so the origin rule holds there too.

### Libraries

| Concern | Choice | Why |
| --- | --- | --- |
| Language | TypeScript, `strict` | Types everywhere, as in the Python code. |
| UI | React | Largest ecosystem and contributor pool; coding agents produce it reliably. |
| Build | Vite | Fast, standard, static output. |
| Routing | React Router, library mode | Client routes only; URL search params hold filters, period and tabs. |
| Server state | TanStack Query | Caching, per-block loading and error states, retries and polling that pauses when the tab is hidden. |
| Accessible primitives | React Aria Components | Keyboard navigation, focus management, listboxes, menus, dialogs and tooltips with correct ARIA, unstyled so `DESIGN.md` styles them. |
| API client | `openapi-typescript` and `openapi-fetch` | Types generated from `api/openapi.json`; a small fetch wrapper with no runtime magic. |
| Styling | Plain CSS with the `DESIGN.md` tokens as custom properties, one CSS module per component | Tokens are already CSS variables; a utility framework would invite loose values. |
| Fonts | Space Grotesk and JetBrains Mono, self-hosted from `@fontsource` | No request to Google from a security tool. |
| Graph | Hand-written: SVG edges, real `<button>` nodes, deterministic column layout | No force simulation is needed (portal spec), and nodes stay focusable. |

Every dependency is pinned in the lockfile and listed in the pull request that adds it. Dependabot covers the `npm` ecosystem in `portal/`.

### Testing

- **Vitest** for logic: time and number formatting, middle truncation, the API client, permission checks.
- **Playwright** for end-to-end flows, keyboard-only runs and screenshots, against the real API loaded with the demo data. Screenshots are compared with the portal's own approved baselines, to catch regressions. The reference designs are compared by a person in each pull request, because they come from a different renderer and cannot match pixel for pixel. Playwright runs in its pinned container image, locally and in CI, so baselines are the same on every machine.
- **`@axe-core/playwright`** on every screen and state: no violations allowed.
- A test fixture with HTML in finding titles and raw log lines checks that untrusted text renders as text.

### Rules that come with it

- Never use `dangerouslySetInnerHTML`. A lint rule enforces it.
- No component library with its own visual style. React Aria provides behaviour; the look comes only from `DESIGN.md`.
- ESLint (with the React, hooks and jsx-a11y plugins) and Prettier run in CI next to `tsc --noEmit`.

## Options considered

- **SvelteKit in static mode with Bits UI.** Less code, routing and data loading built in, scoped CSS, small bundles. Rejected because its accessible primitives are less mature than React Aria, and keyboard and accessibility are the hardest part of this portal. Its contributor pool is also smaller, and Svelte 5's new syntax is still often mixed with the old one by coding agents.
- **Server-rendered HTML from the API (Jinja templates and htmx).** The fewest parts and no Node.js build. Rejected because the API process would render the portal instead of the portal being a client of the API, and the graph, panels and keyboard shortcuts would still need hand-written JavaScript.

## Consequences

- Node.js joins the toolchain for development and CI, and as a build stage of the API image. Python stays the only run-time language.
- React, React Router, TanStack Query and React Aria bring more dependencies and a larger bundle (roughly 150 KB compressed) than SvelteKit would. We accept this for a signed-in internal tool.
- The portal and the API ship in one image and one version, so they never drift apart.
- An API change that the portal does not follow fails the portal's type check in CI.
