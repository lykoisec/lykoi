# portal

The Lykoi web portal: a client of the Lykoi REST API, like the CLI and the MCP server. It gets no private access to the database.

Stack, from [ADR 0007](../docs/adr/0007-portal-stack.md): a React single-page application built with Vite, with React Router, TanStack Query and React Aria Components, typed from `api/openapi.json`. The API container serves the built files on the same origin as `/v1`, and the portal signs in with a session cookie ([ADR 0008](../docs/adr/0008-portal-sessions.md)). Everything visual follows [DESIGN.md](../DESIGN.md); the tokens are in `src/styles/tokens.css`.

What exists today: the foundations (tokens, fonts, the typed API client, formatting helpers) and the components, shown with every state at `/gallery` in development. The screens come next.

## Work on it

Node 24 or newer.

```sh
cd portal
npm ci
npm run dev          # http://127.0.0.1:5173, with /v1 proxied to the API on 127.0.0.1:8000
```

Start the API first, for example with the demo (`deploy/README.md`), and sign in with the demo token. Set `LYKOI_API_URL` to proxy to another address.

| Command                   | What it does                                                                                                                           |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run typecheck`       | TypeScript, strict                                                                                                                     |
| `npm run lint`            | ESLint (React, hooks, jsx-a11y, no HTML rendering) and Prettier                                                                        |
| `npm test`                | Vitest                                                                                                                                 |
| `npm run build`           | Type check, then build to `dist/`                                                                                                      |
| `npm run test:e2e:docker` | Playwright in its pinned image: axe, keyboard-only checks and screenshots. Add `-- --update-snapshots` after an approved visual change |
| `npm run api:types`       | Regenerate `src/api/schema.d.ts` after the API changes `api/openapi.json`                                                              |

## Rules

- Data comes only from the public API through `src/api/client.ts`. Writes carry the `Lykoi-CSRF` header.
- Text from sources is untrusted: render it as text. `dangerouslySetInnerHTML` and `innerHTML` fail the lint.
- Colours, fonts, sizes and curves come from the CSS variables in `src/styles/tokens.css`, never loose values.
- Times: relative in lists, ISO 8601 UTC in details. Numbers and plurals with `Intl`. Long values cut in the middle, IPs never (`src/lib/format.ts`).

## Screenshots

Screenshot baselines live in `e2e/__screenshots__` and are made inside the pinned Playwright image, so they match on every machine and in CI. Compare a changed screen with its reference design in `private/portal-design/png/` by eye, then update the baseline. The reference designs come from a different renderer and are not compared pixel by pixel.
