# portal

The Lykoi web portal will live here. Nothing is built yet.

What it will be:

- A client of the Lykoi REST API, like the CLI and the MCP server. It gets no private access to the database.
- For a single organisation: posture per domain, a 360 view of each asset, and the incident queue.
- Built to follow [DESIGN.md](../DESIGN.md): Night theme, design tokens as CSS variables, and the rules for security data.

Stack, from [ADR 0007](../docs/adr/0007-portal-stack.md): a React single-page application built with Vite, with React Router, TanStack Query and React Aria Components, typed from `api/openapi.json`. The API container serves the built files on the same origin as `/v1`.
