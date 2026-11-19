# portal

The Lykoi web portal will live here. Nothing is built yet.

What it will be:

- A client of the Lykoi REST API, like the CLI and the MCP server. It gets no private access to the database.
- For a single organisation: posture per domain, a 360 view of each asset, and the incident queue.
- Built to follow [DESIGN.md](../DESIGN.md): Night theme, design tokens as CSS variables, and the rules for security data.

The framework (React or SvelteKit) is still open. It will be chosen in an ADR in `docs/adr/` when work on the portal starts.
