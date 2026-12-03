// SPDX-License-Identifier: AGPL-3.0-or-later
/** A small fake of the /v1 API for the screen tests, with a session and sources that change. */
import type { Page, Route } from "@playwright/test";

import {
  ENTITY_FINDINGS,
  graphOf,
  ENTITY_LIST,
  FACETS,
  HOST_DETAIL,
  ENROLMENT,
  HOST_ID,
  MERGE,
  MERGED_ID,
  SUGGESTION,
  findingDetail,
  findingsFor,
  GROUPS,
  groupDetail,
  SEVERITY_COUNTS,
  AUDIT,
  INCIDENT,
  INCIDENT_ID,
  incidentDetail,
  PATH_INCIDENT_ID,
  pathIncidentDetail,
  POSTURE,
  RUNS,
  source,
  token,
  TOKENS,
  SOURCES,
  PROWLER_CONNECTOR,
  TRIVY_CONNECTOR,
  imported,
} from "./fixtures";
import connector from "./wazuh-connector.json" with { type: "json" };

export const TOKEN = "lykoi_test-token-for-the-fake-api";
export const RUNNER = "lykoi_runner-token-for-the-fake-api";

const ALL = [
  "audit:read",
  "entities:read",
  "findings:read",
  "incidents:read",
  "incidents:write",
  "posture:read",
  "sources:read",
  "sources:write",
  "tokens:admin",
];

export interface FakeOptions {
  signedIn?: boolean;
  scopes?: string[];
  failingSources?: number;
  /** A managed source in the middle of a scan. */
  scanningSource?: boolean;
  /** A failing source someone turned off: it must not raise the alarm. */
  disabledFailingSource?: boolean;
  /** The Trivy runner: not running until the page checks again, unless "connected". */
  trivyRunner?: "connected" | "not_running";
  prowlerRunner?: "connected" | "not_running";
  /** The Prowler runner answers, but its own check finds no AWS credentials. */
  prowlerNoCredentials?: boolean;
  /** Start with no sources at all, as a fresh install. */
  empty?: boolean;
  /** A source the demo loaded: nothing behind it to read. */
  demoSource?: boolean;
  /** KEV and EPSS, and a scan Lykoi ran: threat intelligence still uncovered. */
  cveFeedsOnly?: boolean;
  /** A Prowler source nothing has scanned for 27 days: its findings go in 3. */
  staleSource?: boolean;
}

function json(route: Route, status: number, body: unknown) {
  return route.fulfill({
    status,
    contentType: status >= 400 ? "application/problem+json" : "application/json",
    body: JSON.stringify(body),
  });
}

const unauthorized = {
  type: "about:blank",
  status: 401,
  title: "Unauthorized",
  detail: "A valid API token is required.",
};

export async function fakeApi(page: Page, options: FakeOptions = {}) {
  let signedIn = options.signedIn ?? false;
  let dismissed = false;
  let created = 0;
  let lastPassword = "";
  let incidentStatus = "open";
  let runnerChecks = 0;
  const uploads = new Map<string, { source: string; name: string; polls: number; bad: boolean }>();
  const tokens: Record<string, unknown>[] = TOKENS.map((t) => ({ ...t }));
  const sources: Record<string, unknown>[] = options.empty
    ? []
    : [
        ...SOURCES.map((s) => ({ ...s })),
        ...(options.scanningSource
          ? [
              source({
                id: "00000000-0000-4000-8000-0000000000e1",
                connector: "prowler",
                name: "AWS production",
                mode: "managed",
                status: "unknown",
                status_detail: null,
                config: {},
                secrets_stored: false,
                progress: { done: 1, running: 1, waiting: 0, total: 2, seconds_left: 240 },
              }),
            ]
          : []),
        ...Array.from({ length: options.failingSources ?? 0 }, (_, n) =>
          source({
            id: `00000000-0000-4000-8000-00000000f0${n}0`,
            name: `Wazuh EU ${n}`,
            status: "error",
            status_detail:
              "The Wazuh server API refused the user 'lykoi-reader' (HTTP 401). Check the user name and password.",
          }),
        ),
        ...(options.cveFeedsOnly
          ? [
              source({
                id: "00000000-0000-4000-8000-0000000000c1",
                connector: "intel",
                name: "Threat intelligence feeds",
                config: {},
                status_detail: "0 indicators, 1816 CVEs, 0 matches, 0 resolved",
              }),
              source({
                id: "00000000-0000-4000-8000-0000000000c2",
                connector: "trivy",
                name: "Images",
                mode: "managed",
                config: { images: ["nginx:1.27"] },
              }),
            ]
          : []),
        ...(options.demoSource
          ? [
              source({
                id: "00000000-0000-4000-8000-00000000d0e1",
                name: "Wazuh EU (demo)",
                demo: true,
              }),
            ]
          : []),
        ...(options.staleSource
          ? [
              source({
                id: "00000000-0000-4000-8000-00000000057a",
                connector: "prowler",
                name: "AWS production",
                mode: "managed",
                config: { regions: [] },
                last_run_at: "2026-10-25T09:00:00Z",
                last_success_at: "2026-10-25T09:00:00Z",
                findings_expire_at: "2026-11-24T09:00:00Z",
                live: null,
              }),
            ]
          : []),
        ...(options.disabledFailingSource
          ? [
              source({
                id: "00000000-0000-4000-8000-00000000f0d0",
                name: "Old Wazuh",
                enabled: false,
                status: "error",
                status_detail: "The Wazuh server API did not answer.",
              }),
            ]
          : []),
      ];
  const scopes = options.scopes ?? ALL;
  const me = () => ({
    token_id: "00000000-0000-4000-8000-000000000001",
    name: "maria-soc",
    kind: "user",
    scopes,
    connector: null,
    expires_at: null,
    session_ends_at: "2026-11-20T13:33:40Z",
  });

  await page.route("**/health", (route) => json(route, 200, { status: "ok", version: "0.1.0" }));
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/v1/sessions" && request.method() === "POST") {
      const token = (request.postDataJSON() as { token: string }).token;
      if (token === RUNNER) {
        return json(route, 403, {
          type: "about:blank",
          status: 403,
          title: "Forbidden",
          detail: "Runner tokens cannot sign in to the portal.",
        });
      }
      if (token !== TOKEN) {
        return json(route, 401, unauthorized);
      }
      signedIn = true;
      return json(route, 201, me());
    }
    if (path === "/v1/sessions/current" && request.method() === "DELETE") {
      signedIn = false;
      return route.fulfill({ status: 204 });
    }
    if (!signedIn) {
      return json(route, 401, unauthorized);
    }
    if (path === "/v1/me") {
      return json(route, 200, me());
    }
    if (path === "/v1/posture") {
      if (!options.cveFeedsOnly) return json(route, 200, POSTURE);
      const domains = POSTURE.domains.map((d) =>
        d.domain === "threat_intel" ? { ...d, covered: false } : d,
      );
      return json(route, 200, { ...POSTURE, domains });
    }
    if (path === "/v1/incidents") {
      const wanted = new URL(request.url()).searchParams.getAll("status");
      const statuses = wanted.length ? wanted : ["open", "acknowledged"];
      const items = statuses.includes(incidentStatus)
        ? [{ ...INCIDENT, status: incidentStatus }]
        : [];
      return json(route, 200, { items, next_cursor: null, total: items.length });
    }
    if (path === `/v1/incidents/${PATH_INCIDENT_ID}`) {
      return json(route, 200, pathIncidentDetail());
    }
    if (path === `/v1/incidents/${INCIDENT_ID}`) {
      if (request.method() === "PATCH") {
        incidentStatus = String((request.postDataJSON() as { status: string }).status);
      }
      return json(route, 200, incidentDetail(incidentStatus));
    }
    if (path === "/v1/tokens" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      const made = token({
        id: "00000000-0000-4000-8000-0000000002b1",
        name: body.name,
        scopes: body.scopes,
        expires_at: body.expires_at ?? null,
        last_used_at: null,
        created_at: "2026-11-21T12:00:00Z",
      });
      tokens.unshift(made);
      return json(route, 201, {
        ...made,
        token: "lykoi_ShownOnceForTheTestToken0123456789abcdefgh",
      });
    }
    if (path === "/v1/tokens") {
      return json(route, 200, { items: tokens, next_cursor: null });
    }
    if (path.startsWith("/v1/tokens/") && request.method() === "DELETE") {
      const found = tokens.find((t) => t.id === path.slice("/v1/tokens/".length));
      if (found) found.revoked_at = "2026-11-21T12:00:00Z";
      return route.fulfill({ status: 204 });
    }
    if (path === "/v1/audit") {
      const outcome = new URL(request.url()).searchParams.get("outcome");
      return json(route, 200, {
        items: AUDIT.filter((a) => !outcome || a.outcome === outcome),
        next_cursor: null,
      });
    }
    if (path === "/v1/connectors") {
      return json(route, 200, [connector, TRIVY_CONNECTOR, PROWLER_CONNECTOR]);
    }
    if (path === "/v1/runners") {
      runnerChecks += 1;
      const trivyUp = options.trivyRunner === "connected" || runnerChecks > 1;
      return json(route, 200, [
        {
          connector: "prowler",
          state: options.prowlerRunner ?? "not_running",
          last_seen_at: options.prowlerRunner === "connected" ? "2026-11-21T11:59:50Z" : null,
          token_id: null,
          token_name: "prowler runner",
          problem: options.prowlerNoCredentials
            ? "The Prowler runner has no AWS credentials. Give it a read-only role or mount a read-only profile (runners/README.md)."
            : null,
          checked_at: options.prowlerNoCredentials ? "2026-11-21T11:59:00Z" : null,
        },
        {
          connector: "trivy",
          state: trivyUp ? "connected" : "not_running",
          last_seen_at: trivyUp ? "2026-11-21T11:59:50Z" : null,
          token_id: null,
          token_name: "trivy runner",
        },
      ]);
    }
    if (path === "/v1/sources" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      created += 1;
      lastPassword = String((body.secrets as Record<string, string>)?.manager_password ?? "");
      const made = source({
        id: `00000000-0000-4000-8000-0000000001${String(created).padStart(2, "0")}`,
        connector: body.connector,
        mode: body.mode,
        name: body.name,
        schedule:
          body.schedule ??
          (body.mode === "managed"
            ? {
                kind: "at",
                time: "03:00",
                days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                timezone: "UTC",
              }
            : { kind: "every", minutes: 15 }),
        config: body.config,
        status: "unknown",
        status_detail: null,
        last_run_at: null,
        last_success_at: null,
      });
      sources.push(made);
      return json(route, 201, made);
    }
    if (path === "/v1/sources") {
      return json(route, 200, { items: sources, next_cursor: null });
    }
    const importPoll = /^\/v1\/imports\/([^/]+)$/.exec(path);
    if (importPoll) {
      const found = uploads.get(importPoll[1] ?? "");
      if (!found) return json(route, 404, { type: "about:blank", status: 404, title: "Not Found" });
      found.polls += 1;
      const status = found.polls < 2 ? "processing" : found.bad ? "failed" : "done";
      if (status === "done") {
        const owner = sources.find((s) => s.id === found.source);
        if (owner) Object.assign(owner, { status: "ok", last_success_at: "2026-11-21T11:59:05Z" });
      }
      return json(route, 200, imported(importPoll[1] ?? "", found.source, found.name, status));
    }
    const one = /^\/v1\/sources\/([^/]+)(\/.*)?$/.exec(path);
    if (one) {
      const [, id, rest] = one;
      // As the API: an ID that is not a UUID fails validation before any lookup.
      if (!/^[0-9a-f-]{36}$/.test(id ?? ""))
        return json(route, 422, {
          type: "about:blank",
          status: 422,
          title: "Unprocessable Content",
        });
      const found = sources.find((s) => s.id === id);
      if (!found) return json(route, 404, { type: "about:blank", status: 404, title: "Not Found" });
      if (!rest && request.method() === "PATCH") {
        const body = request.postDataJSON() as Record<string, unknown>;
        const secrets = body.secrets as Record<string, string> | undefined;
        if (secrets?.manager_password) lastPassword = secrets.manager_password;
        Object.assign(found, { ...body, secrets: undefined, secrets_stored: true });
        return json(route, 200, found);
      }
      if (!rest && request.method() === "DELETE") {
        sources.splice(sources.indexOf(found), 1);
        return route.fulfill({ status: 204 });
      }
      if (!rest) return json(route, 200, found);
      if (rest === "/enrolment") return json(route, 200, ENROLMENT);
      if (rest === "/test") {
        if (lastPassword === "wrong") {
          return json(route, 200, {
            ok: false,
            code: "auth",
            detail:
              "The Wazuh server API refused the user 'lykoi-reader' (HTTP 401). Check the user name and password.",
            source_version: null,
            supported_source_versions: ">=4.8,<5",
          });
        }
        Object.assign(found, { status: "ok", status_detail: null });
        return json(route, 200, {
          ok: true,
          code: "ok",
          detail: "Wazuh server API 4.14.9, indexer 7.10.2.",
          source_version: "4.14.9",
          supported_source_versions: ">=4.8,<5",
        });
      }
      if (rest === "/imports" && request.method() === "POST") {
        const body = request.postDataBuffer()?.toString("latin1") ?? "";
        const name = /filename="([^"]*)"/.exec(body)?.[1] ?? "upload";
        const importId = `00000000-0000-4000-8000-0000000002${String(uploads.size).padStart(2, "0")}`;
        uploads.set(importId, { source: id ?? "", name, polls: 0, bad: name.startsWith("bad") });
        return json(route, 202, imported(importId, id ?? "", name, "received"));
      }
      if (rest === "/runs" && request.method() === "POST") {
        const kind = found.mode === "managed" ? "run" : "collect";
        return json(route, 202, {
          ...RUNS[0],
          kind,
          status: "queued",
          result: null,
          finished_at: null,
        });
      }
      if (rest === "/runs") return json(route, 200, { items: RUNS, next_cursor: null });
    }
    const search = new URL(request.url()).searchParams;
    const notFound = { type: "about:blank", status: 404, title: "Not Found" };
    if (path === "/v1/entities/facets") {
      return json(route, 200, FACETS);
    }
    if (path === "/v1/entities" && search.get("source_id")) {
      return json(route, 200, { items: [], next_cursor: null, total: 447 });
    }
    if (path === "/v1/entities") {
      const kind = search.get("kind");
      const q = search.get("q");
      const items = ENTITY_LIST.filter(
        (e) => (!kind || e.kind === kind) && (!q || String(e.display_name).includes(q)),
      );
      return json(route, 200, { items, next_cursor: null, total: items.length });
    }
    const entity = /^\/v1\/entities\/([^/]+)(\/.*)?$/.exec(path);
    if (entity) {
      const [, id, rest] = entity;
      if (rest === "/graph") {
        const graph = graphOf(id ?? "", Number(search.get("depth") ?? "1"));
        return graph ? json(route, 200, graph) : json(route, 404, notFound);
      }
      const known = id === HOST_ID || id === MERGED_ID;
      if (!known) return json(route, 404, notFound);
      if (!rest) return json(route, 200, HOST_DETAIL);
      if (rest === "/findings") {
        const rank = ["info", "low", "medium", "high", "critical"];
        const items =
          search.get("sort") === "worst"
            ? [...ENTITY_FINDINGS].sort(
                (a, b) => rank.indexOf(b.severity) - rank.indexOf(a.severity),
              )
            : ENTITY_FINDINGS;
        return json(route, 200, { items, next_cursor: null, total: 254 });
      }
      if (rest === "/merges") return json(route, 200, [MERGE]);
      if (rest === "/merge-suggestions") return json(route, 200, dismissed ? [] : [SUGGESTION]);
      if (rest.endsWith("/dismiss")) {
        dismissed = true;
        return route.fulfill({ status: 204 });
      }
    }
    if (path === "/v1/findings/groups") {
      const severities = search.getAll("severity");
      const items = GROUPS.filter((g) => !severities.length || severities.includes(g.severity));
      return json(route, 200, {
        items,
        next_cursor: null,
        total: items.length,
        severity_counts: SEVERITY_COUNTS,
      });
    }
    if (path.startsWith("/v1/findings/groups/")) {
      const detail = groupDetail(decodeURIComponent(path.slice("/v1/findings/groups/".length)));
      return detail ? json(route, 200, detail) : json(route, 404, notFound);
    }
    if (path === "/v1/findings" && search.get("source_id")) {
      return json(route, 200, { items: [], next_cursor: null, total: 10385 });
    }
    if (path === "/v1/findings") {
      const items = findingsFor(search.get("problem_key") ?? "");
      return json(route, 200, { items, next_cursor: null, total: items.length });
    }
    if (path.startsWith("/v1/findings/")) {
      const detail = findingDetail(path.slice("/v1/findings/".length));
      return detail ? json(route, 200, detail) : json(route, 404, notFound);
    }
    return json(route, 404, { type: "about:blank", status: 404, title: "Not Found" });
  });
}
