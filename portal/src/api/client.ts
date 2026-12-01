// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The portal's only way to the data: the public /v1 API, typed from api/openapi.json.
 *
 * Signed in, the browser sends the httpOnly session cookie on every call
 * (ADR 0008). Writes also carry the Lykoi-CSRF header. The page never holds a
 * token after sign-in.
 */
import createClient, { type Middleware } from "openapi-fetch";

import type { components, paths } from "./schema";

export type Schemas = components["schemas"];
export type Problem = Schemas["Problem"];

export const CSRF_HEADER = "Lykoi-CSRF";
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/** An RFC 9457 problem from the API. Its text comes from Lykoi, never from a source. */
export class ApiError extends Error {
  readonly problem: Problem;

  constructor(problem: Problem) {
    super(problem.detail ?? problem.title);
    this.name = "ApiError";
    this.problem = problem;
  }

  get status(): number {
    return this.problem.status;
  }
}

/** Nothing is at the address: gone (404), or an ID that is not one, which the API refuses
 * before any lookup (422). A page shows "not found" for both, not an outage. */
export function isMissing(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 404 || error.status === 422);
}

const csrf: Middleware = {
  onRequest({ request }) {
    if (!SAFE_METHODS.has(request.method)) {
      request.headers.set(CSRF_HEADER, "1");
    }
    return request;
  },
};

export function createApi(baseUrl = "", fetchImpl: typeof fetch = globalThis.fetch) {
  const client = createClient<paths>({
    baseUrl,
    credentials: "same-origin",
    fetch: (request) => fetchImpl(request),
  });
  client.use(csrf);
  return client;
}

export type Api = ReturnType<typeof createApi>;

export const api: Api = createApi();

function isProblem(value: unknown): value is Problem {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { status?: unknown }).status === "number" &&
    typeof (value as { title?: unknown }).title === "string"
  );
}

/** The data of a call, or an ApiError built from its problem document. */
export function unwrap<T>(result: { data?: T; error?: unknown; response: Response }): T {
  if (result.response.ok && result.error === undefined) {
    return result.data as T;
  }
  if (isProblem(result.error)) {
    throw new ApiError(result.error);
  }
  throw new ApiError({
    type: "about:blank",
    status: result.response.status,
    title: result.response.statusText || "The request failed",
  });
}

/** Exchange a token for a session cookie. The token is sent once and not kept. */
export async function signIn(token: string, client: Api = api): Promise<Schemas["Me"]> {
  return unwrap(await client.POST("/v1/sessions", { body: { token } }));
}

export async function signOut(client: Api = api): Promise<void> {
  unwrap(await client.DELETE("/v1/sessions/current"));
}
