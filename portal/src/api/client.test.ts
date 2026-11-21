// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { ApiError, createApi, CSRF_HEADER, signIn, unwrap } from "./client";

function recorder(status: number, body: unknown) {
  const requests: Request[] = [];
  const fetchImpl = async (input: RequestInfo | URL): Promise<Response> => {
    requests.push(input as Request);
    return new Response(JSON.stringify(body), {
      status,
      headers: {
        "content-type": status >= 400 ? "application/problem+json" : "application/json",
      },
    });
  };
  return { requests, api: createApi("http://lykoi.test", fetchImpl) };
}

describe("the API client", () => {
  it("sends the CSRF header on writes only, and the cookie on every call", async () => {
    const { requests, api } = recorder(200, { items: [], next_cursor: null });

    await api.GET("/v1/sources");
    await api.POST("/v1/sources/{source_id}/runs", {
      params: { path: { source_id: "00000000-0000-4000-8000-000000000000" } },
    });

    expect(requests[0]?.headers.get(CSRF_HEADER)).toBeNull();
    expect(requests[1]?.headers.get(CSRF_HEADER)).toBe("1");
    expect(requests.every((r) => r.credentials === "same-origin")).toBe(true);
  });

  it("turns problem documents into ApiError", async () => {
    const problem = {
      type: "about:blank",
      status: 403,
      title: "Forbidden",
      detail: "This token lacks the entities:read scope.",
    };
    const { api } = recorder(403, problem);

    const call = async () => unwrap(await api.GET("/v1/entities"));

    await expect(call()).rejects.toThrow(ApiError);
    await expect(call()).rejects.toMatchObject({ status: 403, problem });
  });

  it("signs in by posting the token once", async () => {
    const { requests, api } = recorder(201, {
      token_id: "t",
      name: "me",
      kind: "user",
      scopes: [],
    });

    const me = await signIn("lykoi_example", api);

    expect(me.name).toBe("me");
    expect(requests[0]?.method).toBe("POST");
    expect(new URL(requests[0]?.url ?? "").pathname).toBe("/v1/sessions");
    expect(requests[0]?.headers.get(CSRF_HEADER)).toBe("1");
    expect(await requests[0]?.clone().json()).toEqual({ token: "lykoi_example" });
  });
});
