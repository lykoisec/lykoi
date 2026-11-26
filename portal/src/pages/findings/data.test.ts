// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import type { Schemas } from "../../api/client";
import { affectedEntities, standingSummary } from "./data";

function finding(entity: string, kind: "host" | "container_image", status: string, time: string) {
  return {
    status,
    time,
    entities: [{ id: entity, kind, display_name: entity, role: "affected" }],
  } as unknown as Schemas["FindingOut"];
}

describe("where a problem stands on each entity", () => {
  // Newest first, as the API lists them: the host was patched, the image was not.
  const findings = [
    finding("web-01", "host", "resolved", "2026-11-26T16:40:00Z"),
    finding("web-01", "host", "resolved", "2026-11-26T13:29:00Z"),
    finding("debian:12.0", "container_image", "new", "2026-11-26T13:28:00Z"),
  ];

  it("puts what is still open first, and says what was fixed", () => {
    const entities = affectedEntities(findings);

    expect(entities.map((e) => [e.display_name, e.status])).toEqual([
      ["debian:12.0", "open"],
      ["web-01", "resolved"],
    ]);
    expect(standingSummary(entities)).toBe("Open on 1 image; resolved on 1 host");
  });

  it("keeps an entity open while any of its findings is", () => {
    const reopened = [finding("web-01", "host", "new", "2026-11-26T17:00:00Z"), ...findings];
    const host = affectedEntities(reopened).find((e) => e.display_name === "web-01");
    expect(host?.status).toBe("open");
  });
});
