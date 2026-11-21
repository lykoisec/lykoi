// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import {
  formatDate,
  formatNumber,
  isIp,
  isoUtc,
  plural,
  relativeTime,
  truncateMiddle,
} from "./format";

const NOW = new Date("2026-11-21T12:00:00Z");

describe("numbers and plurals", () => {
  it("groups thousands and picks the plural", () => {
    expect(formatNumber(10385)).toBe("10,385");
    expect(plural(1, "host")).toBe("1 host");
    expect(plural(0, "host")).toBe("0 hosts");
    expect(plural(1200, "entity", "entities")).toBe("1,200 entities");
  });
});

describe("times", () => {
  it("writes calendar dates in UTC", () => {
    expect(formatDate("2027-02-18T23:30:00-05:00")).toBe("Feb 19, 2027");
  });

  it("is ISO 8601 in UTC in details", () => {
    expect(isoUtc("2026-11-21T13:00:00+01:00")).toBe("2026-11-21T12:00:00Z");
  });

  it("is relative in lists, on the board's scale", () => {
    expect(relativeTime("2026-11-21T11:59:30Z", NOW)).toBe("Just now");
    expect(relativeTime("2026-11-21T11:48:00Z", NOW)).toBe("12 min ago");
    expect(relativeTime("2026-11-21T09:46:00Z", NOW)).toBe("2 h ago");
    expect(relativeTime("2026-11-20T10:00:00Z", NOW)).toBe("Yesterday");
    expect(relativeTime("2026-11-19T10:00:00Z", NOW)).toBe("2 days ago");
    expect(relativeTime("2026-11-13T10:00:00Z", NOW)).toBe("Nov 13");
    expect(relativeTime("2025-12-30T10:00:00Z", NOW)).toBe("Dec 30, 2025");
    expect(relativeTime("2026-11-21T12:03:00Z", NOW)).toBe("In 3 min");
  });
});

describe("middle truncation", () => {
  const host = "srv-batch-reporting-nightly-reconciliation-worker-007-eu-west-1";

  it("keeps both ends of long values", () => {
    const cut = truncateMiddle(host, 24);
    expect(Array.from(cut)).toHaveLength(24);
    expect(cut.startsWith("srv-batch-re")).toBe(true);
    expect(cut.endsWith("-eu-west-1")).toBe(true);
    expect(cut).toContain("…");
    expect(truncateMiddle("web-prod-03", 24)).toBe("web-prod-03");
  });

  it("never cuts an IP address", () => {
    const ipv6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
    expect(isIp(ipv6)).toBe(true);
    expect(isIp("203.0.113.45")).toBe(true);
    expect(isIp("10.20.0.0/16")).toBe(true);
    expect(isIp("web-prod-03")).toBe(false);
    expect(isIp("CVE-2024-6387")).toBe(false);
    expect(truncateMiddle(ipv6, 12)).toBe(ipv6);
  });

  it("never splits a character", () => {
    expect(truncateMiddle("김민준김민준김민준김민준", 7)).toBe("김민준…김민준");
  });
});
