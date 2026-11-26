// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { type Condition, groupConditions, summary } from "./Explanation";

let n = 0;
function condition(name: string, matched: string, extra: Partial<Condition> = {}): Condition {
  n += 1;
  return {
    name,
    matched,
    title: matched,
    finding_id: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
    time: `2026-11-26T13:${String(10 + n).padStart(2, "0")}:00Z`,
    source: "Wazuh",
    severity: "high",
    exploitation: null,
    ...extra,
  };
}

describe("an incident's evidence", () => {
  it("says a repeated event once, with how many times", () => {
    const tries = Array.from({ length: 13 }, () =>
      condition("Brute force", "Guessing credentials from 172.23.0.13"),
    );
    const [group] = groupConditions(tries);

    expect(group?.repeated).toBe(true);
    expect(group && summary(group)).toBe("13 times: Guessing credentials from 172.23.0.13");
    expect(group?.first).toBe(tries[0]?.time);
    expect(group?.last).toBe(tries[12]?.time);
  });

  it("puts exploited vulnerabilities first, then the most severe, then EPSS", () => {
    const vulns = [
      condition("Vulnerable host", "CVE-1 in perl", { severity: "critical" }),
      condition("Vulnerable host", "CVE-2 in zlib", {
        severity: "high",
        exploitation: { kev: false, ransomware: false, epss: 0.4 },
      }),
      condition("Vulnerable host", "CVE-2023-4911 in libc6", {
        severity: "high",
        exploitation: { kev: true, ransomware: false, epss: 0.73 },
      }),
      condition("Vulnerable host", "CVE-3 in apt", { severity: "high" }),
    ];
    const [group] = groupConditions(vulns);

    expect(group?.items.map((c) => c.matched)).toEqual([
      "CVE-2023-4911 in libc6",
      "CVE-1 in perl",
      "CVE-2 in zlib",
      "CVE-3 in apt",
    ]);
    expect(group && summary(group)).toBe("4 findings, 1 exploited in the wild");
  });

  it("keeps the groups in the order their evidence began", () => {
    const groups = groupConditions([
      condition("Brute force", "Guessing credentials from 203.0.113.9"),
      condition("Access", "Successful login from 203.0.113.9"),
      condition("Brute force", "Guessing credentials from 203.0.113.9"),
    ]);

    expect(groups.map((g) => g.name)).toEqual(["Brute force", "Access"]);
    expect(groups[1] && summary(groups[1])).toBe("Successful login from 203.0.113.9");
  });
});
