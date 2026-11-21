// SPDX-License-Identifier: AGPL-3.0-or-later
/** How a problem key reads to people (keys come from lykoi.core.problems). */
import type { Schemas } from "../../api/client";

export type Group = Schemas["FindingGroupOut"];

/** "CVE-2024-6387", "GHSA-4xh5-x5gv-qwph", "rule 40112", "check 28500". */
export function problemId(group: Pick<Group, "key" | "kind">): string {
  if (group.kind === "vulnerability") {
    // cve:CVE-… or advisory:GHSA-…
    return group.key.slice(group.key.indexOf(":") + 1);
  }
  const parts = group.key.split(":");
  const last = parts[parts.length - 1] ?? group.key;
  if (group.kind === "rule") {
    return `rule ${last}`;
  }
  if (group.kind === "check") {
    return `check ${last}`;
  }
  return "";
}

export function problemPath(key: string): string {
  return `/findings/groups/${encodeURIComponent(key)}`;
}
