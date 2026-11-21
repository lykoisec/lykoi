// SPDX-License-Identifier: AGPL-3.0-or-later
/** Scopes and the access presets offered when creating a token (portal spec D12). */

export const SCOPES: { id: string; does: string }[] = [
  { id: "entities:read", does: "See the inventory and entity pages" },
  { id: "findings:read", does: "See findings" },
  { id: "incidents:read", does: "See incidents" },
  { id: "posture:read", does: "See the overview" },
  { id: "incidents:write", does: "Change incident status, merge and split entities" },
  { id: "sources:read", does: "See sources and runs" },
  { id: "sources:write", does: "Add, change and delete sources, run them, upload results" },
  { id: "tokens:admin", does: "Create and revoke tokens" },
  { id: "audit:read", does: "Read the audit log" },
];

const READ = ["entities:read", "findings:read", "incidents:read", "posture:read", "sources:read"];

export const PRESETS: { id: string; label: string; description: string; scopes: string[] }[] = [
  {
    id: "read",
    label: "Read-only",
    description:
      "Sees everything except tokens and the audit log. Changes nothing. Good for agents through MCP.",
    scopes: READ,
  },
  {
    id: "analyst",
    label: "Analyst",
    description: "Read-only, plus acknowledging and resolving incidents and merging entities.",
    scopes: [...READ, "incidents:write"],
  },
  {
    id: "admin",
    label: "Admin",
    description: "Everything, including sources, tokens and the audit log.",
    scopes: SCOPES.map((s) => s.id),
  },
  { id: "custom", label: "Custom", description: "Pick the scopes one by one.", scopes: [] },
];

/** The preset a set of scopes matches, or "Custom: …". */
export function accessOf(scopes: string[]): string {
  const sorted = [...scopes].sort().join(" ");
  const preset = PRESETS.find(
    (p) => p.id !== "custom" && [...p.scopes].sort().join(" ") === sorted,
  );
  return preset ? preset.label : `Custom: ${scopes.join(", ")}`;
}
