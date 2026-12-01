// SPDX-License-Identifier: AGPL-3.0-or-later
/** Demo-shaped API responses for the screen tests. Invented data, like the demo itself. */

export const NOW = new Date("2026-11-21T12:00:00Z");
export const HOSTILE = "<img src=x onerror=alert(1)>";
const SOURCE = "00000000-0000-4000-8000-0000000000a1";
const HOST = "00000000-0000-4000-8000-0000000000b1";
const IP = "00000000-0000-4000-8000-0000000000b2";
const LONG = "00000000-0000-4000-8000-0000000000b3";

export function source(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: SOURCE,
    connector: "wazuh",
    name: "Wazuh (demo)",
    mode: "connect",
    enabled: true,
    status: "ok",
    status_detail: "10526 records, 447 entities, 10385 new and 0 updated findings",
    schedule: { kind: "every", minutes: 15 },
    last_run_at: "2026-11-21T11:58:00Z",
    last_success_at: "2026-11-21T11:58:00Z",
    config: {
      manager_url: "https://wazuh.demo.invalid:55000/",
      indexer_url: "https://wazuh.demo.invalid:9200/",
      manager_username: "lykoi-reader",
      indexer_username: "lykoi-reader",
      instance: "wazuh-demo",
      verify_tls: true,
      // Not a real certificate: the page only has to count it, never show it.
      ca_cert_pem: "-----BEGIN CERTIFICATE-----\nTUlJQmZha2U=\n-----END CERTIFICATE-----\n",
    },
    secrets_stored: true,
    live: { every_seconds: 30, last_success_at: "2026-11-21T11:59:30Z", error: null },
    ...overrides,
  };
}

export const SOURCES = [source()];

export const RUNS = [
  {
    id: "00000000-0000-4000-8000-0000000000e1",
    source_id: SOURCE,
    kind: "collect",
    status: "succeeded",
    params: {},
    attempts: 1,
    created_at: "2026-11-21T11:57:50Z",
    started_at: "2026-11-21T11:57:50Z",
    finished_at: "2026-11-21T11:58:00Z",
    error: null,
    result: {
      records: 10526,
      skipped: 0,
      entities: 447,
      findings_new: 10385,
      findings_updated: 0,
      relationships: 141,
    },
  },
];

export const GROUPS = [
  {
    key: "cve:CVE-2023-38408",
    kind: "vulnerability",
    title: "CVE-2023-38408",
    severity: "critical",
    findings: 1,
    entities: 1,
    entities_by_kind: { host: 1 },
    first_seen: "2026-11-17T09:00:00Z",
    last_seen: "2026-11-17T09:00:00Z",
    sources: ["Wazuh (demo)"],
    // OpenSSH's ssh-agent flaw: in CISA KEV, with a high EPSS (ADR 0017).
    exploitation: {
      kev: true,
      kev_added: "2026-10-01",
      ransomware: false,
      epss: 0.83,
      epss_percentile: 0.99,
    },
  },
  {
    key: "wazuh:rule:40112",
    kind: "rule",
    title: "Multiple authentication failures followed by a success.",
    severity: "high",
    findings: 1,
    entities: 1,
    entities_by_kind: { host: 1 },
    first_seen: "2026-11-21T09:46:52Z",
    last_seen: "2026-11-21T09:46:52Z",
    sources: ["Wazuh (demo)"],
  },
  {
    key: "wazuh:rule:100200",
    kind: "rule",
    title: `Web request with a suspicious user agent: ${HOSTILE}`,
    severity: "high",
    findings: 1,
    entities: 1,
    entities_by_kind: { host: 1 },
    first_seen: "2026-11-21T09:26:00Z",
    last_seen: "2026-11-21T09:26:00Z",
    sources: ["Wazuh (demo)"],
  },
  {
    key: "wazuh:check:cis_ubuntu24-04:28500",
    kind: "check",
    title: "Ensure SSH root login is disabled.",
    severity: "medium",
    findings: 31,
    entities: 31,
    entities_by_kind: { host: 31 },
    first_seen: "2026-11-21T06:00:00Z",
    last_seen: "2026-11-21T06:00:00Z",
    sources: ["Wazuh (demo)"],
  },
  {
    key: "wazuh:rule:510",
    kind: "rule",
    title: "Host-based anomaly detection event (rootcheck).",
    severity: "medium",
    findings: 5978,
    entities: 46,
    entities_by_kind: { host: 46 },
    first_seen: "2026-11-14T13:00:00Z",
    last_seen: "2026-11-21T11:31:00Z",
    sources: ["Wazuh (demo)"],
  },
];

export const SEVERITY_COUNTS = {
  unknown: 0,
  informational: 0,
  low: 1,
  medium: 21,
  high: 12,
  critical: 1,
  fatal: 0,
};

export function groupDetail(key: string) {
  const group = GROUPS.find((g) => g.key === key);
  return group
    ? {
        ...group,
        description:
          key === "wazuh:rule:100200"
            ? null
            : "What the source says this problem is, in its own words.",
        // Markdown as Prowler writes it, with HTML that must stay text.
        remediation: key.includes("check")
          ? "Set **PermitRootLogin no** in `sshd_config`.\n" +
            "- Restart sshd\n" +
            '- Never paste <img src=x onerror="alert(1)"> into the config'
          : null,
        references: key.startsWith("cve:")
          ? [`https://nvd.nist.gov/vuln/detail/${key.slice(4)}`]
          : [],
      }
    : null;
}

const ENTITIES = {
  host: { id: HOST, kind: "host", display_name: "web-prod-03", role: "affected" },
  ip: { id: IP, kind: "ip", display_name: "203.0.113.45", role: "actor" },
  long: {
    id: LONG,
    kind: "host",
    display_name: "srv-batch-reporting-nightly-reconciliation-worker-007-eu-west-1",
    role: "affected",
  },
};

export const FINDING_ID = "00000000-0000-4000-8000-0000000000c1";

export function findingsFor(key: string) {
  const group = GROUPS.find((g) => g.key === key);
  if (!group) return [];
  return [
    {
      id: FINDING_ID,
      time: group.last_seen,
      last_seen: group.last_seen,
      source_id: SOURCE,
      source_name: "Wazuh (demo)",
      class_uid: 2004,
      category_uid: 2,
      severity: group.severity,
      title: group.title,
      problem_key: key,
      status: "new",
      entity_ids: [HOST, IP],
      entities: key === "wazuh:rule:100200" ? [ENTITIES.ip, ENTITIES.host] : [ENTITIES.long],
    },
  ];
}

export const OWN_SCAN_FINDING_ID = "00000000-0000-4000-8000-0000000005c1";

export function findingDetail(id: string) {
  if (id !== FINDING_ID && id !== OWN_SCAN_FINDING_ID) return null;
  const [finding] = findingsFor("wazuh:rule:100200");
  const own =
    id === OWN_SCAN_FINDING_ID
      ? {
          id,
          status: "suppressed",
          own_scan_job_id: "00000000-0000-4000-8000-0000000005c2",
        }
      : {};
  return {
    ...finding,
    ...own,
    ocsf: {
      class_uid: 2004,
      severity_id: 4,
      time: 1795269204931,
      finding_info: { uid: "alert:1795100005.39595", title: finding?.title },
      raw_data: `203.0.113.45 - - "GET /login HTTP/1.1" 200 512 "-" "${HOSTILE}"`,
      metadata: { product: { name: "Wazuh" }, version: "1.5.0" },
    },
  };
}

// Entities

export const HOST_ID = "00000000-0000-4000-8000-0000000000b1";
export const OLD_HOST_ID = "00000000-0000-4000-8000-0000000000b9";
export const MERGED_ID = "00000000-0000-4000-8000-0000000000b8";
const IPV6 = "2001:db8:85a3::8a2e:370:7334";

function summary(
  id: string,
  kind: string,
  name: string,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    id,
    kind,
    display_name: name,
    risk_score: 0,
    first_seen: "2026-11-09T12:00:00Z",
    last_seen: "2026-11-21T11:59:00Z",
    sources: ["Wazuh (demo)"],
    open_findings: 0,
    worst_severity: null,
    ...extra,
  };
}

export const ENTITY_LIST = [
  summary(HOST_ID, "host", "web-prod-03", {
    open_findings: 254,
    worst_severity: "high",
    risk_score: 85,
  }),
  summary(
    "00000000-0000-4000-8000-0000000000b3",
    "host",
    "srv-batch-reporting-nightly-reconciliation-worker-007-eu-west-1",
    { open_findings: 255, worst_severity: "high" },
  ),
  summary("00000000-0000-4000-8000-0000000000b4", "ip", IPV6),
  summary("00000000-0000-4000-8000-0000000000b5", "user", "김민준", {
    open_findings: 3,
    worst_severity: "high",
  }),
  summary(OLD_HOST_ID, "host", "web-prod-03", { last_seen: "2026-11-09T12:00:00Z" }),
];

export const FACETS = { total: 447, kinds: { host: 47, ip: 302, user: 4, service: 94 } };

export const WAZUH_LINK = {
  label: "See in Wazuh",
  url: "https://wazuh-dashboard.demo.invalid/app/endpoints-summary#/agents?tab=welcome&agent=003",
  source_name: "Wazuh (demo)",
};

export const ENROLMENT = {
  commands: [
    {
      platform: "Debian or Ubuntu",
      language: "sh",
      command:
        "sudo apt-get update &&\nsudo env WAZUH_MANAGER=wazuh.demo.invalid WAZUH_REGISTRATION_PASSWORD=Demo-enrol-1 apt-get install -y wazuh-agent=4.14.11-1",
    },
    {
      platform: "Windows (PowerShell as administrator)",
      language: "powershell",
      command: "& {\n  msiexec.exe /i $msi /q WAZUH_MANAGER='wazuh.demo.invalid'\n}",
    },
  ],
  notes: [
    "The machine needs to reach the manager on TCP 1514 and 1515. The commands hold the enrolment password: share them as you would the password.",
  ],
};

export const HOST_DETAIL = {
  ...ENTITY_LIST[0],
  external_links: [WAZUH_LINK],
  identifiers: [
    { scheme: "wazuh_agent", value: "wazuh-demo:003", strength: "strong" },
    { scheme: "hostname", value: "web-prod-03", strength: "weak" },
  ],
  attributes: { os: "Ubuntu 24.04.1 LTS" },
  risk: [],
  relationships: [
    {
      kind: "has_ip",
      direction: "outgoing",
      entity: summary("00000000-0000-4000-8000-0000000000c2", "ip", "10.20.1.13"),
      first_seen: "2026-11-09T12:00:00Z",
      last_seen: "2026-11-21T11:00:00Z",
    },
    // More services than a column shows, each with a severity word under its name:
    // the most crowded graph a real host draws.
    ...[
      ["22/tcp (sshd)", "c3"],
      ["443/tcp (nginx)", "c4"],
      ["80/tcp (nginx)", "c5"],
      ["5432/tcp (postgres)", "c6"],
      ["6379/tcp (redis)", "c7"],
      ["9100/tcp (node_exporter)", "c8"],
      ["8080/tcp (java)", "c9"],
      ["25/tcp (postfix)", "ca"],
    ].map(([name, n]) => ({
      kind: "exposes",
      direction: "outgoing",
      // The last has the fewest findings but the worst: it must not hide in "+N more".
      entity: summary(
        `00000000-0000-4000-8000-0000000000${n}`,
        "service",
        name ?? "",
        n === "ca"
          ? { open_findings: 1, worst_severity: "critical" }
          : { open_findings: 2, worst_severity: "medium" },
      ),
      first_seen: "2026-11-09T12:00:00Z",
      last_seen: "2026-11-21T11:00:00Z",
    })),
  ],
};

// The graph around web-prod-03: its relationships, and an address that connected to
// sshd one hop further out.
export const SSHD_ID = "00000000-0000-4000-8000-0000000000c3";
const PEER = summary("00000000-0000-4000-8000-0000000000cb", "ip", "203.0.113.7", {
  open_findings: 4,
  worst_severity: "high",
});
const PEER_EDGE = {
  source: PEER.id,
  target: SSHD_ID,
  kind: "connected_to",
  first_seen: "2026-11-20T12:00:00Z",
  last_seen: "2026-11-21T11:00:00Z",
};

function edgeOf(r: (typeof HOST_DETAIL.relationships)[number]) {
  const other = String(r.entity.id);
  const [source, target] = r.direction === "outgoing" ? [HOST_ID, other] : [other, HOST_ID];
  return { source, target, kind: r.kind, first_seen: r.first_seen, last_seen: r.last_seen };
}

export function graphOf(id: string, depth: number): Record<string, unknown> | null {
  const hostEdges = HOST_DETAIL.relationships.map(edgeOf);
  const host = { ...ENTITY_LIST[0] };
  const neighbours = HOST_DETAIL.relationships.map((r) => ({ ...r.entity, hop: 1 }));
  if (id === HOST_ID) {
    return {
      root: id,
      depth,
      nodes: [{ ...host, hop: 0 }, ...neighbours, ...(depth > 1 ? [{ ...PEER, hop: 2 }] : [])],
      edges: [...hostEdges, ...(depth > 1 ? [PEER_EDGE] : [])],
      truncated: false,
    };
  }
  if (id === SSHD_ID) {
    const sshd = neighbours.find((n) => (n as { id?: unknown }).id === SSHD_ID);
    return {
      root: id,
      depth,
      nodes: [
        { ...sshd, hop: 0 },
        { ...host, hop: 1 },
        { ...PEER, hop: 1 },
      ],
      edges: [hostEdges.find((e) => e.target === SSHD_ID), PEER_EDGE],
      truncated: false,
    };
  }
  return null;
}

export const ENTITY_FINDINGS = findingsFor("wazuh:rule:40112").map((f) => ({
  ...f,
  entities: [{ id: HOST_ID, kind: "host", display_name: "web-prod-03", role: "affected" }],
}));

export const SUGGESTION = {
  entity: ENTITY_LIST[4],
  shared: [{ scheme: "hostname", value: "web-prod-03", strength: "weak" }],
};

export const MERGE = {
  id: "00000000-0000-4000-8000-0000000000d1",
  survivor_id: HOST_ID,
  survivor_name: "web-prod-03",
  merged_id: MERGED_ID,
  merged_name: "web-prod-03-old",
  reason: "identifier",
  scheme: "wazuh_agent",
  value: "wazuh-demo:003",
  token_id: null,
  merged_at: "2026-11-20T12:00:00Z",
  undone_at: null,
};

// Tokens and audit

const READ = ["entities:read", "findings:read", "incidents:read", "posture:read", "sources:read"];

export function token(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "00000000-0000-4000-8000-0000000002a1",
    name: "maria-soc",
    kind: "user",
    prefix: "lykoi_Qm4r",
    scopes: [...READ, "incidents:write"],
    connector: null,
    created_at: "2026-11-20T09:00:00Z",
    expires_at: "2027-02-18T09:00:00Z",
    last_used_at: "2026-11-21T10:00:00Z",
    revoked_at: null,
    ...overrides,
  };
}

export const TOKENS = [
  token({
    id: "00000000-0000-4000-8000-000000000001",
    name: "maria-soc-laptop",
    prefix: "lykoi_8hZ2",
    scopes: [
      "audit:read",
      "entities:read",
      "findings:read",
      "incidents:read",
      "incidents:write",
      "posture:read",
      "sources:read",
      "sources:write",
      "tokens:admin",
    ],
  }),
  token(),
  token({
    id: "00000000-0000-4000-8000-0000000002a3",
    name: "prowler runner",
    kind: "runner",
    prefix: "lykoi_Rp0w",
    scopes: ["runner"],
    connector: "prowler",
    expires_at: null,
    last_used_at: null,
  }),
  token({
    id: "00000000-0000-4000-8000-0000000002a4",
    name: "old-laptop",
    prefix: "lykoi_Zz3c",
    revoked_at: "2026-11-03T10:00:00Z",
  }),
];

export const AUDIT = [
  {
    id: 3,
    at: "2026-11-21T11:59:00Z",
    token_id: "00000000-0000-4000-8000-000000000001",
    token_name: "maria-soc-laptop",
    method: "GET",
    route: "/v1/entities/{entity_id}",
    resource_id: "3f2a7c1e-0000-4000-8000-00000000a013",
    status: 200,
    outcome: "allowed",
    client_ip: "127.0.0.1",
  },
  {
    id: 2,
    at: "2026-11-21T11:55:00Z",
    token_id: "00000000-0000-4000-8000-0000000002a1",
    token_name: "maria-soc",
    method: "DELETE",
    route: "/v1/sources/{source_id}",
    resource_id: "b81f02aa-0000-4000-8000-0000000031c9",
    status: 403,
    outcome: "denied",
    client_ip: "127.0.0.1",
  },
  {
    id: 1,
    at: "2026-11-21T11:50:00Z",
    token_id: null,
    token_name: null,
    method: "GET",
    route: "/v1/entities",
    resource_id: null,
    status: 401,
    outcome: "denied",
    client_ip: "127.0.0.1",
  },
];

// Incidents and posture

export const INCIDENT_ID = "00000000-0000-4000-8000-0000000003a1";

const VULNERABILITIES = [
  ["CVE-2024-2961 in libc6 2.36-9", "high", null],
  ["CVE-2023-4911 in libc6 2.36-9", "high", { kev: true, ransomware: false, epss: 0.726 }],
  ["CVE-2026-12087 in perl-base 5.36.0-7", "critical", null],
  ["CVE-2024-0553 in libgnutls30 3.7.9-2", "high", { kev: false, ransomware: false, epss: 0.02 }],
  ["CVE-2025-6020 in libpam0g 1.5.2-6", "high", null],
  ["CVE-2023-50387 in libsystemd0 252.6-1", "high", null],
  ["CVE-2025-4802 in libc-bin 2.36-9", "high", null],
  ["CVE-2026-85091 in zlib1g 1:1.2.13.dfsg-1", "high", null],
] as const;

const CONDITIONS = [
  ...VULNERABILITIES.map(([what, severity, exploitation]) => ({
    name: "Vulnerable host",
    matched: `Open on the host: ${what}`,
    time: "2026-11-20T18:02:11Z",
    severity,
    exploitation,
  })),
  ...[30, 34, 39, 41, 44, 47].map((second) => ({
    name: "Brute force",
    matched: "Guessing credentials from 203.0.113.45",
    time: `2026-11-21T09:45:${second}Z`,
    severity: "low",
    exploitation: null,
  })),
  {
    name: "Access",
    matched: "Successful login from 203.0.113.45",
    time: "2026-11-21T09:46:52Z",
    severity: "high",
    exploitation: null,
  },
  {
    name: "Persistence",
    matched: "Accounts or keys created or changed: Integrity checksum changed.",
    time: "2026-11-21T09:49:52Z",
    severity: "medium",
    exploitation: null,
  },
].map((condition, n) => ({
  ...condition,
  finding_id: `00000000-0000-4000-8000-00000000c${String(n).padStart(3, "0")}`,
  title: condition.matched,
  source: "Wazuh (demo)",
}));

export const INCIDENT = {
  id: INCIDENT_ID,
  title: "Persistence after access on web-prod-03",
  severity: "critical",
  status: "open",
  rule_id: "lykoi.persistence-after-access",
  rule_name: "Persistence after access",
  first_seen: "2026-11-21T09:45:30Z",
  last_seen: "2026-11-21T09:49:52Z",
  findings: 3,
  sources: ["Wazuh (demo)"],
  entity_ids: [HOST_ID, "00000000-0000-4000-8000-0000000000c2"],
  entities: [
    { id: HOST_ID, kind: "host", name: "web-prod-03", role: "affected" },
    { id: "00000000-0000-4000-8000-0000000000c2", kind: "ip", name: "203.0.113.45", role: "actor" },
    { id: "00000000-0000-4000-8000-0000000000c5", kind: "user", name: HOSTILE, role: "target" },
  ],
};

export function incidentDetail(status: string) {
  return {
    ...INCIDENT,
    status,
    explanation: {
      rule: {
        id: "lykoi.persistence-after-access",
        name: "Persistence after access",
        description:
          "After access that followed a brute force, accounts or SSH keys changed on the same host within the hour.",
      },
      also_matched: [
        { id: "lykoi.access-after-brute-force", name: "Access after brute force", description: "" },
      ],
      window_start: "2026-11-21T08:46:52Z",
      window_end: "2026-11-21T09:46:52Z",
      conditions: CONDITIONS,
    },
    next_steps: ["Isolate the host.", "Remove keys and accounts added since the login."],
    resolved_at: status === "resolved" ? "2026-11-21T12:00:00Z" : null,
    resolved_by:
      status === "resolved"
        ? { kind: "token", token_id: "00000000-0000-4000-8000-000000000001" }
        : null,
    finding_list: [],
  };
}

export const POSTURE = {
  computed_at: "2026-11-21T12:00:00Z",
  entities_above_70: 1,
  open_incidents: { critical: 1 },
  domains: [
    {
      domain: "endpoint",
      score: 100,
      entities: 46,
      open_findings: { high: 2400, medium: 7800 },
      covered: true,
    },
    { domain: "cloud", score: 0, entities: 0, open_findings: {} },
    {
      domain: "vulnerability",
      score: 27,
      entities: 30,
      open_findings: { critical: 1, high: 30, low: 20 },
      covered: true,
    },
    { domain: "identity", score: 0, entities: 0, open_findings: {} },
    { domain: "network", score: 0, entities: 0, open_findings: {} },
    // A feed with indicators, and nothing on the estate it lists.
    { domain: "threat_intel", score: 0, entities: 0, open_findings: {}, covered: true },
  ],
};

// Import mode (ADR 0011)

export const TRIVY_CONNECTOR = {
  name: "trivy",
  display_name: "Trivy",
  description: "Vulnerabilities in container images, from Trivy image reports.",
  version: "0.1.0",
  supported_source_versions: ">=0.50,<1",
  modes: ["import", "managed"],
  config_schema: {
    type: "object",
    additionalProperties: false,
    properties: {
      images: {
        type: "array",
        items: { type: "string" },
        title: "Images to scan",
        description:
          "Separated by commas, for example nginx:1.27, ghcr.io/acme/web:1.4. Public registries only for now.",
      },
    },
  },
  secrets_schema: { type: "object", properties: {} },
  import_command: "trivy image --format json --output report.json IMAGE",
  max_upload_bytes: 100 * 1024 * 1024,
};

// Managed with optional settings: empty regions scan them all.
export const PROWLER_CONNECTOR = {
  name: "prowler",
  display_name: "Prowler",
  description: "Cloud and Kubernetes posture checks, from Prowler json-ocsf reports.",
  version: "0.1.0",
  supported_source_versions: ">=5.0,<6",
  modes: ["import", "managed"],
  config_schema: {
    additionalProperties: false,
    properties: {
      regions: {
        anyOf: [
          {
            items: {
              type: "string",
            },
            maxItems: 40,
            type: "array",
          },
          {
            type: "null",
          },
        ],
        default: null,
        description:
          "Separated by commas, for example eu-west-1, us-east-1. Empty scans every region enabled in the account.",
        title: "Regions",
      },
      role_arn: {
        anyOf: [
          {
            type: "string",
          },
          {
            type: "null",
          },
        ],
        default: null,
        description:
          "To scan another account: a read-only role there that the runner's own credentials can assume. Empty scans the runner's own account.",
        title: "Role to assume",
      },
      external_id: {
        anyOf: [
          {
            type: "string",
          },
          {
            type: "null",
          },
        ],
        default: null,
        description: "If the role's trust policy asks for one.",
        title: "External ID",
      },
    },
    type: "object",
  },
  secrets_schema: {
    type: "object",
    properties: {},
  },
  import_command:
    "prowler aws --output-formats json-ocsf --output-directory . --output-filename report",
  max_upload_bytes: 104857600,
};

export function imported(id: string, sourceId: string, filename: string, status: string) {
  return {
    id,
    source_id: sourceId,
    status,
    filename,
    sha256: "f937f95f1f06df92bf15662d039c1c5405e13f4e01b82c794bcdb6ff678b3669",
    size_bytes: 1_201_205,
    records: status === "done" ? 241 : null,
    error: status === "failed" ? "This is not a Trivy JSON report (SchemaVersion 2)." : null,
    created_at: "2026-11-21T11:59:00Z",
    finished_at: status === "done" || status === "failed" ? "2026-11-21T11:59:05Z" : null,
  };
}

// A rule over the graph (ADR 0015): its path, and resolved when the path went away.
export const PATH_INCIDENT_ID = "00000000-0000-4000-8000-0000000000f7";

export function pathIncidentDetail() {
  return {
    ...incidentDetail("resolved"),
    id: PATH_INCIDENT_ID,
    title: "Administrator rights without MFA: dev",
    rule_id: "lykoi.admin-without-mfa",
    rule_name: "Administrator rights without MFA",
    resolved_by: { kind: "path", detail: "The path no longer exists." },
    explanation: {
      ...incidentDetail("resolved").explanation,
      rule: {
        id: "lykoi.admin-without-mfa",
        name: "Administrator rights without MFA",
        description:
          "An account that signs in without multi-factor authentication reaches administrator rights.",
      },
      also_matched: [],
      conditions: [],
      path: [
        { from: "dev", relationship: "member of", to: "Admins" },
        { from: "Admins", relationship: "has policy", to: "AdministratorAccess" },
      ],
    },
  };
}
