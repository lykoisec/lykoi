// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  AppWindow,
  Box,
  Boxes,
  Cloud,
  Container,
  Database,
  EthernetPort,
  FileText,
  Globe,
  KeyRound,
  MapPin,
  Network,
  ScrollText,
  Server,
  User,
  Users,
  type LucideIcon,
} from "lucide-react";

import type { Schemas } from "../api/client";
import { formatNumber } from "../lib/format";

export type EntityKind = Schemas["EntityKind"];

export const KIND: Record<EntityKind, { one: string; other: string; icon: LucideIcon }> = {
  host: { one: "host", other: "hosts", icon: Server },
  workload: { one: "workload", other: "workloads", icon: Boxes },
  container_image: { one: "image", other: "images", icon: Container },
  service: { one: "service", other: "services", icon: EthernetPort },
  web_app: { one: "web app", other: "web apps", icon: AppWindow },
  domain: { one: "domain", other: "domains", icon: Globe },
  ip: { one: "IP", other: "IPs", icon: MapPin },
  network: { one: "network", other: "networks", icon: Network },
  data_store: { one: "data store", other: "data stores", icon: Database },
  user: { one: "user", other: "users", icon: User },
  group: { one: "group", other: "groups", icon: Users },
  role: { one: "role", other: "roles", icon: KeyRound },
  policy: { one: "policy", other: "policies", icon: ScrollText },
  file: { one: "file", other: "files", icon: FileText },
  cloud_account: { one: "cloud account", other: "cloud accounts", icon: Cloud },
  cloud_resource: { one: "cloud resource", other: "cloud resources", icon: Box },
};

/** Kinds in one order everywhere (ADR 0015): what runs, how it is reached, who acts, where. */
export const KIND_ORDER: EntityKind[] = [
  "host",
  "workload",
  "container_image",
  "service",
  "web_app",
  "domain",
  "ip",
  "network",
  "data_store",
  "user",
  "group",
  "role",
  "policy",
  "file",
  "cloud_account",
  "cloud_resource",
];

/** "7 hosts, 3 images", largest first. */
export function kindCounts(counts: Partial<Record<EntityKind, number>>): string {
  const parts = (Object.entries(counts) as [EntityKind, number][])
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1])
    .map(([kind, n]) => `${formatNumber(n)} ${n === 1 ? KIND[kind].one : KIND[kind].other}`);
  return parts.length ? parts.join(", ") : "No entities";
}

export function KindIcon({ kind, size = 16 }: { kind: EntityKind; size?: number }) {
  const Icon = KIND[kind].icon;
  return <Icon aria-label={KIND[kind].one} role="img" size={size} strokeWidth={1.5} />;
}
