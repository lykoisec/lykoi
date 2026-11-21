// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  AppWindow,
  Box,
  Cloud,
  Container,
  Network,
  Server,
  User,
  type LucideIcon,
} from "lucide-react";

import type { Schemas } from "../api/client";
import { formatNumber } from "../lib/format";

export type EntityKind = Schemas["EntityKind"];

export const KIND: Record<EntityKind, { one: string; other: string; icon: LucideIcon }> = {
  host: { one: "host", other: "hosts", icon: Server },
  ip: { one: "IP", other: "IPs", icon: Network },
  user: { one: "user", other: "users", icon: User },
  service: { one: "service", other: "services", icon: AppWindow },
  cloud_account: { one: "cloud account", other: "cloud accounts", icon: Cloud },
  cloud_resource: { one: "cloud resource", other: "cloud resources", icon: Box },
  container_image: { one: "image", other: "images", icon: Container },
};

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
