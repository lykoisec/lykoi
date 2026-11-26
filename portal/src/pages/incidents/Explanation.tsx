// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The evidence of an incident, one group per rule condition. A host with a hundred
 * open vulnerabilities or a brute force of fifty tries reads as one line each: what
 * matched, how many times and when. Vulnerabilities come worst first (exploited in
 * the wild, then severity, then EPSS); the rest is one click away.
 */
import { useState } from "react";
import { Link } from "react-router";

import type { Severity } from "../../components/SeverityPill";
import { Button } from "../../components/Button";
import { Exploitation } from "../../components/Exploitation";
import { SeverityPill } from "../../components/SeverityPill";
import { Time } from "../../components/Time";
import { plural } from "../../lib/format";
import type { IncidentDetail } from "./data";
import styles from "./IncidentPage.module.css";

export type Condition = IncidentDetail["explanation"]["conditions"][number];

/** Items shown in a group before "Show all". */
export const SHOWN = 5;

export const SEVERITY_RANK: Record<Severity, number> = {
  fatal: 6,
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
  other: 0,
  unknown: 0,
};

/** Worst first: exploited in the wild, then severity, then EPSS, then the latest. */
export function worstFirst(a: Condition, b: Condition): number {
  const kev = Number(b.exploitation?.kev ?? false) - Number(a.exploitation?.kev ?? false);
  if (kev !== 0) return kev;
  const severity = SEVERITY_RANK[b.severity ?? "unknown"] - SEVERITY_RANK[a.severity ?? "unknown"];
  if (severity !== 0) return severity;
  const epss = (b.exploitation?.epss ?? 0) - (a.exploitation?.epss ?? 0);
  if (epss !== 0) return epss;
  return b.time.localeCompare(a.time);
}

export interface ConditionGroup {
  name: string;
  items: Condition[];
  /** Every item says the same (fifty tries from one address): the count says it all. */
  repeated: boolean;
  first: string;
  last: string;
}

/** Groups in the order their first evidence happened; items worst first, or in time
 * order when they are the same event repeated. */
export function groupConditions(conditions: Condition[]): ConditionGroup[] {
  const byName = new Map<string, Condition[]>();
  for (const condition of conditions) {
    byName.set(condition.name, [...(byName.get(condition.name) ?? []), condition]);
  }
  const groups: ConditionGroup[] = [];
  for (const [name, items] of byName) {
    const [head] = items;
    if (!head) continue;
    const times = items.map((c) => c.time).sort();
    const repeated = items.length > 1 && items.every((c) => c.matched === head.matched);
    groups.push({
      name,
      items: repeated ? items : [...items].sort(worstFirst),
      repeated,
      first: times[0] ?? head.time,
      last: times[times.length - 1] ?? head.time,
    });
  }
  return groups.sort((a, b) => a.first.localeCompare(b.first));
}

export function summary(group: ConditionGroup): string {
  const [head] = group.items;
  const count = group.items.length;
  if (!head) return "";
  if (group.repeated) return `${plural(count, "time")}: ${head.matched}`;
  if (count === 1) return head.matched;
  const exploited = group.items.filter((c) => c.exploitation?.kev).length;
  const of = plural(count, "finding");
  return exploited > 0 ? `${of}, ${exploited} exploited in the wild` : of;
}

function Group({ group }: { group: ConditionGroup }) {
  const [all, setAll] = useState(false);
  const count = group.items.length;
  const listed = group.repeated && !all ? [] : all ? group.items : group.items.slice(0, SHOWN);
  const hidden = group.repeated ? count : count - SHOWN;
  return (
    <li className={styles.group}>
      <h3 className={styles.subTitle}>{group.name}</h3>
      {count > 1 && (
        <p className={styles.groupSummary}>
          <span>{summary(group)}</span>
          <span className={styles.muted}>
            {count > 1 && group.first !== group.last ? (
              <>
                <Time value={group.first} /> to <Time value={group.last} />
              </>
            ) : (
              <Time value={group.first} />
            )}
            {group.items[0]?.source ? `, ${group.items[0].source}` : ""}
          </span>
        </p>
      )}
      {listed.length > 0 && (
        <ol className={styles.timeline}>
          {listed.map((condition, index) => (
            <li key={`${condition.finding_id}-${index}`}>
              <span className={styles.when}>
                <Time value={condition.time} />
                <span className={styles.muted}>{condition.source ?? "Deleted source"}</span>
              </span>
              <span className={styles.matched}>
                {condition.severity && <SeverityPill severity={condition.severity} />}
                <Link to={`/findings/${condition.finding_id}`}>{condition.matched}</Link>
                <Exploitation facts={condition.exploitation} compact />
              </span>
            </li>
          ))}
        </ol>
      )}
      {hidden > 0 && (
        <Button variant="quiet" onPress={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${count}`}
        </Button>
      )}
    </li>
  );
}

export function Explanation({ conditions }: { conditions: Condition[] }) {
  return (
    <ul className={styles.groups}>
      {groupConditions(conditions).map((group) => (
        <Group key={group.name} group={group} />
      ))}
    </ul>
  );
}
