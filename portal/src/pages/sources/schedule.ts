// SPDX-License-Identifier: AGPL-3.0-or-later
/** A source's schedule (ADR 0021) in words, and the pieces the picker edits. */
import type { Schemas } from "../../api/client";
import { plural } from "../../lib/format";

export type Schedule = Schemas["SourceOut"]["schedule"];
export type Day = "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun";

export const DAYS: { id: Day; short: string; long: string }[] = [
  { id: "mon", short: "Mon", long: "Monday" },
  { id: "tue", short: "Tue", long: "Tuesday" },
  { id: "wed", short: "Wed", long: "Wednesday" },
  { id: "thu", short: "Thu", long: "Thursday" },
  { id: "fri", short: "Fri", long: "Friday" },
  { id: "sat", short: "Sat", long: "Saturday" },
  { id: "sun", short: "Sun", long: "Sunday" },
];
const WEEKDAYS: Day[] = ["mon", "tue", "wed", "thu", "fri"];

function days(chosen: readonly Day[]): string {
  if (chosen.length === 7) return "Every day";
  if (chosen.length === 5 && WEEKDAYS.every((d) => chosen.includes(d))) return "Weekdays";
  return DAYS.filter((d) => chosen.includes(d.id))
    .map((d) => (chosen.length === 1 ? d.long : d.short))
    .join(", ");
}

/** "Every 15 minutes", "Every 6 hours", "Every day at 03:00 UTC", "Mon, Thu at 06:00 Europe/Madrid". */
export function describeSchedule(schedule: Schedule): string {
  if (schedule.kind === "every") {
    const { minutes } = schedule;
    if (minutes % 60 === 0) {
      const hours = minutes / 60;
      return hours === 1 ? "Every hour" : `Every ${plural(hours, "hour")}`;
    }
    return `Every ${plural(minutes, "minute")}`;
  }
  return `${days(schedule.days)} at ${schedule.time} ${schedule.timezone}`;
}

/** The browser's own time zone, as the default for a new time of day. */
export function localZone(): string {
  return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
}
