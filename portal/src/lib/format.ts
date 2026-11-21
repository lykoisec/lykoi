// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Formatting rules from DESIGN.md ("Security data"): relative times in lists,
 * ISO 8601 UTC in details, Intl numbers and plurals, and middle truncation that
 * never cuts an IP address.
 */

const numbers = new Intl.NumberFormat("en");
const plurals = new Intl.PluralRules("en");

export function formatNumber(value: number): string {
  return numbers.format(value);
}

/** `plural(1, "host")` → "1 host"; `plural(1200, "host")` → "1,200 hosts". */
export function plural(count: number, one: string, other = `${one}s`): string {
  return `${formatNumber(count)} ${plurals.select(count) === "one" ? one : other}`;
}

function toDate(value: Date | string): Date {
  return typeof value === "string" ? new Date(value) : value;
}

/** ISO 8601 in UTC, to the second: `2026-11-21T12:00:00Z`. */
export function isoUtc(value: Date | string): string {
  return toDate(value)
    .toISOString()
    .replace(/\.\d{3}Z$/, "Z");
}

const MINUTE = 60;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

const shortDate = new Intl.DateTimeFormat("en", {
  month: "short",
  day: "numeric",
  timeZone: "UTC",
});
const shortDateWithYear = new Intl.DateTimeFormat("en", {
  month: "short",
  day: "numeric",
  year: "numeric",
  timeZone: "UTC",
});

/** A calendar date in UTC, for expiries and other days: "Feb 18, 2027". */
export function formatDate(value: Date | string): string {
  return shortDateWithYear.format(toDate(value));
}

/**
 * The list scale from the components board: "Just now", "12 min ago", "2 h ago",
 * "Yesterday", "2 days ago", then "Nov 18" (with the year if it is not this year).
 * Future times (clock skew) read "In 3 min".
 */
export function relativeTime(value: Date | string, now: Date = new Date()): string {
  const date = toDate(value);
  const seconds = Math.round((now.getTime() - date.getTime()) / 1000);
  const distance = Math.abs(seconds);
  if (distance < 45) {
    return "Just now";
  }
  if (seconds < 0) {
    return distance < HOUR
      ? `In ${Math.max(1, Math.round(distance / MINUTE))} min`
      : `In ${Math.round(distance / HOUR)} h`;
  }
  if (distance < HOUR) {
    return `${Math.max(1, Math.round(distance / MINUTE))} min ago`;
  }
  if (distance < DAY) {
    return `${Math.round(distance / HOUR)} h ago`;
  }
  const days = Math.floor(distance / DAY);
  if (days === 1) {
    return "Yesterday";
  }
  if (days < 7) {
    return `${days} days ago`;
  }
  return date.getUTCFullYear() === now.getUTCFullYear()
    ? shortDate.format(date)
    : shortDateWithYear.format(date);
}

const IPV4 = /^(\d{1,3})(\.\d{1,3}){3}(\/\d{1,2})?$/;
const IPV6 = /^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}(\/\d{1,3})?$/i;

/** Whether a value is an IPv4 or IPv6 address (or CIDR). IPs are never cut. */
export function isIp(value: string): boolean {
  return IPV4.test(value) || (value.includes(":") && IPV6.test(value));
}

/**
 * Cut a long value in the middle: `srv-web-prod…-eu-west-1`. The full value goes in a
 * tooltip and the detail view. IP addresses are returned whole, whatever their length.
 */
export function truncateMiddle(value: string, max: number): string {
  const characters = Array.from(value); // never split a character in two
  if (characters.length <= max || max < 3 || isIp(value)) {
    return value;
  }
  const keep = max - 1;
  const head = Math.ceil(keep / 2);
  const tail = Math.floor(keep / 2);
  return `${characters.slice(0, head).join("")}…${characters.slice(characters.length - tail).join("")}`;
}

/** File sizes in binary units, as the server's limits are set: 1.2 MiB, 100 MiB. */
export function formatBytes(bytes: number): string {
  const units = ["bytes", "KiB", "MiB", "GiB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const shown = unit === 0 || value >= 10 ? Math.round(value) : Math.round(value * 10) / 10;
  return `${new Intl.NumberFormat("en").format(shown)} ${units[unit]}`;
}
