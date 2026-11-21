// SPDX-License-Identifier: AGPL-3.0-or-later
import type { Schemas } from "../api/client";
import { formatNumber } from "../lib/format";
import styles from "./SeverityPill.module.css";

export type Severity = Schemas["Severity"];
export type SeverityWord = "Critical" | "High" | "Medium" | "Low" | "Info" | "Unknown";

/** OCSF severities map to six words: fatal is Critical, other is Unknown (components board). */
export const SEVERITY_WORD: Record<Severity, SeverityWord> = {
  fatal: "Critical",
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Info",
  unknown: "Unknown",
  other: "Unknown",
};

const TONE: Record<SeverityWord, string> = {
  Critical: styles.critical ?? "",
  High: styles.high ?? "",
  Medium: styles.medium ?? "",
  Low: styles.low ?? "",
  Info: styles.info ?? "",
  Unknown: styles.unknown ?? "",
};

/** Always the word plus the colour, never the colour alone (DESIGN.md). */
export function SeverityPill({ severity, count }: { severity: Severity; count?: number }) {
  const word = SEVERITY_WORD[severity];
  return (
    <span className={`${styles.pill} ${TONE[word]}`}>
      {word}
      {count !== undefined && <span className={styles.count}>{formatNumber(count)}</span>}
    </span>
  );
}
