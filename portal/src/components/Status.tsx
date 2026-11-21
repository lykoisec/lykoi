// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CircleMinus,
  CirclePause,
  CirclePlay,
  LoaderCircle,
  type LucideIcon,
} from "lucide-react";

import styles from "./Status.module.css";

export type StatusKind =
  | "connected"
  | "ready"
  | "imported"
  | "running"
  | "importing"
  | "error"
  | "runner-offline"
  | "paused"
  | "skipped"
  | "not-set-up";

const STATUS: Record<StatusKind, { word: string; icon: LucideIcon; tone: string }> = {
  connected: { word: "Connected", icon: CircleCheck, tone: "good" },
  ready: { word: "Ready to run", icon: CirclePlay, tone: "good" },
  imported: { word: "Imported", icon: CircleCheck, tone: "good" },
  running: { word: "Running", icon: LoaderCircle, tone: "busy" },
  importing: { word: "Importing", icon: LoaderCircle, tone: "busy" },
  error: { word: "Error", icon: CircleAlert, tone: "bad" },
  "runner-offline": { word: "Runner offline", icon: CircleAlert, tone: "bad" },
  paused: { word: "Paused", icon: CirclePause, tone: "idle" },
  skipped: { word: "Skipped", icon: CircleMinus, tone: "idle" },
  "not-set-up": { word: "Not set up", icon: CircleDashed, tone: "idle" },
};

/** Icon plus word, never colour alone. Teal only for working connections (components board). */
export function Status({
  kind,
  detail,
  word: label,
}: {
  kind: StatusKind;
  detail?: string;
  /** Another word for the same state, such as "Succeeded" for a run. */
  word?: string;
}) {
  const { word: standard, icon: Icon, tone } = STATUS[kind];
  const word = label ?? standard;
  return (
    <span className={`${styles.status} ${styles[tone]}`}>
      <Icon aria-hidden size={16} strokeWidth={1.5} className={styles.icon} />
      <span className={styles.word}>{word}</span>
      {detail && <span className={styles.detail}>{detail}</span>}
    </span>
  );
}
