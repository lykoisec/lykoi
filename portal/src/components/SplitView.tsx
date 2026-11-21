// SPDX-License-Identifier: AGPL-3.0-or-later
import { X } from "lucide-react";
import type { ReactNode } from "react";

import { IconButton } from "./Button";
import styles from "./SplitView.module.css";

/** A list with a detail panel on the right (portal spec D6). Under 1024 px the panel covers it. */
export function SplitView({ list, panel }: { list: ReactNode; panel?: ReactNode }) {
  return (
    <div className={`${styles.split} ${panel ? styles.withPanel : ""}`}>
      <div className={styles.list}>{list}</div>
      {panel}
    </div>
  );
}

export function DetailPanel({
  label,
  onClose,
  children,
}: {
  label: string;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <aside className={styles.panel} aria-label={label}>
      <div className={styles.close}>
        <IconButton label="Close panel" onPress={onClose}>
          <X size={18} strokeWidth={1.5} />
        </IconButton>
      </div>
      {children}
    </aside>
  );
}
