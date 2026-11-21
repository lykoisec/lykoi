// SPDX-License-Identifier: AGPL-3.0-or-later
/** A screen that is designed but not built yet (portal spec, section 12, step 7). */
import styles from "./Page.module.css";

export function Planned({ title }: { title: string }) {
  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <h1>{title}</h1>
        <p className={styles.lead}>This screen is designed and is being built.</p>
      </header>
    </div>
  );
}
