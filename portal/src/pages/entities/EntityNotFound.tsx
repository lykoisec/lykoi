// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link } from "react-router";

import styles from "./EntityPage.module.css";

/** An entity ID that never existed, or was deleted with its data. */
export default function EntityNotFound() {
  return (
    <div className={styles.page}>
      <h1>No entity with this ID</h1>
      <p className={styles.muted}>
        It may have been deleted, or the link is wrong. Merged entities still answer with the one
        they became, so this one is gone.
      </p>
      <Link to="/entities">Back to inventory</Link>
    </div>
  );
}
