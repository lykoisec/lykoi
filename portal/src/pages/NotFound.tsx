// SPDX-License-Identifier: AGPL-3.0-or-later
/** Not found (portal spec 4.17): the only screen where the mascot appears. */
import { Link } from "react-router";

import mark from "../../../assets/brand/lykoi-mark-dark.svg?url";
import styles from "./NotFound.module.css";

export function NotFound() {
  return (
    <div className={styles.page}>
      <img src={mark} alt="" width={96} height={96} />
      <h1>Nothing lives at this address</h1>
      <p>The lykoi looked everywhere. The link may be old, or the item was deleted.</p>
      <Link to="/">Go to the overview</Link>
    </div>
  );
}
