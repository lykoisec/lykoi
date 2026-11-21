// SPDX-License-Identifier: AGPL-3.0-or-later
import { useId } from "react";

import { isoUtc, relativeTime } from "../lib/format";
import styles from "./Time.module.css";

/**
 * In lists: relative ("12 min ago"), with ISO 8601 UTC on hover and focus.
 * In details (`absolute`): the ISO 8601 UTC value itself.
 */
export function Time({
  value,
  absolute = false,
  now,
}: {
  value: string | Date;
  absolute?: boolean;
  now?: Date;
}) {
  const iso = isoUtc(value);
  const tooltip = useId();
  if (absolute) {
    return (
      <time dateTime={iso} className={`${styles.time} tabular`}>
        {iso}
      </time>
    );
  }
  return (
    // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
    <span className={styles.relative} tabIndex={0} aria-describedby={tooltip}>
      <time dateTime={iso} className="tabular">
        {relativeTime(value, now)}
      </time>
      <span role="tooltip" id={tooltip} className={styles.tooltip}>
        {iso}
      </span>
    </span>
  );
}
