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
  inline = false,
  lower = false,
  now,
}: {
  value: string | Date;
  absolute?: boolean;
  /** Inside a link or button: not focusable on its own, the exact time is in the title. */
  inline?: boolean;
  /** Mid-sentence: "first seen just now", not "first seen Just now". */
  lower?: boolean;
  now?: Date;
}) {
  const iso = isoUtc(value);
  const relative = relativeTime(value, now);
  const label =
    lower && /^(Just|Yesterday|In )/.test(relative)
      ? relative.charAt(0).toLowerCase() + relative.slice(1)
      : relative;
  const tooltip = useId();
  if (inline) {
    return (
      <time dateTime={iso} title={iso} className="tabular">
        {label}
      </time>
    );
  }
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
        {label}
      </time>
      <span role="tooltip" id={tooltip} className={styles.tooltip}>
        {iso}
      </span>
    </span>
  );
}
