// SPDX-License-Identifier: AGPL-3.0-or-later
import { Check, Copy } from "lucide-react";
import { useEffect, useId, useState } from "react";

import { isIp, truncateMiddle } from "../lib/format";
import { IconButton } from "./Button";
import styles from "./TechnicalValue.module.css";

export interface TechnicalValueProps {
  /** Untrusted text from a source: rendered as text only. */
  value: string;
  /** Characters to show before cutting in the middle. IP addresses are never cut. */
  max?: number;
  copy?: boolean;
}

/**
 * A host, hash, ARN, path or IP in JetBrains Mono. Long values are cut in the middle
 * with the full value on hover and focus; IPs and compared values wrap instead.
 */
export function TechnicalValue({ value, max = 32, copy = true }: TechnicalValueProps) {
  const shown = truncateMiddle(value, max);
  const cut = shown !== value;
  const tooltip = useId();
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) {
      return undefined;
    }
    const timer = window.setTimeout(() => setCopied(false), 2000);
    return () => window.clearTimeout(timer);
  }, [copied]);

  return (
    <span className={styles.wrap}>
      {cut ? (
        // Focusable so keyboard users get the full value too.
        // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
        <span className={styles.value} tabIndex={0} aria-describedby={tooltip}>
          <span aria-hidden>{shown}</span>
          <span className="visually-hidden">{value}</span>
          <span role="tooltip" id={tooltip} className={styles.tooltip}>
            {value}
          </span>
        </span>
      ) : (
        <span className={`${styles.value} ${isIp(value) ? styles.wraps : ""}`}>{value}</span>
      )}
      {copy && (
        <IconButton
          label={copied ? "Copied" : "Copy"}
          onPress={() => {
            void navigator.clipboard.writeText(value).then(() => setCopied(true));
          }}
        >
          {copied ? <Check size={16} strokeWidth={1.5} /> : <Copy size={16} strokeWidth={1.5} />}
        </IconButton>
      )}
      <span role="status" className="visually-hidden">
        {copied ? "Copied" : ""}
      </span>
    </span>
  );
}
