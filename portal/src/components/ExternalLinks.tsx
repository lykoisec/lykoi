// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Links to a source's own tool ("See in Wazuh", ADR 0020). Always a new tab, never
 * embedded, and without the opener or referrer, so the tool learns nothing of Lykoi.
 */
import { ExternalLink } from "lucide-react";

import type { Schemas } from "../api/client";
import styles from "./ExternalLinks.module.css";

export function ExternalLinks({ links }: { links: Schemas["ExternalLinkOut"][] }) {
  // Only http(s): the URL comes from settings an admin typed.
  const safe = links.filter((link) => /^https?:\/\//i.test(link.url));
  if (safe.length === 0) return null;
  return (
    <>
      {safe.map((link) => (
        <a
          key={link.url}
          href={link.url}
          target="_blank"
          rel="noopener noreferrer"
          className={styles.link}
        >
          {link.label}
          <ExternalLink size={16} strokeWidth={1.5} aria-hidden />
          <span className="visually-hidden"> (opens in a new tab)</span>
        </a>
      ))}
    </>
  );
}
