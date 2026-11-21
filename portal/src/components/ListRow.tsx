// SPDX-License-Identifier: AGPL-3.0-or-later
import type { ReactNode } from "react";
import { Link } from "react-router";

import styles from "./ListRow.module.css";

export interface ListRowProps {
  /** The whole row is one link: incidents, findings, entities, sources, tokens, audit. */
  to: string;
  children: ReactNode;
  selected?: boolean;
  /** Resolved and similar: shown, but quieter. */
  dimmed?: boolean;
  /** Column template for the row's children, for example "auto 1fr 140px 110px". */
  columns?: string;
}

export function ListRow({ to, children, selected = false, dimmed = false, columns }: ListRowProps) {
  return (
    <Link
      to={to}
      className={`${styles.row} ${selected ? styles.selected : ""} ${dimmed ? styles.dimmed : ""}`}
      aria-current={selected ? "true" : undefined}
      style={columns ? { gridTemplateColumns: columns } : undefined}
    >
      {children}
    </Link>
  );
}

/** A cell that ends in an ellipsis; the full text is in the panel and detail page. */
export function RowTitle({ children }: { children: ReactNode }) {
  return <span className={styles.title}>{children}</span>;
}
