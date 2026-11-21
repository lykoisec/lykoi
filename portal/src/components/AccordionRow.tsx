// SPDX-License-Identifier: AGPL-3.0-or-later
import { ChevronDown } from "lucide-react";
import type { ReactNode } from "react";
import {
  Button as AriaButton,
  Disclosure,
  DisclosureGroup,
  DisclosurePanel,
  Heading,
} from "react-aria-components";

import styles from "./AccordionRow.module.css";

/** One row open at a time (setup and the Sources empty state, portal spec D4). */
export function Accordion({
  expanded,
  onExpandedChange,
  children,
}: {
  expanded: string | null;
  onExpandedChange: (id: string | null) => void;
  children: ReactNode;
}) {
  return (
    <DisclosureGroup
      expandedKeys={expanded ? new Set([expanded]) : new Set()}
      onExpandedChange={(keys) => {
        const [first] = [...keys];
        onExpandedChange(first === undefined ? null : String(first));
      }}
      className={styles.group}
    >
      {children}
    </DisclosureGroup>
  );
}

/** Folded, a row still says where it stands: name, one line, and its status in words. */
export function AccordionRow({
  id,
  name,
  description,
  status,
  children,
}: {
  id: string;
  name: string;
  description: string;
  status: ReactNode;
  children: ReactNode;
}) {
  return (
    <Disclosure id={id} className={styles.row}>
      <Heading level={2} className={styles.heading}>
        <AriaButton slot="trigger" className={styles.trigger}>
          <span className={styles.text}>
            <span className={styles.name}>{name}</span>
            <span className={styles.description}>{description}</span>
          </span>
          <span className={styles.status}>{status}</span>
          <ChevronDown aria-hidden size={18} strokeWidth={1.5} className={styles.chevron} />
        </AriaButton>
      </Heading>
      <DisclosurePanel className={styles.panel}>{children}</DisclosurePanel>
    </Disclosure>
  );
}
