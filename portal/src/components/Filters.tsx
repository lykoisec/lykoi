// SPDX-License-Identifier: AGPL-3.0-or-later
import { ChevronDown } from "lucide-react";
import {
  Button as AriaButton,
  Menu,
  MenuItem,
  MenuTrigger,
  Popover,
  ToggleButton,
  ToggleButtonGroup,
} from "react-aria-components";

import { formatNumber } from "../lib/format";
import { SEVERITY_WORD, type Severity } from "./SeverityPill";
import styles from "./Filters.module.css";

/** A filter that is on or off ("Only with findings"). Filters live in the URL. */
export function Chip({
  label,
  selected,
  onChange,
}: {
  label: string;
  selected: boolean;
  onChange: (selected: boolean) => void;
}) {
  return (
    <ToggleButton isSelected={selected} onChange={onChange} className={styles.chip}>
      {label}
    </ToggleButton>
  );
}

/** A severity filter with the number of matches: dot, word and count. */
export function SeverityChip({
  severity,
  count,
  selected,
  onChange,
}: {
  severity: Severity;
  count?: number;
  selected: boolean;
  onChange: (selected: boolean) => void;
}) {
  const word = SEVERITY_WORD[severity];
  return (
    <ToggleButton isSelected={selected} onChange={onChange} className={styles.chip}>
      <span className={`${styles.dot} ${styles[word.toLowerCase()]}`} aria-hidden />
      {word}
      {count !== undefined && <span className={styles.count}>{formatNumber(count)}</span>}
    </ToggleButton>
  );
}

/** A filter with several values, in a menu ("Status: Open, Acknowledged"). */
export function MenuChip({
  label,
  options,
  selected,
  onChange,
}: {
  label: string;
  options: { id: string; label: string }[];
  selected: Set<string>;
  onChange: (selected: Set<string>) => void;
}) {
  const names = options.filter((o) => selected.has(o.id)).map((o) => o.label);
  return (
    <MenuTrigger>
      <AriaButton className={`${styles.chip} ${names.length ? styles.on : ""}`}>
        {label}: {names.length ? names.join(", ") : "Any"}
        <ChevronDown aria-hidden size={14} strokeWidth={1.5} />
      </AriaButton>
      <Popover className={styles.popover} placement="bottom start">
        <Menu
          aria-label={label}
          selectionMode="multiple"
          selectedKeys={selected}
          onSelectionChange={(keys) =>
            onChange(
              keys === "all" ? new Set(options.map((o) => o.id)) : new Set([...keys].map(String)),
            )
          }
          className={styles.menu}
        >
          {options.map((option) => (
            <MenuItem key={option.id} id={option.id} className={styles.item}>
              {option.label}
            </MenuItem>
          ))}
        </Menu>
      </Popover>
    </MenuTrigger>
  );
}

/** Picks one of a few: period, view. */
export function Segmented({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: { id: string; label: string }[];
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <ToggleButtonGroup
      aria-label={label}
      selectionMode="single"
      disallowEmptySelection
      selectedKeys={new Set([value])}
      onSelectionChange={(keys) => {
        const [first] = [...keys];
        if (first !== undefined) {
          onChange(String(first));
        }
      }}
      className={styles.segmented}
    >
      {options.map((option) => (
        <ToggleButton key={option.id} id={option.id} className={styles.segment}>
          {option.label}
        </ToggleButton>
      ))}
    </ToggleButtonGroup>
  );
}
