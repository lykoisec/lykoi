// SPDX-License-Identifier: AGPL-3.0-or-later
import { CircleAlert } from "lucide-react";
import type { ReactNode } from "react";
import {
  Checkbox as AriaCheckbox,
  FieldError,
  Input,
  Label,
  Radio,
  RadioGroup,
  Text,
  TextField as AriaTextField,
  type CheckboxProps,
  type TextFieldProps as AriaTextFieldProps,
} from "react-aria-components";

import styles from "./Fields.module.css";

export interface TextFieldProps extends Omit<AriaTextFieldProps, "children" | "className"> {
  label: string;
  help?: string;
  /** Says what to type, not just that something is wrong. */
  error?: string;
  /** Technical values (URLs, tokens) in mono. */
  mono?: boolean;
  placeholder?: string;
  /** A stored secret: never shown; typing replaces it. */
  secretSet?: boolean;
}

export function TextField({
  label,
  help,
  error,
  mono = false,
  placeholder,
  secretSet = false,
  ...props
}: TextFieldProps) {
  return (
    <AriaTextField
      {...props}
      isInvalid={error !== undefined || props.isInvalid}
      type={secretSet ? "password" : props.type}
      autoComplete={secretSet || props.type === "password" ? "off" : props.autoComplete}
      className={styles.field}
    >
      <Label className={styles.label}>{label}</Label>
      <Input
        className={`${styles.input} ${mono ? styles.mono : ""}`}
        placeholder={secretSet ? "Paste a new value to replace it" : placeholder}
      />
      {error === undefined && (help || secretSet) && (
        <Text slot="description" className={styles.help}>
          {secretSet ? "Set. Never shown." : help}
        </Text>
      )}
      <FieldError className={styles.error}>
        <CircleAlert aria-hidden size={14} strokeWidth={1.5} />
        {error}
      </FieldError>
    </AriaTextField>
  );
}

export function Checkbox({
  children,
  ...props
}: Omit<CheckboxProps, "className"> & { children: ReactNode }) {
  return (
    <AriaCheckbox {...props} className={styles.checkbox}>
      <span className={styles.box} aria-hidden>
        <svg viewBox="0 0 16 16" width="12" height="12">
          <path d="M3 8.5 6.5 12 13 4.5" fill="none" stroke="currentColor" strokeWidth="2" />
        </svg>
      </span>
      {children}
    </AriaCheckbox>
  );
}

export interface RadioCardOption {
  value: string;
  label: string;
  description: string;
}

/** A radio group whose options are cards with a description (token presets, ingest modes). */
export function RadioCards({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: RadioCardOption[];
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <RadioGroup value={value} onChange={onChange} className={styles.radios}>
      <Label className={styles.label}>{label}</Label>
      <div className={styles.cards}>
        {options.map((option) => (
          <Radio key={option.value} value={option.value} className={styles.card}>
            <span className={styles.dot} aria-hidden />
            <span className={styles.cardText}>
              <span className={styles.cardLabel}>{option.label}</span>
              <span className={styles.cardDescription}>{option.description}</span>
            </span>
          </Radio>
        ))}
      </div>
    </RadioGroup>
  );
}
