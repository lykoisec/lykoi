// SPDX-License-Identifier: AGPL-3.0-or-later
import { LoaderCircle } from "lucide-react";
import type { ReactNode } from "react";
import { Button as AriaButton, type ButtonProps as AriaButtonProps } from "react-aria-components";

import styles from "./Button.module.css";

export type ButtonVariant = "primary" | "strong" | "danger" | "secondary" | "quiet";

export interface ButtonProps extends Omit<AriaButtonProps, "children" | "className" | "style"> {
  /** primary is amber: one per screen (DESIGN.md). danger is an outline, never a fill. */
  variant?: ButtonVariant;
  children: ReactNode;
  /** While working, the label changes to the -ing verb ("Acknowledging") and presses do nothing. */
  workingLabel?: string;
  isWorking?: boolean;
  icon?: ReactNode;
}

export function Button({
  variant = "secondary",
  children,
  workingLabel,
  isWorking = false,
  icon,
  ...props
}: ButtonProps) {
  return (
    <AriaButton {...props} isPending={isWorking} className={`${styles.button} ${styles[variant]}`}>
      {isWorking ? (
        <>
          <LoaderCircle aria-hidden className={styles.spinner} size={16} strokeWidth={2} />
          {workingLabel ?? children}
        </>
      ) : (
        <>
          {icon}
          {children}
        </>
      )}
    </AriaButton>
  );
}

/** 40 × 40 px, with a label for screen readers (DESIGN.md, Accessibility). */
export function IconButton({
  label,
  children,
  ...props
}: Omit<AriaButtonProps, "children" | "className" | "style" | "aria-label"> & {
  label: string;
  children: ReactNode;
}) {
  return (
    <AriaButton {...props} aria-label={label} className={`${styles.button} ${styles.icon}`}>
      {children}
    </AriaButton>
  );
}
