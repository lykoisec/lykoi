// SPDX-License-Identifier: AGPL-3.0-or-later
import { CircleAlert, Inbox, Lock, PlugZap } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";

import { ApiError } from "../api/client";
import { formatNumber } from "../lib/format";
import { Button } from "./Button";
import styles from "./BlockState.module.css";

/** Static grey blocks shaped like the content: no shimmer, announced to screen readers. */
export function Loading({ label, rows = 4 }: { label: string; rows?: number }) {
  return (
    <div className={styles.loading} aria-busy="true">
      <span className="visually-hidden" role="status">
        {label}
      </span>
      {Array.from({ length: rows }, (_, index) => (
        <span key={index} className={styles.block} aria-hidden />
      ))}
    </div>
  );
}

function Frame({
  icon,
  title,
  children,
  action,
  danger = false,
}: {
  icon: ReactNode;
  title: string;
  children: ReactNode;
  action?: ReactNode;
  danger?: boolean;
}) {
  return (
    <div className={styles.frame}>
      <span className={`${styles.icon} ${danger ? styles.danger : ""}`} aria-hidden>
        {icon}
      </span>
      <h3 className={styles.title}>{title}</h3>
      <p className={styles.text}>{children}</p>
      {action}
    </div>
  );
}

/** Empty: an invitation to act, with the reason. */
export function Empty({
  title,
  children,
  action,
  install = false,
}: {
  title: string;
  children: ReactNode;
  action?: ReactNode;
  /** Nothing connected yet, rather than nothing matching. */
  install?: boolean;
}) {
  const icon = install ? (
    <PlugZap size={22} strokeWidth={1.5} />
  ) : (
    <Inbox size={22} strokeWidth={1.5} />
  );
  return (
    <Frame icon={icon} title={title} action={action}>
      {children}
    </Frame>
  );
}

/** What failed and how to fix it, from the problem document. Never echoes source data. */
export function LoadError({
  what,
  error,
  onRetry,
}: {
  what: string;
  error: unknown;
  onRetry?: () => void;
}) {
  const problem = error instanceof ApiError ? error.problem : null;
  const detail = problem
    ? `The API answered ${problem.status} ${problem.title}.${problem.detail && problem.detail !== problem.title ? ` ${problem.detail}` : ""}`
    : "The API could not be reached.";
  // Only an API that did not answer, or failed, is worth checking on.
  const hint = !problem || problem.status >= 500 ? " Check that the Lykoi API is running." : "";
  return (
    <Frame
      icon={<CircleAlert size={22} strokeWidth={1.5} />}
      title={`Couldn't load ${what}`}
      danger
      action={onRetry && <Button onPress={onRetry}>Try again</Button>}
    >
      {detail}
      {hint}
    </Frame>
  );
}

/** Names the missing scope and points to the token's access. */
export function NoPermission({ what, scope }: { what: string; scope: string }) {
  return (
    <Frame
      icon={<Lock size={22} strokeWidth={1.5} />}
      title={`This token can't see ${what}`}
      action={<Link to="/settings/access">See your access</Link>}
    >
      It needs {scope}. Ask an admin for a token that has it.
    </Frame>
  );
}

/** Cursor pagination footer: says what is shown, never invents a total. */
export function LoadMore({
  shown,
  total,
  hasMore,
  isLoading,
  onLoadMore,
  page = 50,
}: {
  shown: number;
  total?: number | null;
  hasMore: boolean;
  isLoading: boolean;
  onLoadMore: () => void;
  page?: number;
}) {
  let text: string;
  if (!hasMore) {
    text = shown === 1 ? "That's the only one." : `That's all ${formatNumber(shown)}.`;
  } else if (total !== undefined && total !== null) {
    text = `Showing ${formatNumber(shown)} of ${formatNumber(total)}.`;
  } else {
    text = `Showing ${formatNumber(shown)}. More available.`;
  }
  return (
    <div className={styles.more}>
      <span className="tabular" role="status">
        {text}
      </span>
      {hasMore && (
        <Button onPress={onLoadMore} isWorking={isLoading} workingLabel={`Loading ${page} more`}>
          Load {page} more
        </Button>
      )}
    </div>
  );
}
