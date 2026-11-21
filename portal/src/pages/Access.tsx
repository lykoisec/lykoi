// SPDX-License-Identifier: AGPL-3.0-or-later
/** Your access (portal spec 4.16): the current token and the Lykoi version. No scope needed. */
import { useHealth } from "../app/health";
import { useMe } from "../app/session";
import { SettingsTabs } from "./settings/SettingsTabs";
import { LoadError, Loading } from "../components/BlockState";
import { Time } from "../components/Time";
import { plural } from "../lib/format";
import styles from "./Page.module.css";

export function Access() {
  const me = useMe();
  const health = useHealth();
  return (
    <div className={styles.page}>
      <SettingsTabs />
      <header className={styles.header}>
        <h1>Your access</h1>
        <p className={styles.lead}>The token this browser signed in with, and what it can do.</p>
      </header>
      {me.isPending && <Loading label="Loading your access" rows={3} />}
      {me.isError && (
        <LoadError what="your access" error={me.error} onRetry={() => void me.refetch()} />
      )}
      {me.data && (
        <dl className={styles.facts}>
          <dt>Token</dt>
          <dd>{me.data.name}</dd>
          <dt>Kind</dt>
          <dd>{me.data.kind === "user" ? "User token" : "Runner token"}</dd>
          <dt>Expires</dt>
          <dd>{me.data.expires_at ? <Time value={me.data.expires_at} absolute /> : "Never"}</dd>
          {me.data.session_ends_at && (
            <>
              <dt>This session ends</dt>
              <dd>
                <Time value={me.data.session_ends_at} absolute />, sooner if left idle
              </dd>
            </>
          )}
          <dt>{plural(me.data.scopes.length, "Scope")}</dt>
          <dd>
            <ul className={styles.scopes}>
              {me.data.scopes.map((scope) => (
                <li key={scope}>
                  <code>{scope}</code>
                </li>
              ))}
            </ul>
          </dd>
          <dt>Lykoi version</dt>
          <dd>{health.data?.version ?? "Unknown"}</dd>
        </dl>
      )}
    </div>
  );
}
