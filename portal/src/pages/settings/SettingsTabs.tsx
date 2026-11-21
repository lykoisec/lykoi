// SPDX-License-Identifier: AGPL-3.0-or-later
import { NavLink } from "react-router";

import { hasScope, useMe } from "../../app/session";
import styles from "./Settings.module.css";

/** Settings pages the token can open: tokens and the audit log need their scope. */
export function SettingsTabs() {
  const me = useMe().data;
  const tabs = [
    { to: "/settings/tokens", label: "Tokens", scope: "tokens:admin" },
    { to: "/settings/audit", label: "Audit log", scope: "audit:read" },
    { to: "/settings/access", label: "Your access" },
  ].filter((tab) => !tab.scope || hasScope(me, tab.scope));
  return (
    <nav aria-label="Settings" className={styles.tabs}>
      {tabs.map((tab) => (
        <NavLink
          key={tab.to}
          to={tab.to}
          className={({ isActive }) => `${styles.tab} ${isActive ? styles.current : ""}`}
        >
          {tab.label}
        </NavLink>
      ))}
    </nav>
  );
}
