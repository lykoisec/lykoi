// SPDX-License-Identifier: AGPL-3.0-or-later
/** The app shell (portal spec, section 3): amber top bar, side menu, and the page. */
import { useQuery } from "@tanstack/react-query";
import {
  CircleAlert,
  LayoutGrid,
  List,
  Menu as MenuIcon,
  Plug,
  Search,
  Server,
  SlidersHorizontal,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  Button as AriaButton,
  Header,
  Menu,
  MenuItem,
  MenuSection,
  MenuTrigger,
  Popover,
  Separator,
} from "react-aria-components";
import { Link, NavLink, Outlet, useMatches, useNavigate } from "react-router";

import markOnAmber from "../../../assets/brand/lykoi-mark-light.svg?url";
import { api, unwrap } from "../api/client";
import { plural } from "../lib/format";
import { useHealth } from "./health";
import { useShortcut } from "./keyboard";
import { hasScope, initials, useMe, useSignOut, type Me } from "./session";
import styles from "./Shell.module.css";

interface Section {
  label: string;
  items: { to: string; label: string; icon: LucideIcon; scope?: string }[];
}

/** Investigate, Know, Configure (portal spec D1). Sections the token cannot read are hidden. */
export const NAVIGATION: Section[] = [
  {
    label: "Investigate",
    items: [
      { to: "/", label: "Overview", icon: LayoutGrid },
      { to: "/incidents", label: "Incidents", icon: TriangleAlert, scope: "incidents:read" },
      { to: "/findings", label: "Findings", icon: List, scope: "findings:read" },
    ],
  },
  {
    label: "Know",
    items: [{ to: "/entities", label: "Inventory", icon: Server, scope: "entities:read" }],
  },
  {
    label: "Configure",
    items: [
      { to: "/sources", label: "Sources", icon: Plug, scope: "sources:read" },
      { to: "/settings/access", label: "Settings", icon: SlidersHorizontal },
    ],
  },
];

function visible(me: Me | undefined): Section[] {
  return NAVIGATION.map((section) => ({
    ...section,
    items: section.items.filter((item) => !item.scope || hasScope(me, item.scope)),
  })).filter((section) => section.items.length > 0);
}

export interface Crumb {
  crumb?: string;
}

function Breadcrumb() {
  const matches = useMatches();
  const crumb = [...matches]
    .reverse()
    .map((m) => (m.handle as Crumb | undefined)?.crumb)
    .find(Boolean);
  return crumb ? (
    <nav aria-label="Breadcrumb" className={styles.breadcrumb}>
      <span aria-hidden>/</span>
      <span aria-current="page">{crumb}</span>
    </nav>
  ) : null;
}

function GlobalSearch() {
  const input = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const focus = useCallback((event: KeyboardEvent) => {
    event.preventDefault();
    input.current?.focus();
  }, []);
  useShortcut("/", focus);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const query = input.current?.value.trim() ?? "";
    void navigate(query ? `/entities?q=${encodeURIComponent(query)}` : "/entities");
  };
  return (
    <form role="search" aria-label="Everything" className={styles.search} onSubmit={submit}>
      <Search aria-hidden size={16} strokeWidth={1.5} />
      <label htmlFor="global-search" className="visually-hidden">
        Search hosts, IPs, users and images
      </label>
      <input
        id="global-search"
        ref={input}
        type="search"
        placeholder="Search hosts, IPs, users, images"
        autoComplete="off"
        spellCheck={false}
      />
      <kbd aria-hidden>/</kbd>
    </form>
  );
}

function SourceHealth({ me }: { me: Me | undefined }) {
  const canRead = hasScope(me, "sources:read");
  const sources = useQuery({
    queryKey: ["sources", "health"],
    queryFn: async () =>
      unwrap(await api.GET("/v1/sources", { params: { query: { limit: 500 } } })),
    enabled: canRead,
    refetchInterval: 60_000,
  });
  // A source someone turned off is not an alarm, whatever its last run said.
  const failing = sources.data?.items.filter((s) => s.enabled && s.status === "error").length ?? 0;
  if (!canRead || failing === 0) {
    return null;
  }
  return (
    <Link to="/sources" className={styles.health}>
      <CircleAlert aria-hidden size={16} strokeWidth={1.5} />
      {plural(failing, "source")} in error
    </Link>
  );
}

function TokenMenu({ me }: { me: Me }) {
  const signOut = useSignOut();
  const navigate = useNavigate();
  return (
    <MenuTrigger>
      {/* The accessible name starts with the visible initials, for voice control users. */}
      <AriaButton
        className={styles.avatar}
        aria-label={`${initials(me.name)}, token menu for ${me.name}`}
      >
        {initials(me.name)}
      </AriaButton>
      <Popover placement="bottom end" className={styles.popover}>
        <Menu
          className={styles.menu}
          onAction={(key) => {
            if (key === "access") {
              void navigate("/settings/access");
            } else if (key === "sign-out") {
              void signOut();
            }
          }}
        >
          <MenuSection>
            <Header className={styles.menuHeader}>
              <span className={styles.menuName}>{me.name}</span>
              <span className={styles.menuMeta}>
                {me.kind === "user" ? "User token" : "Runner token"},{" "}
                {plural(me.scopes.length, "scope")}
              </span>
            </Header>
          </MenuSection>
          <Separator className={styles.separator} />
          <MenuItem id="access" className={styles.menuItem}>
            Your access
          </MenuItem>
          <MenuItem id="sign-out" className={styles.menuItem}>
            Sign out
          </MenuItem>
        </Menu>
      </Popover>
    </MenuTrigger>
  );
}

function Rail({ sections }: { sections: Section[] }) {
  return (
    <nav aria-label="Main" className={styles.rail}>
      {sections.flatMap((section) =>
        section.items.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === "/"}
            aria-label={item.label}
            title={item.label}
            className={({ isActive }) => `${styles.railLink} ${isActive ? styles.active : ""}`}
          >
            <item.icon aria-hidden size={20} strokeWidth={1.5} />
          </NavLink>
        )),
      )}
    </nav>
  );
}

function Panel({
  sections,
  version,
  onClose,
}: {
  sections: Section[];
  version: string | undefined;
  onClose: (returnFocus?: boolean) => void;
}) {
  const panel = useRef<HTMLDivElement>(null);

  useEffect(() => {
    panel.current?.querySelector<HTMLElement>("a")?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    const onPointer = (event: PointerEvent) => {
      const target = event.target as Element;
      // The toggle closes the panel itself; counting it as "outside" would reopen it.
      if (target.closest?.('[aria-controls="side-menu"]')) {
        return;
      }
      if (panel.current && !panel.current.contains(target)) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("pointerdown", onPointer);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("pointerdown", onPointer);
    };
  }, [onClose]);

  return (
    <div ref={panel} id="side-menu" className={styles.panel}>
      <nav aria-label="Menu">
        {sections.map((section) => (
          <div key={section.label}>
            <p className={styles.sectionLabel}>{section.label}</p>
            {section.items.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) => `${styles.panelLink} ${isActive ? styles.active : ""}`}
                onClick={() => onClose(false)}
              >
                <item.icon aria-hidden size={18} strokeWidth={1.5} />
                {item.label}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      {version && <p className={styles.version}>lykoi {version}</p>}
    </div>
  );
}

export function Shell() {
  const me = useMe().data;
  const health = useHealth().data;
  const [open, setOpen] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);
  const sections = visible(me);

  // Esc and outside clicks give focus back to the toggle; following a link does not.
  const close = useCallback((returnFocus = true) => {
    setOpen(false);
    if (returnFocus) {
      toggle.current?.focus();
    }
  }, []);

  return (
    <div className={styles.shell}>
      <a href="#main" className={styles.skip}>
        Skip to content
      </a>
      <header className={styles.top}>
        <button
          ref={toggle}
          type="button"
          className={styles.hamburger}
          aria-label="Menu"
          aria-expanded={open}
          aria-controls="side-menu"
          onClick={() => setOpen((value) => !value)}
        >
          <MenuIcon aria-hidden size={20} strokeWidth={2} />
        </button>
        <Link to="/" className={styles.brand}>
          <img src={markOnAmber} alt="" width={28} height={28} />
          <span>lykoi</span>
        </Link>
        <Breadcrumb />
        <GlobalSearch />
        <SourceHealth me={me} />
        {me && <TokenMenu me={me} />}
      </header>
      <div className={styles.body}>
        <Rail sections={sections} />
        {open && <Panel sections={sections} version={health?.version} onClose={close} />}
        <main id="main" className={styles.main} tabIndex={-1}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
