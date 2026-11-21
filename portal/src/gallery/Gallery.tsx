// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Every component with its states, to compare with private/portal-design/png/90-components.png
 * and for the screenshot and accessibility tests. Development builds only: the values here
 * are demo values and never ship.
 */
import { RefreshCw } from "lucide-react";
import { useState, type ReactNode } from "react";

import { Accordion, AccordionRow } from "../components/AccordionRow";
import { Empty, LoadError, Loading, LoadMore, NoPermission } from "../components/BlockState";
import { Button, IconButton } from "../components/Button";
import { ConfirmDialog, InlineAlert, Toast } from "../components/Feedback";
import { Checkbox, RadioCards, TextField } from "../components/Fields";
import { Chip, MenuChip, Segmented, SeverityChip } from "../components/Filters";
import { ListRow, RowTitle } from "../components/ListRow";
import { RiskBreakdown } from "../components/RiskBreakdown";
import { SeverityPill } from "../components/SeverityPill";
import { Status } from "../components/Status";
import { TechnicalValue } from "../components/TechnicalValue";
import { Time } from "../components/Time";
import { ApiError } from "../api/client";
import styles from "./Gallery.module.css";

// Pinned so the page looks the same on every run.
const NOW = new Date("2026-11-20T11:33:40Z");
const TWELVE_MIN_AGO = "2026-11-20T11:21:40Z";
const HOSTILE = "<img src=x onerror=alert(1)>";

function Section({
  title,
  intro,
  children,
}: {
  title: string;
  intro: string;
  children: ReactNode;
}) {
  return (
    <section className={styles.section} aria-labelledby={title}>
      <h2 id={title}>{title}</h2>
      <p className={styles.intro}>{intro}</p>
      {children}
    </section>
  );
}

function State({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className={styles.state}>
      <span className={styles.label}>{label}</span>
      <div className={styles.sample}>{children}</div>
    </div>
  );
}

function IncidentRow({ status, selected = false }: { status: string; selected?: boolean }) {
  return (
    <ListRow to="/incidents/demo" selected={selected} dimmed={status === "Resolved"}>
      <SeverityPill severity="critical" />
      <RowTitle>
        Possible SSH compromise on <span className={styles.mono}>web-prod-03</span>
      </RowTitle>
      <span className={styles.muted}>{status}</span>
      <Time value={TWELVE_MIN_AGO} now={NOW} />
    </ListRow>
  );
}

export function Gallery() {
  const [onlyFindings, setOnlyFindings] = useState(true);
  const [critical, setCritical] = useState(true);
  const [statuses, setStatuses] = useState(new Set(["open", "acknowledged"]));
  const [period, setPeriod] = useState("7d");
  const [verify, setVerify] = useState(true);
  const [preset, setPreset] = useState("analyst");
  const [dialog, setDialog] = useState(false);
  const [expanded, setExpanded] = useState<string | null>("wazuh");

  return (
    <main className={styles.page}>
      <h1>Components</h1>
      <p className={styles.intro}>
        Every piece the portal screens use, with its states. Tokens come from DESIGN.md as CSS
        variables. Icons: Lucide, 1.5 px stroke.
      </p>

      <div className={styles.grid}>
        <Section
          title="Severity pill"
          intro="Always the word plus the colour, never the colour alone. OCSF severities map to six words."
        >
          <State label="Default">
            {(["critical", "high", "medium", "low", "informational", "unknown"] as const).map(
              (s) => (
                <SeverityPill key={s} severity={s} />
              ),
            )}
          </State>
          <State label="With a count">
            <SeverityPill severity="critical" count={41} />
          </State>
        </Section>

        <Section
          title="Technical value"
          intro="Long values are cut in the middle, with the full value on hover and focus and a copy button. IPs are never cut."
        >
          <State label="Middle cut">
            <TechnicalValue value="srv-batch-reporting-nightly-reconciliation-worker-007-eu-west-1" />
          </State>
          <State label="Hash">
            <TechnicalValue value="sha256:3f5e9c1b2a7d4e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a" />
          </State>
          <State label="Never cut: IPv6">
            <TechnicalValue value="2001:0db8:85a3:0000:0000:8a2e:0370:7334" max={12} />
          </State>
          <State label="Untrusted text, shown as text">
            <TechnicalValue value={HOSTILE} copy={false} />
          </State>
        </Section>

        <Section
          title="Buttons"
          intro="The label says what happens. One amber button per screen. Press: scale 0.97 in 120 ms."
        >
          <State label="Primary (amber)">
            <Button variant="primary">Acknowledge incident</Button>
          </State>
          <State label="Strong, danger, secondary, quiet">
            <Button variant="strong">Done, back to tokens</Button>
            <Button variant="danger">Delete source</Button>
            <Button>Resolve incident</Button>
            <Button variant="quiet">Skip for now</Button>
          </State>
          <State label="Disabled, working, icon only">
            <Button isDisabled>Running</Button>
            <Button isWorking workingLabel="Acknowledging">
              Acknowledge incident
            </Button>
            <IconButton label="Refresh">
              <RefreshCw size={16} strokeWidth={1.5} />
            </IconButton>
          </State>
        </Section>

        <Section
          title="Time"
          intro="Relative in lists, absolute ISO 8601 in UTC on hover and in details. Tabular numbers."
        >
          <State label="In a list">
            <Time value={TWELVE_MIN_AGO} now={NOW} />
          </State>
          <State label="In details">
            <Time value={TWELVE_MIN_AGO} absolute />
          </State>
        </Section>

        <Section
          title="Source and runner status"
          intro="Icon plus word, never colour alone. Teal only for working connections."
        >
          <div className={styles.statuses}>
            <Status kind="connected" detail="Wazuh 4.14.9" />
            <Status kind="ready" detail="Daily 03:00" />
            <Status kind="imported" detail="1,284 records" />
            <Status kind="running" detail="2 min" />
            <Status kind="importing" />
            <Status kind="error" detail="Token rejected (401)" />
            <Status kind="runner-offline" />
            <Status kind="paused" />
            <Status kind="skipped" />
            <Status kind="not-set-up" />
          </div>
        </Section>

        <Section
          title="Risk breakdown"
          intro="Never a bare number: a bar split by domain and the list of what adds each point."
        >
          <div className={styles.columns}>
            <RiskBreakdown
              score={86}
              lines={[
                { label: "Endpoint", points: 34, to: "/findings" },
                { label: "Vulnerability", points: 31, to: "/findings" },
                { label: "Threat intelligence", points: 21, to: "/incidents" },
              ]}
            />
            <RiskBreakdown score={0} lines={[]} />
          </div>
        </Section>

        <Section
          title="List row"
          intro="The whole row is one link, at least 52 px tall. Selected rows get the surface fill and a 2 px ink edge."
        >
          <State label="Default">
            <IncidentRow status="Open" />
          </State>
          <State label="Selected">
            <IncidentRow status="Open" selected />
          </State>
          <State label="Resolved">
            <IncidentRow status="Resolved" />
          </State>
        </Section>

        <Section
          title="Form fields"
          intro="Real labels, help under the field, errors that say what to type."
        >
          <div className={styles.columns}>
            <TextField
              label="Wazuh API URL"
              help="Usually port 55000."
              mono
              defaultValue="https://wazuh.example.internal"
            />
            <TextField
              label="Wazuh API URL (error)"
              mono
              defaultValue="wazuh.example.internal"
              error="Start it with https://, for example https://wazuh.example.internal:55000"
            />
            <TextField label="Connector" mono isDisabled defaultValue="prowler" />
            <TextField label="API token" mono secretSet />
          </div>
          <State label="Checkbox and radio cards">
            <Checkbox isSelected={verify} onChange={setVerify}>
              Verify the TLS certificate
            </Checkbox>
          </State>
          <RadioCards
            label="Access"
            value={preset}
            onChange={setPreset}
            options={[
              {
                value: "read",
                label: "Read-only",
                description: "Sees everything, changes nothing",
              },
              {
                value: "analyst",
                label: "Analyst",
                description: "Read-only, plus acknowledging incidents",
              },
            ]}
          />
        </Section>

        <Section
          title="Filters"
          intro="Chips toggle and stay in one row above the list. Filters live in the URL."
        >
          <State label="Chips">
            <Chip label="Only with findings" selected={onlyFindings} onChange={setOnlyFindings} />
            <MenuChip
              label="Status"
              options={[
                { id: "open", label: "Open" },
                { id: "acknowledged", label: "Acknowledged" },
                { id: "resolved", label: "Resolved" },
              ]}
              selected={statuses}
              onChange={setStatuses}
            />
            <SeverityChip
              severity="critical"
              count={41}
              selected={critical}
              onChange={setCritical}
            />
          </State>
          <State label="Segmented">
            <Segmented
              label="Period"
              value={period}
              onChange={setPeriod}
              options={[
                { id: "24h", label: "24 hours" },
                { id: "7d", label: "7 days" },
                { id: "30d", label: "30 days" },
              ]}
            />
          </State>
        </Section>

        <Section
          title="Toasts"
          intro="Bottom centre, one at a time, 5 s, paused on hover and focus. Errors stay until closed."
        >
          <div className={styles.stack}>
            <Toast
              message={{
                tone: "success",
                text: "Incident acknowledged",
                action: { label: "Undo", onAction: () => undefined },
              }}
              onClose={() => undefined}
            />
            <Toast
              message={{
                tone: "error",
                text: "Couldn't acknowledge the incident. This token lacks incidents:write.",
              }}
              onClose={() => undefined}
            />
          </div>
        </Section>

        <Section
          title="Inline alert and confirmation dialog"
          intro="An alert says what happened, since when, what it stopped and how to fix it. Dialogs only for what cannot be undone."
        >
          <InlineAlert
            title="OpenCTI rejected the API token (401) at 06:12 UTC"
            action={<Button variant="primary">Update API token</Button>}
          >
            Nothing has been enriched since. Paste a new token to fix it.
          </InlineAlert>
          <State label="Confirmation dialog">
            <Button variant="danger" onPress={() => setDialog(true)}>
              Revoke token
            </Button>
          </State>
          <ConfirmDialog
            isOpen={dialog}
            onOpenChange={setDialog}
            title="Revoke maria-soc?"
            keepLabel="Keep token"
            confirmLabel="Revoke token"
            onConfirm={() => setDialog(false)}
          >
            Anything using maria-soc stops working at once. This cannot be undone.
          </ConfirmDialog>
        </Section>

        <Section
          title="Accordion row"
          intro="One row open at a time. Folded rows say where they stand in words."
        >
          <Accordion expanded={expanded} onExpandedChange={setExpanded}>
            <AccordionRow
              id="wazuh"
              name="Wazuh"
              description="Agents, alerts, vulnerabilities and configuration checks."
              status={<Status kind="connected" detail="Wazuh 4.14.9" />}
            >
              <p className={styles.muted}>Connection settings go here.</p>
            </AccordionRow>
            <AccordionRow
              id="prowler"
              name="Prowler"
              description="Cloud posture checks for AWS, Azure and Google Cloud."
              status={<Status kind="not-set-up" />}
            >
              <p className={styles.muted}>Runner settings go here.</p>
            </AccordionRow>
          </Accordion>
        </Section>

        <Section
          title="Page and block states"
          intro="Loading is static grey blocks. Empty invites action. Error says what failed. No permission names the scope."
        >
          <div className={styles.columns}>
            <Loading label="Loading incidents" rows={3} />
            <Empty title="No incidents right now" action={<Button>See open findings</Button>}>
              Lykoi opens one when signals from different sources match a rule.
            </Empty>
            <Empty
              title="Connect your first source"
              install
              action={<Button>Connect your first source</Button>}
            >
              Nothing to show until a tool reports.
            </Empty>
            <LoadError
              what="incidents"
              error={
                new ApiError({ type: "about:blank", status: 503, title: "Service Unavailable" })
              }
              onRetry={() => undefined}
            />
            <NoPermission what="incidents" scope="incidents:read" />
          </div>
          <State label="Long lists">
            <div className={styles.stack}>
              <LoadMore
                shown={50}
                total={10407}
                hasMore
                isLoading={false}
                onLoadMore={() => undefined}
              />
              <LoadMore shown={50} hasMore isLoading={false} onLoadMore={() => undefined} />
              <LoadMore shown={50} hasMore isLoading onLoadMore={() => undefined} />
              <LoadMore
                shown={137}
                hasMore={false}
                isLoading={false}
                onLoadMore={() => undefined}
              />
            </div>
          </State>
        </Section>
      </div>
    </main>
  );
}
