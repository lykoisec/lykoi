// SPDX-License-Identifier: AGPL-3.0-or-later
import { Exploitation } from "../../components/Exploitation";
import { Link } from "react-router";

import { Loading, LoadError } from "../../components/BlockState";
import { KindIcon } from "../../components/EntityKind";
import { SeverityPill } from "../../components/SeverityPill";
import { TechnicalValue } from "../../components/TechnicalValue";
import { SourceText } from "../../components/SourceText";
import { plural } from "../../lib/format";
import { useAffected, useProblem } from "./data";
import { problemId, problemPath, type Group } from "./problem";
import styles from "./ProblemPanel.module.css";

const SHOWN = 5;

/** The detail panel for one problem in the Findings list. */
export function ProblemPanel({ group }: { group: Group }) {
  const detail = useProblem(group.key);
  const affected = useAffected(group.key);
  const id = problemId(group);

  return (
    <div className={styles.panel}>
      <p className={styles.meta}>
        <SeverityPill severity={group.severity} />
        <span>
          {group.sources.join(", ")}
          {id && id !== group.title && (
            <>
              {group.sources.length ? ", " : ""}
              <code>{id}</code>
            </>
          )}
        </span>
      </p>
      <h2 className={styles.title}>{group.title}</h2>
      <Exploitation facts={group.exploitation} />

      {detail.isPending && <Loading label="Loading the problem" rows={2} />}
      {detail.isError && <LoadError what="the problem" error={detail.error} />}
      {detail.data && (
        <>
          <Fact label="What it is">
            <SourceText text={detail.data.description ?? "The source gave no description."} />
          </Fact>
          <Fact label="Why it matters here">
            {
              "It adds risk to each affected entity; their pages show how much, and any incident it is part of."
            }
          </Fact>
          <Fact label="How to fix it">
            <SourceText
              text={detail.data.remediation ?? "The source gave no fix. Check its references."}
            />
          </Fact>
          <References references={detail.data.references ?? []} />
        </>
      )}

      <section aria-labelledby="affected" className={styles.section}>
        <h3 id="affected" className={styles.label}>
          Affected: {plural(group.entities, "entity", "entities")}
        </h3>
        {affected.data && (
          <ul className={styles.entities}>
            {affected.data.entities.slice(0, SHOWN).map((entity) => (
              <li key={entity.id}>
                <KindIcon kind={entity.kind} />
                <Link to={`/entities/${entity.id}`} className={styles.mono}>
                  {entity.display_name ?? entity.id}
                </Link>
              </li>
            ))}
          </ul>
        )}
        {affected.data && group.entities > Math.min(SHOWN, affected.data.entities.length) && (
          <p className={styles.more}>
            +{group.entities - Math.min(SHOWN, affected.data.entities.length)} more
          </p>
        )}
      </section>

      <p className={styles.label}>{plural(group.findings, "occurrence")} with these filters</p>

      <Link to={problemPath(group.key)} className={styles.open}>
        Open problem
      </Link>
    </div>
  );
}

/** Links from the source are untrusted: shown as text to copy, never as active links. */
export function References({ references }: { references: string[] }) {
  if (!references.length) {
    return null;
  }
  return (
    <section className={styles.section}>
      <h3 className={styles.label}>References from the source</h3>
      <ul className={styles.references}>
        {references.map((reference) => (
          <li key={reference}>
            <TechnicalValue value={reference} max={44} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <section className={styles.section}>
      <h3 className={styles.label}>{label}</h3>
      <div className={styles.text}>{children}</div>
    </section>
  );
}
