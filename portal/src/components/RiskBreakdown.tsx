// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link } from "react-router";

import { formatNumber, plural } from "../lib/format";
import styles from "./RiskBreakdown.module.css";

export interface RiskLine {
  label: string;
  points: number;
  /** Where the points come from: a finding or an incident. */
  to?: string;
}

/**
 * Never a bare number: the score out of 100, a bar split by domain and the list of
 * what adds each point (components board).
 */
export function RiskBreakdown({
  score,
  lines,
  show = 3,
  moreTo,
}: {
  score: number;
  lines: RiskLine[];
  show?: number;
  moreTo?: string;
}) {
  const shown = lines.slice(0, show);
  const hidden = lines.length - shown.length;
  return (
    <div className={styles.risk}>
      <p className={styles.score}>
        <span className="tabular">{formatNumber(Math.round(score))}</span>
        <span className={styles.of}> of 100</span>
      </p>
      {lines.length === 0 ? (
        <p className={styles.none}>Nothing adds risk to this entity right now.</p>
      ) : (
        <>
          <div className={styles.bar} role="img" aria-label={`Risk ${Math.round(score)} of 100`}>
            {lines.map((line, index) => (
              <span
                key={`${line.label}-${index}`}
                className={styles.segment}
                style={{ width: `${Math.min(100, line.points)}%` }}
              />
            ))}
          </div>
          <ul className={styles.lines}>
            {shown.map((line, index) => (
              <li key={`${line.label}-${index}`}>
                {line.to ? <Link to={line.to}>{line.label}</Link> : <span>{line.label}</span>}
                <span className="tabular">{formatNumber(line.points)}</span>
              </li>
            ))}
          </ul>
          {hidden > 0 && moreTo && (
            <Link to={moreTo} className={styles.more}>
              {plural(hidden, "more contribution")}
            </Link>
          )}
        </>
      )}
    </div>
  );
}
