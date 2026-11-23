// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A description or fix written by a source, with its bold, code and lists shown as
 * such. Rendered as React text nodes only: nothing from the source becomes HTML.
 */
import { blocks, type Inline } from "../lib/markdown";
import styles from "./SourceText.module.css";

function Inlines({ parts }: { parts: Inline[] }) {
  return parts.map((part, i) =>
    part.kind === "strong" ? (
      <strong key={i}>{part.text}</strong>
    ) : part.kind === "code" ? (
      <code key={i}>{part.text}</code>
    ) : (
      <span key={i}>{part.text}</span>
    ),
  );
}

export function SourceText({ text, className }: { text: string; className?: string }) {
  return (
    <div className={`${styles.text} ${className ?? ""}`}>
      {blocks(text).map((block, i) =>
        block.kind === "paragraph" ? (
          <p key={i}>
            <Inlines parts={block.inlines} />
          </p>
        ) : (
          <ul key={i}>
            {block.items.map((item, j) => (
              <li key={j}>
                <Inlines parts={item} />
              </li>
            ))}
          </ul>
        ),
      )}
    </div>
  );
}
