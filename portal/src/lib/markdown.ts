// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The small part of Markdown that tools write in descriptions and fixes: paragraphs,
 * "- " lists, **bold** and `code`. The text comes from sources and is untrusted, so
 * this never produces HTML: it returns plain data that React renders as text. Links,
 * images and HTML in the text stay literal characters.
 */

export type Inline = { kind: "text" | "strong" | "code"; text: string };
export type Block = { kind: "paragraph"; inlines: Inline[] } | { kind: "list"; items: Inline[][] };

const LIST_ITEM = /^\s*[-*]\s+(.*)$/;
// `code` first, so ** inside code stays as it is; an unclosed marker is plain text.
const INLINE = /`([^`\n]+)`|\*\*([^*\n](?:[^\n]*?[^*\n])?)\*\*/g;

export function inlines(text: string): Inline[] {
  const out: Inline[] = [];
  let last = 0;
  for (const match of text.matchAll(INLINE)) {
    const at = match.index ?? 0;
    if (at > last) out.push({ kind: "text", text: text.slice(last, at) });
    if (match[1] !== undefined) out.push({ kind: "code", text: match[1] });
    else out.push({ kind: "strong", text: match[2] ?? "" });
    last = at + match[0].length;
  }
  if (last < text.length) out.push({ kind: "text", text: text.slice(last) });
  return out;
}

export function blocks(text: string): Block[] {
  const out: Block[] = [];
  let paragraph: string[] = [];
  let list: string[] = [];
  const flush = () => {
    if (paragraph.length) out.push({ kind: "paragraph", inlines: inlines(paragraph.join(" ")) });
    if (list.length) out.push({ kind: "list", items: list.map(inlines) });
    paragraph = [];
    list = [];
  };
  for (const raw of text.replace(/\r\n?/g, "\n").split("\n")) {
    const line = raw.trim();
    const item = LIST_ITEM.exec(raw);
    if (!line) {
      flush();
    } else if (item) {
      if (paragraph.length) flush();
      list.push((item[1] ?? "").trim());
    } else {
      if (list.length) flush();
      paragraph.push(line);
    }
  }
  flush();
  return out;
}
