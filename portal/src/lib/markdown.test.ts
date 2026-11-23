// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";

import { blocks, inlines } from "./markdown";

describe("markdown from sources", () => {
  it("reads Prowler's bold, code and lists", () => {
    const text =
      "Apply **least privilege**: avoid attaching AWS-managed policies that grant `*:*`.\n" +
      "- Use **customer-managed**, scoped policies per role\n" +
      "- Prefer temporary elevation";

    expect(blocks(text)).toEqual([
      {
        kind: "paragraph",
        inlines: [
          { kind: "text", text: "Apply " },
          { kind: "strong", text: "least privilege" },
          { kind: "text", text: ": avoid attaching AWS-managed policies that grant " },
          { kind: "code", text: "*:*" },
          { kind: "text", text: "." },
        ],
      },
      {
        kind: "list",
        items: [
          [
            { kind: "text", text: "Use " },
            { kind: "strong", text: "customer-managed" },
            { kind: "text", text: ", scoped policies per role" },
          ],
          [{ kind: "text", text: "Prefer temporary elevation" }],
        ],
      },
    ]);
  });

  it("keeps HTML, links and unclosed markers as text", () => {
    const hostile = '<img src=x onerror="alert(1)"> [click](javascript:alert(1)) **open';

    expect(inlines(hostile)).toEqual([{ kind: "text", text: hostile }]);
  });

  it("leaves a lone asterisk alone, as in Action:'*'", () => {
    expect(inlines("allow `Action:'*'` on Resource:'*'")).toEqual([
      { kind: "text", text: "allow " },
      { kind: "code", text: "Action:'*'" },
      { kind: "text", text: " on Resource:'*'" },
    ]);
  });

  it("joins wrapped lines and splits paragraphs on blank lines", () => {
    expect(blocks("one\ntwo\n\nthree").map((b) => b.kind)).toEqual(["paragraph", "paragraph"]);
    expect(blocks("one\ntwo")).toEqual([
      { kind: "paragraph", inlines: [{ kind: "text", text: "one two" }] },
    ]);
  });
});
