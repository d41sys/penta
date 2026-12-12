import { describe, expect, it } from "vitest";
import { TspDocument, type TspNodeRecord } from "../document";
import type { TspWireNode } from "../protocol";
import { clickFlips, FLIP_FIELD, flipSlot, formValues, isChecked } from "./elForm";

const el = (id: string, p: Record<string, unknown>, c: TspWireNode[] = []): TspWireNode => ({
  id,
  k: "el",
  p,
  c,
});
const input = (id: string, p: Record<string, unknown>) => el(id, { tag: "input", ...p });

function documentOf(...nodes: TspWireNode[]): TspDocument {
  const doc = new TspDocument({ id: "sf" });
  doc.applyFrame(1, [["add", "main", "sf", null, { id: "main", k: "col", c: nodes }]]);
  return doc;
}

/** Applies a click's flips the way the view does. */
function click(doc: TspDocument, id: string): void {
  const node = doc.get(id) as TspNodeRecord;
  for (const flip of clickFlips(doc, node)) {
    doc.setViewState(flipSlot(flip.node), FLIP_FIELD, {
      value: flip.value,
      base: flip.node.p.checked === true,
    });
  }
}

// The worked example of https://docs.stencil.so/tern/elements/el.html#form-values.
const worked = () =>
  documentOf(
    el("form", { tag: "form" }, [
      input("s", { type: "radio", name: "size", value: "s" }),
      input("l", { type: "radio", name: "size", value: "l" }),
      input("notify", { type: "checkbox", name: "notify", checked: true }),
      input("a", { type: "checkbox", name: "tags", value: "a", checked: true }),
      input("b", { type: "checkbox", name: "tags", value: "b" }),
      input("c", { type: "checkbox", name: "tags", value: "c", checked: true }),
      input("off", { type: "checkbox", name: "off", checked: true, disabled: true }),
      input("anon", { type: "checkbox", checked: true }),
      el("inner", { tag: "form" }, [
        input("x", { type: "radio", name: "size", value: "x", checked: true }),
      ]),
      el("go", { tag: "button" }),
    ]),
  );

describe("el form values", () => {
  it("groups a form's own enabled, named controls as the spec's worked example does", () => {
    const doc = worked();
    expect(formValues(doc, "go")).toEqual({ size: null, notify: true, tags: ["a", "c"] });
    click(doc, "l");
    click(doc, "b");
    expect(formValues(doc, "go")).toEqual({ size: "l", notify: true, tags: ["a", "b", "c"] });
  });

  it("has no values outside every form", () => {
    expect(formValues(documentOf(el("p", { tag: "p" })), "p")).toBeUndefined();
  });

  it("checks a radio by unchecking the rest of its group only, never a nested form's", () => {
    const doc = worked();
    click(doc, "s");
    click(doc, "l");
    expect(isChecked(doc, doc.get("s") as TspNodeRecord)).toBe(false);
    expect(isChecked(doc, doc.get("x") as TspNodeRecord)).toBe(true);
    expect(clickFlips(doc, doc.get("l") as TspNodeRecord)).toEqual([]);
    expect(clickFlips(doc, doc.get("off") as TspNodeRecord)).toEqual([]);
  });

  it("draws a changed checked over the user's flip, and keeps the flip across other updates", () => {
    const doc = worked();
    click(doc, "a");
    doc.applyFrame(2, [["set", "a", { class: "picked" }]]);
    expect(isChecked(doc, doc.get("a") as TspNodeRecord)).toBe(false);
    click(doc, "b");
    doc.applyFrame(3, [["set", "b", { checked: false, class: "x" }]]);
    expect(isChecked(doc, doc.get("b") as TspNodeRecord)).toBe(true);
    doc.applyFrame(4, [["set", "c", { checked: false }]]);
    expect(isChecked(doc, doc.get("c") as TspNodeRecord)).toBe(false);
    click(doc, "c");
    doc.applyFrame(5, [["set", "c", { checked: null }]]);
    expect(isChecked(doc, doc.get("c") as TspNodeRecord)).toBe(true);
    doc.applyFrame(6, [["set", "c", { checked: true }]]);
    expect(isChecked(doc, doc.get("c") as TspNodeRecord)).toBe(true);
  });

  it("remembers a keyed flip across a re-add under the same parent", () => {
    const doc = worked();
    doc.applyFrame(2, [["set", "b", { key: "kb" }]]);
    click(doc, "b");
    doc.applyFrame(3, [
      ["del", "b"],
      [
        "add",
        "b2",
        "form",
        "c",
        input("b2", { type: "checkbox", name: "tags", value: "b", key: "kb" }),
      ],
    ]);
    expect(isChecked(doc, doc.get("b2") as TspNodeRecord)).toBe(true);
  });
});
