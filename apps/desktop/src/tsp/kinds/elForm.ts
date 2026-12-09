/**
 * Form logic of the `el` kind (https://docs.stencil.so/tern/elements/el.html): checkbox and radio
 * controls, the user's local flips over the program's `checked`, radio groups and a form's
 * `values`. Pure functions over the document, so views and tests share them.
 */

import type { TspNodeRecord } from "../document";

/** What the form logic reads of a surface document. */
export interface ElDocument {
  readonly id: string;
  get(id: string): TspNodeRecord | undefined;
  readonly viewState: ReadonlyMap<string, Readonly<Record<string, unknown>>>;
}

export type ElControlType = "checkbox" | "radio";

/** A local flip: the state the user clicked, and the `checked` prop it was clicked over. */
interface ElFlip {
  readonly value: boolean;
  readonly base: boolean;
}

/** The view-state field a control's flip lives in. */
export const FLIP_FIELD = "flip";

function tagOf(node: TspNodeRecord): string | undefined {
  return node.k === "el" ? (typeof node.p.tag === "string" ? node.p.tag : "div") : undefined;
}

function isForm(node: TspNodeRecord): boolean {
  return tagOf(node) === "form";
}

export function isLabel(node: TspNodeRecord): boolean {
  return tagOf(node) === "label";
}

/** The control type of an `input` el, undefined for anything else (or an unknown type). */
export function controlType(node: TspNodeRecord): ElControlType | undefined {
  if (tagOf(node) !== "input") {
    return undefined;
  }
  const type = node.p.type;
  return type === "checkbox" || type === "radio" ? type : undefined;
}

export function controlName(node: TspNodeRecord): string | undefined {
  const name = node.p.name;
  return typeof name === "string" && name !== "" ? name : undefined;
}

export function controlValue(node: TspNodeRecord): string {
  const value = node.p.value;
  return typeof value === "string" ? value : "on";
}

export function isDisabled(node: TspNodeRecord): boolean {
  return node.p.disabled === true;
}

/** Where a control's flip is kept: by its `key` among its parent's children, else by its id. */
export function flipSlot(node: TspNodeRecord): string {
  return typeof node.p.key === "string"
    ? `el:${node.parent ?? ""}:key:${node.p.key}`
    : `el:id:${node.id}`;
}

function readFlip(doc: ElDocument, node: TspNodeRecord): ElFlip | undefined {
  const flip = doc.viewState.get(flipSlot(node))?.[FLIP_FIELD];
  return flip && typeof flip === "object" ? (flip as ElFlip) : undefined;
}

/** The state drawn: the user's flip while `checked` is still what it was flipped over. */
export function isChecked(doc: ElDocument, node: TspNodeRecord): boolean {
  const prop = node.p.checked === true;
  const flip = readFlip(doc, node);
  return flip && flip.base === prop ? flip.value : prop;
}

function* ancestors(doc: ElDocument, node: TspNodeRecord): Generator<TspNodeRecord> {
  for (let at = node.parent ? doc.get(node.parent) : undefined; at; ) {
    yield at;
    at = at.parent ? doc.get(at.parent) : undefined;
  }
}

/** The nearest `form` around node `id`, the node itself when it is one. */
function nearestForm(doc: ElDocument, id: string): TspNodeRecord | undefined {
  const node = doc.get(id);
  if (!node) {
    return undefined;
  }
  if (isForm(node)) {
    return node;
  }
  for (const at of ancestors(doc, node)) {
    if (isForm(at)) {
      return at;
    }
  }
  return undefined;
}

/** The nearest `label` enclosing `node` (not the node itself). */
export function nearestLabel(doc: ElDocument, node: TspNodeRecord): TspNodeRecord | undefined {
  for (const at of ancestors(doc, node)) {
    if (isLabel(at)) {
      return at;
    }
  }
  return undefined;
}

/** Controls under `root` in document order, not descending into `form`s other than `root`. */
function ownControls(doc: ElDocument, root: TspNodeRecord): TspNodeRecord[] {
  const out: TspNodeRecord[] = [];
  const walk = (node: TspNodeRecord) => {
    for (const id of node.c) {
      const child = doc.get(id);
      if (!child || isForm(child)) {
        continue;
      }
      if (controlType(child)) {
        out.push(child);
      } else {
        walk(child);
      }
    }
  };
  walk(root);
  return out;
}

/** The first control drawn inside `node`, whatever forms lie between. */
export function firstControl(doc: ElDocument, node: TspNodeRecord): TspNodeRecord | undefined {
  for (const id of node.c) {
    const child = doc.get(id);
    if (!child) {
      continue;
    }
    if (controlType(child)) {
      return child;
    }
    const inner = firstControl(doc, child);
    if (inner) {
      return inner;
    }
  }
  return undefined;
}

/** The radios sharing `radio`'s group (itself included); none for an unnamed radio. */
export function radioGroup(doc: ElDocument, radio: TspNodeRecord): TspNodeRecord[] {
  const name = controlName(radio);
  const scope = nearestForm(doc, radio.id) ?? doc.get(doc.id);
  if (!name || !scope) {
    return [];
  }
  return ownControls(doc, scope).filter(
    (node) => controlType(node) === "radio" && controlName(node) === name,
  );
}

/** The form `values` events from node `id` carry; undefined outside every form. */
export function formValues(doc: ElDocument, id: string): Record<string, unknown> | undefined {
  const form = nearestForm(doc, id);
  if (!form) {
    return undefined;
  }
  const groups = new Map<string, TspNodeRecord[]>();
  for (const node of ownControls(doc, form)) {
    const name = controlName(node);
    if (!name || isDisabled(node)) {
      continue;
    }
    const group = groups.get(name);
    if (group) {
      group.push(node);
    } else {
      groups.set(name, [node]);
    }
  }
  const values: Record<string, unknown> = {};
  for (const [name, group] of groups) {
    const radios = group.filter((node) => controlType(node) === "radio");
    if (radios.length > 0) {
      const picked = radios.find((node) => isChecked(doc, node));
      values[name] = picked ? controlValue(picked) : null;
    } else if (group.length === 1 && group[0]) {
      values[name] = isChecked(doc, group[0]);
    } else {
      values[name] = group.filter((node) => isChecked(doc, node)).map(controlValue);
    }
  }
  return values;
}

/**
 * The flips a click on `control` makes, the clicked control first: a checkbox toggles, an
 * unchecked radio checks and unchecks the rest of its group. Empty when nothing changes (a
 * disabled control, a radio already checked).
 */
export function clickFlips(
  doc: ElDocument,
  control: TspNodeRecord,
): Array<{ node: TspNodeRecord; value: boolean }> {
  const type = controlType(control);
  if (!type || isDisabled(control)) {
    return [];
  }
  const checked = isChecked(doc, control);
  if (type === "checkbox") {
    return [{ node: control, value: !checked }];
  }
  if (checked) {
    return [];
  }
  const others = radioGroup(doc, control).filter(
    (node) => node.id !== control.id && isChecked(doc, node),
  );
  return [{ node: control, value: true }, ...others.map((node) => ({ node, value: false }))];
}
