import { describe, expect, it } from "vitest";
import {
  customToolPayload,
  draftFromTool,
  toolFromPayload,
  toolMatchesDraft,
  withSavedTool,
} from "./customTools";

const draft = {
  name: "Invoice probe",
  kind: "http" as const,
  target: "http://127.0.0.1:3000/api/invoices/{{id}}",
};

describe("custom tool editor", () => {
  it("saves the editor as a tool Execute can run unchanged", () => {
    const saved = toolFromPayload(customToolPayload("ct-1", draft), 1);
    expect(saved.id).toBe("ct-1");
    expect(draftFromTool(saved)).toEqual(draft);
    expect(toolMatchesDraft(saved, draft)).toBe(true);
  });

  it("treats an edited target or kind as unsaved, so Execute saves before running", () => {
    const saved = toolFromPayload(customToolPayload("ct-1", draft), 1);
    expect(toolMatchesDraft(saved, { ...draft, target: `${draft.target}?x=1` })).toBe(false);
    expect(toolMatchesDraft(saved, { ...draft, kind: "command" })).toBe(false);
  });

  it("names an unnamed draft and keeps the name it is saved under", () => {
    const unnamed = { ...draft, name: "  " };
    const saved = toolFromPayload(customToolPayload("ct-2", unnamed), 1);
    expect(saved.name).toBe("Custom Tool");
    expect(toolMatchesDraft(saved, unnamed)).toBe(true);
  });

  it("replaces the saved row in place and adds a new one first", () => {
    const a = toolFromPayload(customToolPayload("a", draft), 1);
    const b = toolFromPayload(customToolPayload("b", draft), 1);
    const editedA = toolFromPayload(customToolPayload("a", { ...draft, name: "Edited" }), 2);
    expect(withSavedTool([a, b], editedA).map((t) => [t.id, t.name])).toEqual([
      ["a", "Edited"],
      ["b", "Invoice probe"],
    ]);
    const c = toolFromPayload(customToolPayload("c", draft), 3);
    expect(withSavedTool([a, b], c).map((t) => t.id)).toEqual(["c", "a", "b"]);
  });

  it("opens a damaged template with an empty target", () => {
    const broken = { ...toolFromPayload(customToolPayload("x", draft), 1), template_json: "{" };
    expect(draftFromTool(broken).target).toBe("");
  });
});
