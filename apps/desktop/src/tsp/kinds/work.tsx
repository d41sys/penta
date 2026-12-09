/** Agent and work kinds: https://docs.stencil.so/tern/elements/work.html */

import type { KindView } from "../view/node";
import "../styles/work.css";
import { AgentView } from "./workAgent";
import { ChecklistView } from "./workChecklist";
import { PrefsView } from "./workPrefs";
import { ToolView } from "./workTool";

export const WORK_VIEWS: Record<string, KindView> = {
  tool: ToolView,
  agent: AgentView,
  checklist: ChecklistView,
  prefs: PrefsView,
};
