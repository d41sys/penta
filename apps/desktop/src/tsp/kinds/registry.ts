/**
 * Kind → view. Each group file exports its map; a kind without a view draws its text and
 * children. Group files must not read imports from `../view/*` at module load (only inside
 * components): `view/node.tsx` imports this registry, so those modules are mid-evaluation then.
 */

import type { KindView } from "../view/node";
import { CHROME_VIEWS } from "./chrome";
import { DATA_VIEWS } from "./data";
import { EL_VIEWS } from "./el";
import { INPUT_VIEWS } from "./input";
import { LAYOUT_VIEWS } from "./layout";
import { LISTS_VIEWS } from "./lists";
import { MOTION_VIEWS } from "./motion";
import { TEXT_VIEWS } from "./text";
import { TEXT_TERM_VIEWS } from "./textTerm";
import { WORK_VIEWS } from "./work";

export const KIND_VIEWS: Readonly<Record<string, KindView>> = {
  ...LAYOUT_VIEWS,
  ...TEXT_VIEWS,
  ...TEXT_TERM_VIEWS,
  ...DATA_VIEWS,
  ...MOTION_VIEWS,
  ...LISTS_VIEWS,
  ...INPUT_VIEWS,
  ...CHROME_VIEWS,
  ...WORK_VIEWS,
  ...EL_VIEWS,
};
