/**
 * Turns wheel and trackpad scrolling over the tab list into one tab step per gesture.
 *
 * A gesture is a run of wheel events with no pause longer than `WHEEL_QUIET_MS`; a trackpad
 * swipe's momentum keeps it going. It steps once its travel reaches `WHEEL_STEP_PX`, then stays
 * locked until the run ends, so one swipe or one quick spin moves one tab.
 */
export interface WheelGate {
  /** When the last wheel event arrived (ms); the gesture ends after a quiet pause. */
  lastAt: number;
  /** Travel so far in this gesture (px; positive towards the next tab). */
  travel: number;
  /** Whether this gesture already stepped. */
  stepped: boolean;
}

export const WHEEL_QUIET_MS = 160;
const WHEEL_STEP_PX = 24;
const LINE_PX = 16;
const PAGE_PX = 400;

export const IDLE_WHEEL_GATE: WheelGate = { lastAt: -Infinity, travel: 0, stepped: false };

/** A wheel event's travel in px along its dominant axis; positive is down or right. */
export function wheelTravel(deltaX: number, deltaY: number, deltaMode: number): number {
  const delta = Math.abs(deltaX) > Math.abs(deltaY) ? deltaX : deltaY;
  return delta * (deltaMode === 1 ? LINE_PX : deltaMode === 2 ? PAGE_PX : 1);
}

/** Feeds one wheel event (`travel` px at `now` ms); `step` is the tab move it makes, if any. */
export function feedWheel(
  gate: WheelGate,
  travel: number,
  now: number,
): { gate: WheelGate; step: -1 | 0 | 1 } {
  const fresh = now - gate.lastAt > WHEEL_QUIET_MS;
  const sum = (fresh ? 0 : gate.travel) + travel;
  const stepped = fresh ? false : gate.stepped;
  if (stepped || Math.abs(sum) < WHEEL_STEP_PX) {
    return { gate: { lastAt: now, travel: sum, stepped }, step: 0 };
  }
  return { gate: { lastAt: now, travel: 0, stepped: true }, step: sum > 0 ? 1 : -1 };
}
