import { useEffect, useState } from "react";
import { findTraffic } from "../../lib/ipc";
import type { TrafficEntry } from "../../lib/types";

export const SEVERITY_VARIANT: Record<string, "danger" | "warn" | "info" | "subtle"> = {
  critical: "danger",
  high: "danger",
  medium: "warn",
  low: "info",
  info: "subtle",
};

/** The recorded exchange behind a finding's proof traffic id, loaded when the id changes. */
export function useProofExchange(trafficId: number | null): TrafficEntry | null {
  const [exchange, setExchange] = useState<TrafficEntry | null>(null);

  useEffect(() => {
    setExchange(null);
    if (trafficId === null) return;
    let active = true;
    void findTraffic(trafficId).then((entry) => {
      if (active) setExchange(entry);
    });
    return () => {
      active = false;
    };
  }, [trafficId]);

  return exchange;
}
