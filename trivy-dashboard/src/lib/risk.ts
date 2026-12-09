import type { Priority } from "../api/client"

export const PRIORITY_HINT: Record<Priority, string> = {
  P1: "Fix now: severe, likely exploited and reachable",
  P2: "Fix soon",
  P3: "Plan a fix",
  P4: "Low risk in this setup",
}
