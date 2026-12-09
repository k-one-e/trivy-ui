import { Globe, Home, Network, Ban, ShieldAlert, Flame, LockKeyhole, Wifi } from "lucide-react"
import type { Acceptance, Exposure, Priority, RiskFactor } from "../api/client"
import { cn } from "../lib/utils"
import { PRIORITY_HINT } from "../lib/risk"

const PRIORITY_STYLE: Record<Priority, string> = {
  P1: "bg-red-600 text-white",
  P2: "bg-orange-500 text-white",
  P3: "bg-yellow-400 text-yellow-950",
  P4: "bg-muted text-muted-foreground",
}


export function PriorityBadge({ priority, score }: { priority?: Priority; score?: number }) {
  if (!priority) return null
  return (
    <span className={cn("text-[10px] font-bold px-1.5 py-0.5 rounded tabular-nums", PRIORITY_STYLE[priority])}
      title={`${PRIORITY_HINT[priority]}${score !== undefined ? ` (risk score ${score})` : ""}`}>
      {priority}
    </span>
  )
}

const EXPOSURE: Record<Exposure, { label: string; icon: typeof Globe; className: string }> = {
  internet: { label: "Internet, no SSO", icon: Globe, className: "text-red-600 dark:text-red-400" },
  internet_gated: { label: "Internet, behind SSO", icon: LockKeyhole, className: "text-amber-600 dark:text-amber-400" },
  lan: { label: "LAN/VPN only", icon: Wifi, className: "text-muted-foreground" },
  node: { label: "Node port / host", icon: Home, className: "text-orange-600 dark:text-orange-400" },
  cluster: { label: "Cluster only", icon: Network, className: "text-muted-foreground" },
  none: { label: "No service", icon: Ban, className: "text-muted-foreground" },
}

export function ExposureLabel({ exposure }: { exposure?: Exposure }) {
  if (!exposure) return <span className="text-muted-foreground">unknown</span>
  const e = EXPOSURE[exposure]
  return (
    <span className={cn("inline-flex items-center gap-1 whitespace-nowrap", e.className)}>
      <e.icon className="h-3 w-3" aria-hidden="true" />{e.label}
    </span>
  )
}

export function ExploitChips({ kev, kevSince, epss }: { kev?: boolean; kevSince?: string; epss?: number }) {
  return (
    <>
      {kev && (
        <span className="inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.5 rounded bg-red-600/15 text-red-700 dark:text-red-300"
          title={`Listed in CISA's Known Exploited Vulnerabilities${kevSince ? ` since ${kevSince}` : ""}`}>
          <Flame className="h-3 w-3" aria-hidden="true" />KEV
        </span>
      )}
      {epss !== undefined && epss >= 0.01 && (
        <span className={cn("text-[10px] font-semibold px-1.5 py-0.5 rounded tabular-nums",
          epss >= 0.5 ? "bg-red-500/10 text-red-700 dark:text-red-300" : epss >= 0.1 ? "bg-orange-500/10 text-orange-700 dark:text-orange-300" : "bg-muted text-muted-foreground")}
          title="EPSS: probability of exploitation in the next 30 days">
          EPSS {(epss * 100).toFixed(epss >= 0.1 ? 0 : 1)}%
        </span>
      )}
    </>
  )
}

export function AcceptedChip({ accepted }: { accepted?: Acceptance }) {
  if (!accepted) return null
  return (
    <span className="inline-flex items-center gap-1 text-[10px] font-semibold px-1.5 py-0.5 rounded bg-sky-500/10 text-sky-700 dark:text-sky-300"
      title={`${accepted.reason} (rule: ${accepted.rule})`}>
      <ShieldAlert className="h-3 w-3" aria-hidden="true" />accepted until {accepted.expires}
    </span>
  )
}

const FACTOR_LABEL: Record<RiskFactor["factor"], string> = {
  base: "Severity",
  exploit: "Exploitability",
  exposure: "Exposure",
  fixable: "Fix",
  runtime: "Runtime",
  floor: "Floor",
}

// Why a finding has its priority: every factor of the score with its multiplier.
export function RiskFactors({ factors, score }: { factors: RiskFactor[]; score: number }) {
  if (!factors?.length) return null
  return (
    <div className="rounded-lg border bg-muted/30 p-2 text-xs">
      <p className="font-medium mb-1">Why this priority (risk score {score})</p>
      <ul className="space-y-0.5">
        {factors.map((factor) => (
          <li key={factor.factor} className="flex gap-2">
            <span className="w-24 shrink-0 text-muted-foreground">{FACTOR_LABEL[factor.factor]}</span>
            <span className="w-12 shrink-0 font-mono tabular-nums">{factor.factor === "base" ? factor.multiplier.toFixed(1) : factor.factor === "floor" ? "→ P2" : `×${factor.multiplier}`}</span>
            <span>{factor.reason}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
