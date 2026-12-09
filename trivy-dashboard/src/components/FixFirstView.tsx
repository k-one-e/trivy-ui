import { useEffect, useState } from "react"
import { ArrowUpCircle, ChevronDown, ChevronRight, Hammer, Loader2, RefreshCw, ShieldCheck, Clock, Flame } from "lucide-react"
import { api, type FixFirstList, type FixPlan, type ReportRef } from "../api/client"
import { Button } from "./ui/button"
import { PriorityBadge } from "./RiskBits"
import { cn } from "../lib/utils"

interface FixFirstViewProps {
  cluster?: string
  namespace?: string
  onOpenReport: (ref: ReportRef) => void
}

// Which upgrades remove the most risk: one card per image, ranked by the risk
// its fixable findings carry, with what to do about it.
export function FixFirstView({ cluster, namespace, onOpenReport }: FixFirstViewProps) {
  const [data, setData] = useState<FixFirstList | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  const [showAccepted, setShowAccepted] = useState(false)
  const [expanded, setExpanded] = useState<string | null>(null)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    void Promise.resolve().then(() => {
      setLoading(true)
      setError(undefined)
      api.getFixFirst({ cluster, namespace, showAccepted }, controller.signal)
        .then(setData)
        .catch((err) => {
          if (!(err instanceof Error && err.name === "AbortError")) setError(err instanceof Error ? err.message : "Failed to load fix-first plans")
        })
        .finally(() => setLoading(false))
    })
    return () => controller.abort()
  }, [cluster, namespace, showAccepted, reload])

  const items = data?.items ?? []
  const checking = items.some((item) => item.action !== "rebuild" && !item.advice.checked_at)
  const totalRemovable = items.reduce((sum, item) => sum + item.removable_risk, 0)

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold">Fix first</h2>
          <p className="text-sm text-muted-foreground">
            Images ranked by what an upgrade removes{namespace ? ` in ${namespace}` : ""}: P1 findings first, then P2, then the risk of all P1–P3 findings. Accepted risks are left out.
          </p>
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant={showAccepted ? "default" : "outline"} aria-pressed={showAccepted} onClick={() => setShowAccepted((value) => !value)}>
            Include accepted
          </Button>
          <Button size="sm" variant="outline" className="gap-1.5" onClick={() => setReload((n) => n + 1)} disabled={loading}>
            <RefreshCw className={cn("h-4 w-4", loading && "animate-spin")} />Refresh
          </Button>
        </div>
      </div>

      {data && (
        <p className="text-sm text-muted-foreground" aria-live="polite">
          {items.length} image{items.length === 1 ? "" : "s"} with fixes · removable risk {Math.round(totalRemovable).toLocaleString()}
          {data.low_risk_only > 0 && ` · ${data.low_risk_only} more with only low-risk (P4) fixes`}
          {data.without_fix > 0 && ` · ${data.without_fix} with nothing to fix yet`}
          {checking && " · checking registries for newer tags…"}
          {data.feeds.kev_entries === 0 && " · exploit data (KEV/EPSS) not loaded yet"}
        </p>
      )}
      {error && <p className="text-sm text-destructive">{error}</p>}
      {loading && !data && (
        <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /></div>
      )}
      {data && !data.indexed && (
        <p className="text-sm text-muted-foreground">The CVE index is turned off on this server (CVE_INDEX=false).</p>
      )}
      {data && items.length === 0 && !loading && (
        <div className="flex flex-col items-center py-12 rounded-2xl border bg-card/50 text-muted-foreground">
          <ShieldCheck className="h-10 w-10 text-green-500 mb-2" />
          Nothing fixable right now
        </div>
      )}

      <ol className="space-y-3">
        {items.map((plan, index) => (
          <PlanCard key={plan.image + plan.digest} plan={plan} rank={index + 1} share={totalRemovable ? plan.removable_risk / totalRemovable : 0}
            open={expanded === plan.image + plan.digest}
            onToggle={() => setExpanded((current) => (current === plan.image + plan.digest ? null : plan.image + plan.digest))}
            onOpenReport={onOpenReport} />
        ))}
      </ol>
    </div>
  )
}

function ActionLine({ plan }: { plan: FixPlan }) {
  const { advice } = plan
  switch (plan.action) {
    case "rebuild":
      return <span className="inline-flex items-center gap-1.5"><Hammer className="h-4 w-4 text-primary" />Own build: rebuild with a fresh base image (<code>--pull</code>)</span>
    case "update":
      return (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <ArrowUpCircle className="h-4 w-4 text-green-600" />
          Update <code className="font-mono">{plan.tag}</code> → <code className="font-mono font-semibold text-green-700 dark:text-green-400">{advice.newer}</code>
          {advice.newer_major && <span className="text-muted-foreground">(new major available: <code className="font-mono">{advice.newer_major}</code>, read its upgrade notes)</span>}
        </span>
      )
    case "repin":
      return (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <RefreshCw className="h-4 w-4 text-amber-600" />
          Pinned by digest: <code className="font-mono">{plan.tag}</code> has a newer build — move the digest (if the pin follows an upstream project, wait for it)
        </span>
      )
    case "repull":
      return <span className="inline-flex items-center gap-1.5"><RefreshCw className="h-4 w-4 text-green-600" />The tag <code className="font-mono">{plan.tag}</code> was rebuilt since you pulled it: redeploy to pick up base-image fixes</span>
    default:
      return (
        <span className="inline-flex flex-wrap items-center gap-1.5 text-muted-foreground">
          <Clock className="h-4 w-4" />
          {advice.newer_major
            ? <>Only a new major exists: <code className="font-mono">{advice.newer_major}</code> — or wait for a patch release</>
            : advice.error ? <>Registry not checked ({advice.error})</> : advice.checked_at ? <>No newer release yet: wait for upstream</> : <>Checking the registry…</>}
        </span>
      )
  }
}

function PlanCard({ plan, rank, share, open, onToggle, onOpenReport }: {
  plan: FixPlan; rank: number; share: number; open: boolean; onToggle: () => void; onOpenReport: (ref: ReportRef) => void
}) {
  const panelId = `plan-${rank}`
  return (
    <li className="rounded-xl border bg-card">
      <button onClick={onToggle} aria-expanded={open} aria-controls={panelId}
        className="w-full text-left p-4 flex items-start gap-3 hover:bg-muted/40 rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50">
        <span className="text-lg font-bold text-muted-foreground tabular-nums w-6 shrink-0">{rank}</span>
        {open ? <ChevronDown className="h-4 w-4 mt-1.5 shrink-0" /> : <ChevronRight className="h-4 w-4 mt-1.5 shrink-0" />}
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <PriorityBadge priority={plan.top_priority} />
            <span className="font-mono text-sm font-semibold break-all">{plan.image}</span>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {(["p1", "p2", "p3"] as const).map((p) => plan[`fixable_${p}`] > 0 && (
              <span key={p} className="px-2 py-0.5 rounded bg-muted font-semibold">−{plan[`fixable_${p}`]} {p.toUpperCase()}</span>
            ))}
            {plan.fixable_critical > 0 && <span className="px-2 py-0.5 rounded bg-red-500/10 text-red-600 dark:text-red-400 font-medium">−{plan.fixable_critical} Critical</span>}
            {plan.fixable_high > 0 && <span className="px-2 py-0.5 rounded bg-orange-500/10 text-orange-600 dark:text-orange-400 font-medium">−{plan.fixable_high} High</span>}
            {(plan.fixable_kev ?? 0) > 0 && <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-600/15 text-red-700 dark:text-red-300 font-bold"><Flame className="h-3 w-3" />{plan.fixable_kev} known exploited</span>}
            <span className="text-muted-foreground" title="Sum of the risk scores of P1–P3 findings">removes risk {plan.removable_risk} of {plan.total_risk}</span>
            <span className="text-muted-foreground">· {plan.workloads.map((w) => `${w.namespace}/${w.name}`).join(", ")}</span>
            {(plan.accepted ?? 0) > 0 && <span className="text-muted-foreground">· {plan.accepted} accepted left out</span>}
          </div>
          <div className="h-1.5 rounded bg-muted overflow-hidden" aria-hidden="true">
            <div className="h-full bg-primary/70" style={{ width: `${Math.max(2, share * 100)}%` }} />
          </div>
          <div className="text-sm"><ActionLine plan={plan} /></div>
        </div>
      </button>
      {open && (
        <div id={panelId} role="region" aria-label={`${plan.image} upgrades`} className="border-t px-4 pb-4 pt-3 space-y-2">
          <div className="flex flex-wrap gap-2 text-xs">
            {plan.workloads.map((w) => (
              <button key={`${w.cluster}/${w.namespace}/${w.name}`} className="text-primary hover:underline" onClick={() => onOpenReport(w.report)}>
                {w.namespace}/{w.name} report →
              </button>
            ))}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-muted-foreground text-left">
                <tr>
                  <th className="py-1 pr-3 font-medium">Package</th>
                  <th className="py-1 pr-3 font-medium">Upgrade</th>
                  <th className="py-1 pr-3 font-medium">Fixes</th>
                  <th className="py-1 pr-3 font-medium text-right">Risk</th>
                </tr>
              </thead>
              <tbody>
                {plan.packages.map((pkg) => (
                  <tr key={pkg.package + pkg.installed} className="border-t align-top">
                    <td className="py-1.5 pr-3 font-mono">{pkg.package}</td>
                    <td className="py-1.5 pr-3 font-mono whitespace-nowrap">{pkg.installed} → <span className="text-green-700 dark:text-green-400">{pkg.fixed.join(" / ")}</span></td>
                    <td className="py-1.5 pr-3">
                      <span className="flex flex-wrap gap-1">
                        {pkg.critical > 0 && <span className="text-red-600 dark:text-red-400 font-medium">{pkg.critical} C</span>}
                        {pkg.high > 0 && <span className="text-orange-600 dark:text-orange-400 font-medium">{pkg.high} H</span>}
                        {pkg.medium > 0 && <span className="text-yellow-600 dark:text-yellow-400">{pkg.medium} M</span>}
                        {pkg.low > 0 && <span className="text-blue-600 dark:text-blue-400">{pkg.low} L</span>}
                        {(pkg.kev ?? 0) > 0 && <span className="text-red-700 dark:text-red-300 font-bold">KEV</span>}
                        <span className="text-muted-foreground font-mono" title={pkg.ids.join(", ")}>{pkg.ids.slice(0, 3).join(", ")}{pkg.ids.length > 3 ? ` +${pkg.ids.length - 3}` : ""}</span>
                      </span>
                    </td>
                    <td className="py-1.5 pr-3 text-right tabular-nums">{pkg.risk}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </li>
  )
}
