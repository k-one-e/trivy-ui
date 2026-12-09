import { useEffect, useState } from "react"
import { Activity, ArrowDown, ChevronDown, ChevronRight, Crown, Globe, KeyRound, Loader2, LockKeyhole, Network, Server, ShieldCheck, Bug, Waypoints, Wrench, Boxes } from "lucide-react"
import { api, type AttackPath, type AttackPathList, type PathStep } from "../api/client"
import { ExposureLabel } from "./RiskBits"
import { cn } from "../lib/utils"

interface AttackPathsViewProps {
  cluster?: string
  namespace?: string
}

const SEVERITY_STYLE: Record<AttackPath["severity"], string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-yellow-400 text-yellow-950",
  low: "bg-muted text-muted-foreground",
}

const STEP_ICON: Record<PathStep["kind"], typeof Globe> = {
  entry: Globe,
  exploit: Bug,
  runtime: Activity,
  credential: KeyRound,
  lateral: Network,
  data: Crown,
  cluster: Boxes,
  node: Server,
  reach: Waypoints,
}

// Toxic combinations: from what is reachable from outside and exploitable
// to what an attacker gains, with the fixes that break each path.
export function AttackPathsView({ cluster, namespace }: AttackPathsViewProps) {
  const [data, setData] = useState<AttackPathList | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  const [expanded, setExpanded] = useState<string | null>(null)
  const [highlight, setHighlight] = useState<string[] | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    void Promise.resolve().then(() => {
      setLoading(true)
      setError(undefined)
      api.getAttackPaths({ cluster, namespace }, controller.signal)
        .then(setData)
        .catch((err) => {
          if (!(err instanceof Error && err.name === "AbortError")) setError(err instanceof Error ? err.message : "Failed to load attack paths")
        })
        .finally(() => setLoading(false))
    })
    return () => controller.abort()
  }, [cluster, namespace])

  const paths = (data?.paths ?? []).filter((p) => !highlight || highlight.includes(p.id))
  const counts = (data?.paths ?? []).reduce<Record<string, number>>((acc, p) => ({ ...acc, [p.severity]: (acc[p.severity] ?? 0) + 1 }), {})

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold">Attack paths</h2>
        <p className="text-sm text-muted-foreground">
          How an attacker gets from outside to what matters: an exposed workload with an exploitable vulnerability, and what it
          leads to — crown jewels, shared credentials, the cluster or the node. Fix the steps, not every CVE.
        </p>
      </div>

      {error && <p className="text-sm text-destructive">{error}</p>}
      {loading && !data && <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /></div>}
      {data && !data.ready && !loading && (
        <p className="rounded-xl border p-4 text-sm text-muted-foreground">Collecting the cluster context (workloads, routes, NetworkPolicies, RBAC); try again in a few minutes.</p>
      )}

      {data?.ready && (
        <>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            {(["critical", "high", "medium", "low"] as const).map((sev) => (counts[sev] ?? 0) > 0 && (
              <span key={sev} className={cn("px-2 py-0.5 rounded font-semibold capitalize", SEVERITY_STYLE[sev])}>{counts[sev]} {sev}</span>
            ))}
            <span className="text-muted-foreground">
              {data.paths.length} path{data.paths.length === 1 ? "" : "s"} · crown jewels: {data.crown_jewels.length ? data.crown_jewels.join(", ") : "none set (CROWN_JEWELS)"}
            </span>
          </div>

          {data.fixes.length > 0 && (
            <section aria-labelledby="top-fixes" className="rounded-2xl border bg-card p-4 space-y-2">
              <h3 id="top-fixes" className="flex items-center gap-2 font-semibold"><Wrench className="h-4 w-4" />Fixes that break the most</h3>
              <ol className="space-y-1.5">
                {data.fixes.slice(0, 8).map((fix) => {
                  const active = highlight && highlight.length === fix.ids.length && fix.ids.every((id) => highlight.includes(id))
                  return (
                    <li key={fix.key}>
                      <button onClick={() => setHighlight(active ? null : fix.ids)}
                        className={cn("w-full text-left text-sm rounded-lg px-2 py-1.5 hover:bg-muted/50 flex items-start gap-3", active && "bg-primary/10 ring-1 ring-primary/40")}>
                        <span className="shrink-0 tabular-nums text-xs font-semibold px-1.5 py-0.5 rounded bg-muted">−{fix.paths} path{fix.paths === 1 ? "" : "s"}</span>
                        <span>{fix.action}</span>
                      </button>
                    </li>
                  )
                })}
              </ol>
              {highlight && <button className="text-xs text-primary hover:underline" onClick={() => setHighlight(null)}>Show all paths</button>}
            </section>
          )}

          {data.paths.length === 0 && (
            <div className="flex flex-col items-center py-10 rounded-2xl border bg-card/50 text-muted-foreground">
              <ShieldCheck className="h-10 w-10 text-green-500 mb-2" />No attack paths: no exposed workload has an exploitable vulnerability
            </div>
          )}

          <ul className="space-y-2">
            {paths.map((path) => (
              <PathRow key={path.id} path={path} open={expanded === path.id} onToggle={() => setExpanded((c) => (c === path.id ? null : path.id))} />
            ))}
          </ul>

          <section aria-labelledby="entry-points" className="space-y-2">
            <h3 id="entry-points" className="font-semibold">Entry points</h3>
            <p className="text-xs text-muted-foreground">Every workload reachable from outside, with how many exploitable vulnerabilities it has.</p>
            <div className="overflow-x-auto rounded-xl border">
              <table className="w-full min-w-[640px] text-xs">
                <thead className="text-muted-foreground text-left bg-muted/30">
                  <tr><th className="py-1.5 px-3 font-medium">Workload</th><th className="py-1.5 px-3 font-medium">Exposure</th><th className="py-1.5 px-3 font-medium">Routes</th><th className="py-1.5 px-3 font-medium text-right">Exploitable</th></tr>
                </thead>
                <tbody>
                  {data.entries.map((entry) => (
                    <tr key={entry.cluster + entry.workload} className="border-t align-top">
                      <td className="py-1.5 px-3 font-mono">{entry.workload}</td>
                      <td className="py-1.5 px-3"><ExposureLabel exposure={entry.exposure} /></td>
                      <td className="py-1.5 px-3">
                        {(entry.routes ?? []).map((route) => (
                          <div key={route.kind + route.name} className="flex items-center gap-1">
                            {route.lan_only ? <Network className="h-3 w-3 text-muted-foreground" /> : route.gated ? <LockKeyhole className="h-3 w-3 text-amber-600" /> : <Globe className="h-3 w-3 text-red-600" />}
                            <span className="font-mono">{(route.hosts ?? []).join(" ") || route.name}</span>
                          </div>
                        ))}
                        {!entry.routes?.length && <span className="text-muted-foreground">node port / host network</span>}
                      </td>
                      <td className="py-1.5 px-3 text-right tabular-nums">{entry.exploitable}{entry.kev > 0 && <span className="ml-1 font-bold text-red-600">({entry.kev} KEV)</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  )
}

function PathRow({ path, open, onToggle }: { path: AttackPath; open: boolean; onToggle: () => void }) {
  const panelId = `path-${path.id}`
  return (
    <li className="rounded-xl border bg-card">
      <button onClick={onToggle} aria-expanded={open} aria-controls={panelId}
        className="w-full text-left p-3 flex items-start gap-3 hover:bg-muted/40 rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50">
        {open ? <ChevronDown className="h-4 w-4 mt-0.5 shrink-0" /> : <ChevronRight className="h-4 w-4 mt-0.5 shrink-0" />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={cn("text-[10px] font-bold uppercase px-1.5 py-0.5 rounded", SEVERITY_STYLE[path.severity])}>{path.severity}</span>
            <span className="text-sm font-semibold">{path.title}</span>
            {path.active && <span className="inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.5 rounded bg-red-600/15 text-red-700 dark:text-red-300" title="The entry workload raised runtime alerts in the last 24 h"><Activity className="h-3 w-3" />active</span>}
            <span className="text-xs text-muted-foreground tabular-nums">score {path.score}</span>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
            {path.steps.map((step, index) => {
              const Icon = STEP_ICON[step.kind]
              return (
                <span key={index} className="inline-flex items-center gap-1">
                  {index > 0 && <span aria-hidden="true">→</span>}
                  <Icon className="h-3 w-3" aria-hidden="true" />{step.kind}
                </span>
              )
            })}
          </div>
        </div>
      </button>
      {open && (
        <div id={panelId} role="region" aria-label={`${path.title} steps`} className="border-t px-4 pb-4 pt-3 space-y-3">
          <ol className="space-y-1">
            {path.steps.map((step, index) => {
              const Icon = STEP_ICON[step.kind]
              return (
                <li key={index}>
                  {index > 0 && <ArrowDown className="h-3.5 w-3.5 text-muted-foreground ml-2 my-0.5" aria-hidden="true" />}
                  <div className="rounded-lg border p-2.5">
                    <div className="flex items-center gap-2 text-sm">
                      <Icon className="h-4 w-4 text-primary" aria-hidden="true" />
                      <span className="font-mono text-xs">{step.node}</span>
                      <span>{step.detail}</span>
                    </div>
                    {step.evidence && step.evidence.length > 0 && (
                      <ul className="mt-1 ml-6 list-disc text-xs text-muted-foreground font-mono break-all">
                        {step.evidence.map((item) => <li key={item}>{item}</li>)}
                      </ul>
                    )}
                  </div>
                </li>
              )
            })}
          </ol>
          <div>
            <p className="text-xs font-semibold mb-1">Break this path</p>
            <ul className="space-y-1 text-sm">
              {path.fixes.map((fix) => <li key={fix.key} className="flex gap-2"><Wrench className="h-3.5 w-3.5 mt-0.5 shrink-0 text-green-600" />{fix.action}</li>)}
            </ul>
          </div>
        </div>
      )}
    </li>
  )
}
