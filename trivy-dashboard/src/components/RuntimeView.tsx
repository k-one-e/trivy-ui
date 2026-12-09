import { useEffect, useState } from "react"
import { Activity, ChevronDown, ChevronRight, Loader2, ShieldCheck } from "lucide-react"
import { api, type RuntimeAlertList, type RuntimeGroup } from "../api/client"
import { Button } from "./ui/button"
import { getSeverityBadgeColor } from "../lib/severity"
import { cn } from "../lib/utils"

interface RuntimeViewProps {
  cluster?: string
  namespace?: string
}

const RANGES = [1, 7, 30] as const

// What Kubescape's node-agent saw containers do that their learned
// behaviour does not explain, grouped by workload and rule.
export function RuntimeView({ cluster, namespace }: RuntimeViewProps) {
  const [days, setDays] = useState<number>(7)
  const [data, setData] = useState<RuntimeAlertList | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  const [expanded, setExpanded] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    void Promise.resolve().then(() => {
      setLoading(true)
      setError(undefined)
      api.getRuntimeAlerts({ cluster, namespace, days }, controller.signal)
        .then(setData)
        .catch((err) => {
          if (!(err instanceof Error && err.name === "AbortError")) setError(err instanceof Error ? err.message : "Failed to load runtime alerts")
        })
        .finally(() => setLoading(false))
    })
    return () => controller.abort()
  }, [cluster, namespace, days])

  const items = data?.items ?? []

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold">Runtime</h2>
          <p className="text-sm text-muted-foreground">
            Behaviour Kubescape's node-agent did not expect from a container: new processes, file or network access, shells,
            miners. An alert in an exposed, exploitable workload also marks its attack paths as active.
          </p>
        </div>
        <div className="flex gap-1" role="group" aria-label="Time range">
          {RANGES.map((range) => (
            <Button key={range} size="sm" variant={days === range ? "default" : "outline"} className="h-8 text-xs" aria-pressed={days === range} onClick={() => setDays(range)}>
              {range === 1 ? "24h" : `${range}d`}
            </Button>
          ))}
        </div>
      </div>

      {error && <p className="text-sm text-destructive">{error}</p>}
      {loading && !data && <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /></div>}
      {data && !data.enabled && (
        <p className="rounded-xl border p-4 text-sm text-muted-foreground">
          The alert receiver is off (ALERT_RECEIVER_ADDR). Point Kubescape's node-agent alertManagerExporterUrls at it.
        </p>
      )}
      {data?.enabled && (
        <p className="text-sm text-muted-foreground" aria-live="polite">
          {data.total} alert{data.total === 1 ? "" : "s"} in {items.length} group{items.length === 1 ? "" : "s"}
        </p>
      )}
      {data?.enabled && items.length === 0 && !loading && (
        <div className="flex flex-col items-center py-12 rounded-2xl border bg-card/50 text-muted-foreground">
          <ShieldCheck className="h-10 w-10 text-green-500 mb-2" />No unexpected behaviour seen
        </div>
      )}

      <ul className="space-y-2">
        {items.map((group) => {
          const key = `${group.namespace}/${group.workload}/${group.rule_id ?? ""}${group.rule}`
          return <GroupRow key={key} group={group} open={expanded === key} onToggle={() => setExpanded((c) => (c === key ? null : key))} />
        })}
      </ul>
    </div>
  )
}

function GroupRow({ group, open, onToggle }: { group: RuntimeGroup; open: boolean; onToggle: () => void }) {
  return (
    <li className="rounded-xl border bg-card">
      <button onClick={onToggle} aria-expanded={open}
        className="w-full text-left p-3 flex items-start gap-3 hover:bg-muted/40 rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50">
        {open ? <ChevronDown className="h-4 w-4 mt-0.5 shrink-0" /> : <ChevronRight className="h-4 w-4 mt-0.5 shrink-0" />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={cn("text-[10px] font-bold uppercase px-1.5 py-0.5 rounded", getSeverityBadgeColor(group.severity))}>{group.severity}</span>
            <Activity className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
            <span className="text-sm font-semibold">{group.rule}</span>
            {group.rule_id && <span className="font-mono text-xs text-muted-foreground">{group.rule_id}</span>}
          </div>
          <p className="text-xs text-muted-foreground mt-0.5">
            {group.namespace}/{group.workload} · {group.count}× · last {new Date(group.last).toLocaleString()}
            {group.processes?.length ? ` · ${group.processes.join(", ")}` : ""}
          </p>
        </div>
      </button>
      {open && (
        <div className="border-t px-4 pb-4 pt-3 space-y-2 text-xs">
          {group.latest.description && <p className="text-sm">{group.latest.description}</p>}
          {group.latest.fix && <p><span className="font-semibold">Suggested fix:</span> {group.latest.fix}</p>}
          <table className="w-full min-w-[560px]">
            <thead className="text-muted-foreground text-left"><tr><th className="py-1 pr-3 font-medium">Time</th><th className="py-1 pr-3 font-medium">Pod / container</th><th className="py-1 font-medium">Details</th></tr></thead>
            <tbody>
              {group.samples.map((alert) => (
                <tr key={alert.id} className="border-t align-top">
                  <td className="py-1.5 pr-3 whitespace-nowrap">{new Date(alert.starts_at).toLocaleString()}</td>
                  <td className="py-1.5 pr-3 font-mono">{alert.pod}{alert.container ? ` / ${alert.container}` : ""}</td>
                  <td className="py-1.5 font-mono break-all text-muted-foreground">
                    {Object.entries(alert.labels).filter(([k]) => !["alertname", "severity", "namespace_name", "pod_name", "container_name", "rule_name", "rule_id"].includes(k)).slice(0, 8).map(([k, v]) => `${k}=${v}`).join(" ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </li>
  )
}
