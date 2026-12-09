import { useEffect, useState } from "react"
import { ChevronDown, ChevronRight, Loader2, Search, ShieldCheck } from "lucide-react"
import { api, type PostureControl, type PostureList } from "../api/client"
import { Button } from "./ui/button"
import { AcceptedChip } from "./RiskBits"
import { useDebounce } from "../hooks/useDebounce"
import { getSeverityBadgeColor } from "../lib/severity"
import { cn } from "../lib/utils"

interface PostureViewProps {
  cluster?: string
  namespace?: string
}

const SEVERITIES = ["critical", "high", "medium", "low"] as const

// Kubescape's configuration findings: each failed control once, with the
// objects that fail it and the setting that fixes it.
export function PostureView({ cluster, namespace }: PostureViewProps) {
  const [search, setSearch] = useState("")
  const [severity, setSeverity] = useState("")
  const [showAccepted, setShowAccepted] = useState(false)
  const [data, setData] = useState<PostureList | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  const [expanded, setExpanded] = useState<string | null>(null)
  const debouncedSearch = useDebounce(search, 300)

  useEffect(() => {
    const controller = new AbortController()
    void Promise.resolve().then(() => {
      setLoading(true)
      setError(undefined)
      api.getPosture({ cluster, namespace, search: debouncedSearch, severity, showAccepted }, controller.signal)
        .then(setData)
        .catch((err) => {
          if (!(err instanceof Error && err.name === "AbortError")) setError(err instanceof Error ? err.message : "Failed to load posture")
        })
        .finally(() => setLoading(false))
    })
    return () => controller.abort()
  }, [cluster, namespace, debouncedSearch, severity, showAccepted])

  const items = data?.items ?? []
  const objects = items.reduce((sum, item) => sum + item.objects.length, 0)

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-2xl font-bold">Posture</h2>
        <p className="text-sm text-muted-foreground">
          Kubescape's failed configuration controls{namespace ? ` in ${namespace}` : ""}: workloads, RBAC, Secrets, Services and more. Rescanned by Kubescape on its own schedule.
        </p>
      </div>

      <div className="flex flex-col lg:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" aria-hidden="true" />
          <input type="search" aria-label="Search controls"
            className="w-full pl-10 pr-3 py-2.5 rounded-xl border bg-background text-sm outline-none focus:ring-2 focus:ring-primary/50"
            placeholder="Control ID or name, kind, namespace, object…" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <div className="flex flex-wrap gap-1" role="group" aria-label="Severity">
          {["", ...SEVERITIES].map((sev) => (
            <Button key={sev || "all"} size="sm" variant={severity === sev ? "default" : "outline"} className="h-10 text-xs capitalize"
              aria-pressed={severity === sev} onClick={() => setSeverity(sev)}>{sev || "All"}</Button>
          ))}
          <Button size="sm" variant={showAccepted ? "default" : "outline"} className="h-10 text-xs" aria-pressed={showAccepted}
            onClick={() => setShowAccepted((value) => !value)}>Show accepted</Button>
        </div>
      </div>

      <p className="text-sm text-muted-foreground" aria-live="polite">
        {loading ? "Loading…" : data?.available ? `${items.length} failed controls on ${objects} objects` : ""}
      </p>
      {error && <p className="text-sm text-destructive">{error}</p>}
      {data && !data.available && !loading && (
        <div className="rounded-2xl border bg-card/50 p-6 text-sm text-muted-foreground">
          No Kubescape results. Install the Kubescape operator and allow trivy-ui to read
          <code className="mx-1">workloadconfigurationscans</code>(spdx.softwarecomposition.kubescape.io); results appear within 30 minutes.
        </div>
      )}
      {loading && !data && <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /></div>}
      {data?.available && items.length === 0 && !loading && (
        <div className="flex flex-col items-center py-12 rounded-2xl border bg-card/50 text-muted-foreground">
          <ShieldCheck className="h-10 w-10 text-green-500 mb-2" />No failed controls match
        </div>
      )}

      <ul className="space-y-2">
        {items.map((control) => (
          <ControlRow key={control.id} control={control} open={expanded === control.id}
            onToggle={() => setExpanded((current) => (current === control.id ? null : control.id))} />
        ))}
      </ul>
    </div>
  )
}

function ControlRow({ control, open, onToggle }: { control: PostureControl; open: boolean; onToggle: () => void }) {
  const panelId = `control-${control.id}`
  const kinds = [...new Set(control.objects.map((o) => o.kind))]
  return (
    <li className="rounded-xl border bg-card">
      <button onClick={onToggle} aria-expanded={open} aria-controls={panelId}
        className="w-full text-left p-3 flex items-start gap-3 hover:bg-muted/40 rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50">
        {open ? <ChevronDown className="h-4 w-4 mt-0.5 shrink-0" /> : <ChevronRight className="h-4 w-4 mt-0.5 shrink-0" />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={cn("text-[10px] font-bold uppercase px-1.5 py-0.5 rounded", getSeverityBadgeColor(control.severity))}>{control.severity}</span>
            <span className="font-mono text-sm font-semibold">{control.id}</span>
            <span className="text-sm">{control.name}</span>
          </div>
          <p className="text-xs text-muted-foreground mt-0.5">
            {control.objects.length} object{control.objects.length === 1 ? "" : "s"} ({kinds.join(", ")})
            {(control.accepted ?? 0) > 0 && ` · ${control.accepted} accepted hidden`}
            {" · "}
            <a href={`https://hub.armosec.io/docs/${control.id.toLowerCase()}`} target="_blank" rel="noopener noreferrer"
              className="text-primary hover:underline" onClick={(e) => e.stopPropagation()}>docs</a>
          </p>
        </div>
      </button>
      {open && (
        <div id={panelId} role="region" aria-label={`${control.id} objects`} className="border-t px-3 pb-3 pt-2 overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-muted-foreground text-left">
              <tr><th className="py-1 pr-3 font-medium">Object</th><th className="py-1 pr-3 font-medium">Failed setting</th><th className="py-1 font-medium">Fix</th></tr>
            </thead>
            <tbody>
              {control.objects.map((o) => (
                <tr key={`${o.cluster}/${o.kind}/${o.namespace}/${o.name}`} className={cn("border-t align-top", o.accepted && "opacity-60")}>
                  <td className="py-1.5 pr-3">
                    <span className="text-muted-foreground">{o.kind}</span> {o.namespace ? `${o.namespace}/` : ""}{o.name}
                    {o.accepted && <div className="mt-0.5"><AcceptedChip accepted={o.accepted} /></div>}
                  </td>
                  <td className="py-1.5 pr-3 font-mono break-all">{o.paths?.map((p) => p.failed).filter(Boolean).join(", ") || "—"}</td>
                  <td className="py-1.5 font-mono break-all">
                    {o.paths?.filter((p) => p.fix).map((p) => `${p.fix}${p.fix_value ? ` = ${p.fix_value}` : ""}`).join(", ") || "—"}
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
