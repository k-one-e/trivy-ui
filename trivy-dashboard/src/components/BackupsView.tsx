import { useEffect, useState } from "react"
import { AlertTriangle, CheckCircle2, Cloud, ExternalLink, HardDrive, Image as ImageIcon, Loader2, XCircle } from "lucide-react"
import { api, type BackupRepo, type BackupsResponse } from "../api/client"
import { cn } from "../lib/utils"

const REFRESH_MS = 60_000

function formatBytes(bytes?: number | null): string {
  if (!bytes) return "0 B"
  const units = ["B", "KB", "MB", "GB", "TB"]
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)))
  return `${(bytes / 1024 ** i).toFixed(i >= 3 ? 1 : 0)} ${units[i]}`
}

function formatAge(ts?: number | null): string {
  if (!ts) return "never"
  const minutes = (Date.now() / 1000 - ts) / 60
  if (minutes < 60) return `${Math.max(1, Math.round(minutes))} min ago`
  if (minutes < 48 * 60) return `${Math.round(minutes / 60)} h ago`
  return `${Math.round(minutes / 1440)} days ago`
}

function formatDuration(seconds?: number): string {
  if (seconds == null) return "–"
  return seconds < 90 ? `${seconds} s` : `${Math.round(seconds / 60)} min`
}

// Status of the node's encrypted restic backups, published by the host job
// (security/host/restic-backup.sh in the raspberry-pi repo). Read-only.
export function BackupsView() {
  const [data, setData] = useState<BackupsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()

  useEffect(() => {
    const controller = new AbortController()
    const load = () =>
      api.getBackups(controller.signal)
        .then((result) => { setData(result); setError(undefined) })
        .catch((err) => {
          if (!(err instanceof Error && err.name === "AbortError")) setError(err instanceof Error ? err.message : "Failed to load backups")
        })
        .finally(() => setLoading(false))
    void load()
    const timer = window.setInterval(load, REFRESH_MS)
    return () => { controller.abort(); window.clearInterval(timer) }
  }, [])

  const status = data?.status
  const history = status?.apps.history.slice().reverse() ?? []
  const maxAdded = Math.max(1, ...history.map((s) => s.data_added ?? 0))

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold">Backups</h2>
          <p className="text-sm text-muted-foreground">
            Encrypted restic backups of the node: database dumps, app volumes and the cluster datastore, a copy off-site, and
            the photo library on a second disk. {status?.schedule && `Runs ${status.schedule}.`}
          </p>
        </div>
        {data?.browse_url && (
          <a href={data.browse_url} target="_blank" rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-md border px-3 h-8 text-xs font-medium hover:bg-muted/60">
            Browse &amp; restore <ExternalLink className="h-3.5 w-3.5" />
          </a>
        )}
      </div>

      {error && <p className="text-sm text-destructive">{error}</p>}
      {loading && !data && <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /></div>}
      {data && !data.enabled && (
        <p className="rounded-xl border p-4 text-sm text-muted-foreground">
          No backup status available (BACKUP_STATUS_FILE, ConfigMap backup-status written by the backup job).
        </p>
      )}

      {status && (
        <>
          <ul className="rounded-xl border bg-card divide-y" aria-label="Checks">
            {(data?.checks ?? []).map((check, i) => (
              <li key={i} className="flex items-center gap-2.5 px-4 py-2.5 text-sm">
                {check.level === "ok" && <CheckCircle2 className="h-4 w-4 text-green-500 shrink-0" aria-label="ok" />}
                {check.level === "warning" && <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0" aria-label="warning" />}
                {check.level === "critical" && <XCircle className="h-4 w-4 text-red-500 shrink-0" aria-label="critical" />}
                <span className={cn(check.message.includes("sudo") && "font-mono text-xs")}>{check.message}</span>
              </li>
            ))}
          </ul>

          <div className="grid gap-3 md:grid-cols-3">
            <RepoCard title="App data" subtitle="local, Toshiba disk" icon={HardDrive} repo={status.apps} />
            <RepoCard title="Off-site copy" subtitle={status.mega === "not-configured" ? "MEGA — not set up" : `MEGA — ${status.mega}`} icon={Cloud} repo={status.mega_repo} muted={status.mega !== "ok"} />
            <RepoCard title="Photos" subtitle={`immich originals, Expansion disk${status.photos.state === "partial" ? " — in progress" : ""}`} icon={ImageIcon} repo={status.photos} />
          </div>

          <p className="text-xs text-muted-foreground">
            Last run {formatAge(status.last_run)} · last success {formatAge(status.last_success)}
            {status.restore_test && ` · restore test ${status.restore_test.ok ? "passed" : "FAILED"} ${formatAge(status.restore_test.at)} (${status.restore_test.from.startsWith("rclone:") ? "from MEGA" : "from local copy"})`}
          </p>

          <div className="rounded-xl border bg-card overflow-x-auto">
            <h3 className="px-4 pt-3 text-sm font-semibold">App data snapshots</h3>
            <table className="w-full min-w-[560px] text-xs mt-2">
              <thead className="text-muted-foreground text-left">
                <tr>
                  <th className="px-4 py-1.5 font-medium">Time</th>
                  <th className="px-2 py-1.5 font-medium">Snapshot</th>
                  <th className="px-2 py-1.5 font-medium">New data</th>
                  <th className="px-2 py-1.5 font-medium">Files new / changed</th>
                  <th className="px-2 py-1.5 font-medium">Scanned</th>
                  <th className="px-4 py-1.5 font-medium">Duration</th>
                </tr>
              </thead>
              <tbody>
                {history.map((snap) => (
                  <tr key={snap.id} className="border-t">
                    <td className="px-4 py-1.5 whitespace-nowrap">{new Date(snap.time * 1000).toLocaleString()}</td>
                    <td className="px-2 py-1.5 font-mono">{snap.id}</td>
                    <td className="px-2 py-1.5">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-16 rounded bg-muted overflow-hidden" aria-hidden="true">
                          <div className="h-full bg-primary" style={{ width: `${((snap.data_added ?? 0) / maxAdded) * 100}%` }} />
                        </div>
                        {formatBytes(snap.data_added)}
                      </div>
                    </td>
                    <td className="px-2 py-1.5">{snap.files_new ?? "–"} / {snap.files_changed ?? "–"}</td>
                    <td className="px-2 py-1.5">{formatBytes(snap.total_bytes)}</td>
                    <td className="px-4 py-1.5">{formatDuration(snap.seconds)}</td>
                  </tr>
                ))}
                {history.length === 0 && <tr><td colSpan={6} className="px-4 py-3 text-muted-foreground">No snapshots yet</td></tr>}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  )
}

function RepoCard({ title, subtitle, icon: Icon, repo, muted }: {
  title: string
  subtitle: string
  icon: typeof HardDrive
  repo: BackupRepo
  muted?: boolean
}) {
  return (
    <div className={cn("rounded-xl border bg-card p-4", muted && "opacity-70")}>
      <div className="flex items-center gap-2">
        <Icon className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
        <span className="text-sm font-semibold">{title}</span>
      </div>
      <p className="text-xs text-muted-foreground mt-0.5">{subtitle}</p>
      <dl className="mt-3 grid grid-cols-3 gap-2 text-xs">
        <div><dt className="text-muted-foreground">Snapshots</dt><dd className="text-base font-semibold">{repo.snapshots}</dd></div>
        <div><dt className="text-muted-foreground">Stored</dt><dd className="text-base font-semibold">{repo.bytes ? formatBytes(repo.bytes) : "–"}</dd></div>
        <div><dt className="text-muted-foreground">Latest</dt><dd className="text-base font-semibold">{repo.latest ? formatAge(repo.latest) : "–"}</dd></div>
      </dl>
    </div>
  )
}
