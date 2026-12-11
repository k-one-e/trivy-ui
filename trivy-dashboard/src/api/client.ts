export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ||
  ""

export interface ApiResponse<T> {
  code: number
  message: string
  data?: T
  error?: {
    type?: string
    requestId?: string
  }
}

export interface ReportType {
  name: string
  kind: string
  namespaced: boolean
  apiVersion: string
  shortName?: string
}

export interface Cluster {
  name: string
  description?: string
  syncState?: string
  observedAt?: string
  stale?: boolean
  dataComplete?: boolean
}

export interface Namespace {
  cluster: string
  name: string
  description?: string
}

export interface Report {
  type: string
  cluster: string
  namespace: string
  name: string
  status?: string
  resourceVersion?: string
  stale?: boolean
  data: unknown
  ref?: ReportRef
  updated_at?: string
  rescan?: RescanState
  workload?: Workload
}

// Workload a report belongs to: the Deployment behind a ReplicaSet, or the
// scanned resource itself. Retired: a ReplicaSet kept only for rollback.
export interface Workload {
  kind?: string
  name: string
  retired?: boolean
}

export interface RescanState {
  requestedAt: string
  requestedBy: string
}

export interface RescanStatus {
  enabled: boolean
  allowed: boolean
  types: string[]
  maxBulk: number
  pending: { ref: ReportRef; requestedAt: string; requestedBy: string }[]
}

export interface BulkRescanRequest {
  cluster: string
  namespaces?: string[]
  types?: string[]
  olderThan?: string
  dryRun?: boolean
}

export interface BulkRescanResult {
  count: number
  maxBulk?: number
  accepted?: number
  reports?: ReportRef[]
  failed?: { ref: ReportRef; reason: string }[]
}

export interface ReportRef {
  cluster: string
  namespace: string
  type: string
  name: string
}

export interface PaginatedResponse<T> {
  total: number
  withVulnerabilities?: number
  page: number
  pageSize: number
  hasNext?: boolean
  data: T[]
}

// All report types added up; kept for compatibility, use families instead.
export interface SeverityTotals {
  critical: number
  high: number
  medium: number
  low: number
  unknown?: number
}

export interface FamilyTotals {
  reports: number
  with_findings: number
  critical: number
  high: number
  medium: number
  low: number
  unknown: number
  fixable_critical: number
  fixable_high: number
  fixable_medium: number
  fixable_low: number
  fixable_unknown: number
  // Findings left out above because they are accepted risks (vulnerabilities only).
  accepted_critical?: number
  accepted_high?: number
  accepted_medium?: number
  accepted_low?: number
  accepted_unknown?: number
}

export interface FamilyOverview {
  vulnerabilities: FamilyTotals
  misconfigurations: FamilyTotals
  rbac: FamilyTotals
  secrets: FamilyTotals
  compliance: { reports: number; pass: number; fail: number }
}

export interface TypeBreakdown {
  scanned: number
  with_findings?: number
  failed: number
  critical: number
}

// A workload with the vulnerabilities of all its containers.
export interface WorkloadSummary {
  cluster: string
  namespace: string
  name: string
  kind?: string
  type: string
  critical: number
  high: number
  fixable_critical?: number
  fixable_high?: number
  reports?: string[]
}

export interface ClusterSummary {
  name: string
  critical: number
  high: number
  fixable_critical?: number
  fixable_high?: number
}

export interface NamespaceSummary {
  cluster?: string
  name: string
  critical: number
  high: number
  fixable_critical?: number
  fixable_high?: number
}

export interface ClusterOverview {
  total_reports: number
  severity_totals: SeverityTotals
  families?: FamilyOverview
  retired_reports?: number
  stale_reports?: number
  stale_after_hours?: number
  scan_types_breakdown: Record<string, TypeBreakdown>
  top_vulnerable_workloads: WorkloadSummary[]
  vulnerable_clusters?: ClusterSummary[]
  vulnerable_namespaces?: NamespaceSummary[]
}

export interface TrendRecord {
  timestamp: string
  cluster: string
  namespace?: string
  // "vulnerabilities": vulnerability reports only; absent: older records that
  // added up every report type.
  kind?: string
  critical: number
  high: number
  medium: number
  low?: number
  unknown?: number
  fixable_critical?: number
  fixable_high?: number
  // Accepted risks included in the counts above; only on records with accepted_recorded.
  accepted_recorded?: boolean
  accepted_critical?: number
  accepted_high?: number
  accepted_medium?: number
  accepted_fixable?: number
}

export type ReportSort = "" | "severity" | "fixable" | "scanned"

export interface VulnerabilityOccurrence {
  cluster: string
  namespace: string
  workload: string
  workload_kind?: string
  report: string
  report_type: string
  image?: string
  package: string
  installed: string
  fixed?: string
  exposure?: Exposure
  relevancy?: "loaded" | "not_loaded"
  score: number
  priority: Priority
  accepted?: Acceptance
  first_seen?: string
  due?: string
  overdue?: boolean
}

export type Priority = "P1" | "P2" | "P3" | "P4"
export type Exposure = "internet" | "internet_gated" | "lan" | "node" | "cluster" | "none"

export interface Acceptance {
  reason: string
  expires: string
  rule: string
}

export interface RiskFactor {
  factor: "base" | "exploit" | "exposure" | "fixable" | "runtime" | "floor"
  multiplier: number
  reason: string
}

export interface VulnerabilityEntry {
  id: string
  severity: string
  title?: string
  fixable: boolean
  workloads: number
  images: number
  packages: string[]
  occurrences: VulnerabilityOccurrence[]
  score: number
  priority: Priority
  factors: RiskFactor[]
  kev?: boolean
  kev_since?: string
  epss?: number
  accepted?: Acceptance
  accepted_occurrences?: number
}

export interface VulnerabilityList {
  total: number
  truncated: boolean
  indexed: boolean
  items: VulnerabilityEntry[]
}

export interface ImageEntry {
  image: string
  digest?: string
  critical: number
  high: number
  medium: number
  low: number
  unknown: number
  fixable_critical: number
  fixable_high: number
  workloads: { cluster: string; namespace: string; kind?: string; name: string; report: ReportRef }[]
  reports: ReportRef[]
  scanned_at?: string
}

export interface ViewFilter {
  cluster?: string
  namespace?: string
  search?: string
  severity?: string
  fixable?: boolean
  priority?: string
  showAccepted?: boolean
  sort?: "risk" | "severity"
  overdue?: boolean
}

export interface LifecycleFinding {
  namespace: string
  workload: string
  container?: string
  id: string
  package: string
  priority?: Priority
  fixed_version?: string
  fix_available_since?: string
}

export interface LifecycleSummary {
  baseline_at?: string
  deadlines: Record<string, number>
  open: Record<string, number>
  overdue: Record<string, number>
  due_within_7d: number
  new_7d: number
  fixed_7d: number
  reopened_7d: number
  median_fix_days: Record<string, number>
  fixed_90d: Record<string, number>
  overdue_top: LifecycleFinding[]
}

export interface ImageWorkloadRef {
  cluster: string
  namespace: string
  kind?: string
  name: string
  report: ReportRef
}

export interface TagAdvice {
  checked_at?: string
  error?: string
  local?: boolean
  newer?: string
  newer_major?: string
  rebuilt?: boolean
  pinned?: boolean
}

export interface PackageFix {
  package: string
  installed: string
  fixed: string[]
  ids: string[]
  critical: number
  high: number
  medium: number
  low: number
  risk: number
  kev?: number
}

export interface FixPlan {
  image: string
  registry?: string
  repository: string
  tag?: string
  digest?: string
  workloads: ImageWorkloadRef[]
  critical: number
  high: number
  fixable_critical: number
  fixable_high: number
  fixable_kev?: number
  fixable_p1: number
  fixable_p2: number
  fixable_p3: number
  removable_risk: number
  total_risk: number
  top_priority?: Priority
  packages: PackageFix[]
  advice: TagAdvice
  action: "rebuild" | "update" | "repull" | "repin" | "upstream"
  accepted?: number
}

export interface FeedStatus {
  kev_entries: number
  kev_version?: string
  kev_loaded?: string
  epss_entries: number
  epss_version?: string
  epss_loaded?: string
}

export interface FixFirstList {
  items: FixPlan[]
  total: number
  without_fix: number
  low_risk_only: number
  indexed: boolean
  feeds: FeedStatus
}

export interface PosturePath {
  failed?: string
  fix?: string
  fix_value?: string
}

export interface PostureObjectFinding {
  cluster: string
  kind: string
  namespace: string
  name: string
  reported_at?: string
  paths?: PosturePath[]
  accepted?: Acceptance
}

export interface PostureControl {
  id: string
  name: string
  severity: string
  score_factor: number
  objects: PostureObjectFinding[]
  accepted?: number
}

export interface PostureList {
  available: boolean
  total: number
  items: PostureControl[]
}

export interface AcceptedRule {
  id: string
  scope: string
  expires: string
  reason: string
}

export interface PathStep {
  kind: "entry" | "exploit" | "runtime" | "credential" | "lateral" | "data" | "cluster" | "node" | "reach"
  node: string
  detail: string
  evidence?: string[]
}

export interface AttackPath {
  id: string
  cluster: string
  title: string
  severity: "critical" | "high" | "medium" | "low"
  score: number
  entry: string
  target: string
  steps: PathStep[]
  fixes: { key: string; action: string }[]
  active?: boolean
}

export interface RuntimeAlert {
  id: string
  received_at: string
  starts_at: string
  rule: string
  rule_id?: string
  severity: string
  namespace?: string
  workload?: string
  kind?: string
  pod?: string
  container?: string
  process?: string
  summary?: string
  description?: string
  fix?: string
  labels: Record<string, string>
}

export interface RuntimeGroup {
  namespace: string
  workload: string
  rule: string
  rule_id?: string
  severity: string
  count: number
  first: string
  last: string
  latest: RuntimeAlert
  processes?: string[]
  samples: RuntimeAlert[]
}

export interface BackupSnapshot {
  id: string
  time: number
  data_added?: number
  files_new?: number
  files_changed?: number
  total_bytes?: number
  seconds?: number
}

export interface BackupRepo {
  repo: string
  snapshots: number
  bytes: number
  latest: number | null
  state?: string
  history: BackupSnapshot[]
}

export interface BackupStatus {
  last_run: number | null
  last_success: number | null
  errors: string[]
  apps: BackupRepo
  photos: BackupRepo
  mega: string
  mega_repo: BackupRepo
  restore_test: { at: number; from: string; ok: boolean } | null
  schedule: string
}

export interface BackupsResponse {
  enabled: boolean
  status?: BackupStatus
  checks: { level: "ok" | "warning" | "critical"; message: string }[]
  healthy: boolean
  browse_url?: string
}

export interface RuntimeAlertList {
  enabled: boolean
  days: number
  total: number
  items: RuntimeGroup[]
}

export interface FixSummary {
  key: string
  action: string
  paths: number
  score: number
  ids: string[]
}

export interface RouteInfo {
  kind: string
  name: string
  hosts?: string[]
  gated: boolean
  lan_only?: boolean
  middlewares?: string[]
}

export interface EntryPoint {
  cluster: string
  workload: string
  exposure: Exposure
  routes: RouteInfo[] | null
  exploitable: number
  kev: number
}

export interface AttackPathList {
  ready: boolean
  paths: AttackPath[]
  fixes: FixSummary[]
  entries: EntryPoint[]
  crown_jewels: string[]
}

export interface InsightsStatus {
  feeds: FeedStatus
  accepted_rules: AcceptedRule[]
  kubescape: boolean
  exposure: boolean
}

function viewQuery(filter: ViewFilter): string {
  const params = new URLSearchParams()
  if (filter.cluster) params.set("cluster", filter.cluster)
  if (filter.namespace) params.set("namespace", filter.namespace)
  if (filter.search) params.set("search", filter.search)
  if (filter.severity) params.set("severity", filter.severity)
  if (filter.fixable) params.set("fixable", "true")
  if (filter.priority) params.set("priority", filter.priority)
  if (filter.showAccepted) params.set("accepted", "show")
  if (filter.sort) params.set("sort", filter.sort)
  if (filter.overdue) params.set("overdue", "true")
  const query = params.toString()
  return query ? `?${query}` : ""
}

export const CLUSTER_SCOPED_NAMESPACE = "_"

export class ApiError extends Error {
  readonly status: number
  readonly type?: string
  readonly requestId?: string

  constructor(status: number, message: string, type?: string, requestId?: string) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.type = type
    this.requestId = requestId
  }
}

// Browsers cancel in-flight requests when the user navigates away (Firefox
// rejects them with "NetworkError when attempting to fetch resource"), and
// the rejection can surface once a back/forward-cached page is shown again.
// Requests that were running when the page was left are reported as aborted,
// which callers already ignore, instead of as failures.
let pageLeftAt = -1
if (typeof window !== "undefined") {
  const markLeft = () => {
    pageLeftAt = performance.now()
  }
  window.addEventListener("beforeunload", markLeft)
  window.addEventListener("pagehide", markLeft)
}

export function wasInterruptedByNavigation(startedAt: number): boolean {
  return pageLeftAt >= startedAt
}

function navigationAbortError(): DOMException {
  return new DOMException("Request cancelled because the page was left", "AbortError")
}

async function fetchApi<T>(url: string, signal?: AbortSignal): Promise<T> {
  const startedAt = performance.now()
  let response: Response
  try {
    response = await fetch(`${API_BASE_URL}${url}`, {
      cache: "no-store",
      signal,
      credentials: "include",
      headers: {
        "Cache-Control": "no-cache",
      },
    })
  } catch (err) {
    if (err instanceof TypeError && wasInterruptedByNavigation(startedAt)) {
      throw navigationAbortError()
    }
    throw err
  }
  const result: ApiResponse<T> | undefined = await response.json().catch(() => undefined)
  if (result === undefined && wasInterruptedByNavigation(startedAt)) {
    throw navigationAbortError()
  }
  if (!response.ok) {
    if (response.status === 401) {
      window.dispatchEvent(new CustomEvent("trivy-ui:auth-expired"))
    } else if (response.status === 403) {
      window.dispatchEvent(new CustomEvent("trivy-ui:access-denied"))
    } else if (response.status === 503) {
      window.dispatchEvent(new CustomEvent("trivy-ui:service-unavailable"))
    }
    throw new ApiError(response.status, result?.message || `HTTP error! status: ${response.status}`, result?.error?.type, result?.error?.requestId)
  }
  if (!result || result.code !== 0) {
    throw new ApiError(response.status, result?.message || `HTTP error! status: ${response.status}`, result?.error?.type, result?.error?.requestId)
  }
  return result.data as T
}

export interface AuthMe {
  enabled: boolean
  mode: "none" | "local" | "proxy"
  authenticated: boolean
  provider?: string
  methods?: string[]
  username?: string
  groups?: string[]
}

async function sendAuth<T>(url: string, body?: unknown): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${url}`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const result = await response.json().catch(() => ({ message: "Request failed" }))
  if (!response.ok) {
    if (response.status === 401) {
      window.dispatchEvent(new CustomEvent("trivy-ui:auth-expired"))
    } else if (response.status === 503) {
      window.dispatchEvent(new CustomEvent("trivy-ui:service-unavailable"))
    }
    throw new ApiError(response.status, result.message || `HTTP error! status: ${response.status}`, result.error?.type, result.error?.requestId)
  }
  return result.data as T
}

// postApi sends a JSON POST and leaves error presentation to the caller (no
// global access-denied toast), so rescan failures show one specific message.
async function postApi<T>(url: string, body?: unknown): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${url}`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const result: ApiResponse<T> = await response.json().catch(() => ({ code: 1, message: `HTTP error! status: ${response.status}` }))
  if (!response.ok || result.code !== 0) {
    if (response.status === 401) {
      window.dispatchEvent(new CustomEvent("trivy-ui:auth-expired"))
    }
    throw new ApiError(response.status, result.message || `HTTP error! status: ${response.status}`, result.error?.type, result.error?.requestId)
  }
  return result.data as T
}

function reportPath(cluster: string, typeName: string, namespace: string, reportName: string): string {
  const namespaceSegment = namespace || CLUSTER_SCOPED_NAMESPACE
  return `/api/v1/reports/${encodeURIComponent(cluster)}/${encodeURIComponent(typeName)}/${encodeURIComponent(namespaceSegment)}/${encodeURIComponent(reportName)}`
}

export const api = {
  getAuthMe: async (): Promise<AuthMe> => {
    const response = await fetch(`${API_BASE_URL}/api/v1/auth/me`, { credentials: "include", cache: "no-store" })
    const result: ApiResponse<AuthMe> = await response.json().catch(() => ({ message: "Request failed" }))
    if (!response.ok && response.status !== 401) {
      throw new ApiError(response.status, result.message || `HTTP error! status: ${response.status}`, result.error?.type, result.error?.requestId)
    }
    return result.data || { enabled: true, mode: "local", authenticated: false, provider: "local", methods: ["password"] }
  },

  login: (username: string, password: string) => sendAuth<{ username: string }>("/api/v1/auth/login", { username, password }),

  logout: () => sendAuth<void>("/api/v1/auth/logout"),

  getOverview: (cluster?: string, signal?: AbortSignal): Promise<ClusterOverview> => {
    const url = cluster ? `/api/v1/overview?cluster=${encodeURIComponent(cluster)}` : "/api/v1/overview"
    return fetchApi<ClusterOverview>(url, signal)
  },

  getOverviewTrends: (cluster?: string, days: number = 30, signal?: AbortSignal): Promise<TrendRecord[]> => {
    let url = `/api/v1/overview/trends?days=${days}`
    if (cluster) url += `&cluster=${encodeURIComponent(cluster)}`
    return fetchApi<TrendRecord[]>(url, signal)
  },

  getClusters: (signal?: AbortSignal): Promise<Cluster[]> => {
    return fetchApi<Cluster[]>("/api/v1/clusters", signal)
  },

  getNamespacesByCluster: (cluster: string): Promise<Namespace[]> => {
    return fetchApi<Namespace[]>(`/api/v1/clusters/${encodeURIComponent(cluster)}/namespaces`)
  },

  getTypes: (cluster?: string, signal?: AbortSignal): Promise<ReportType[]> => {
    const query = cluster ? `?cluster=${encodeURIComponent(cluster)}` : ""
    return fetchApi<ReportType[]>(`/api/v1/report-types${query}`, signal)
  },

  getReportsByType: (
    typeName: string,
    page?: number,
    pageSize?: number,
    cluster?: string,
    namespace?: string,
    search?: string,
    onlyVulnerable?: boolean,
    signal?: AbortSignal,
    sort?: ReportSort
  ): Promise<PaginatedResponse<Report>> => {
    const params = new URLSearchParams()
    if (page) params.set("page", page.toString())
    if (pageSize) params.set("pageSize", pageSize.toString())
    if (cluster) params.set("cluster", cluster)
    if (namespace) params.set("namespace", namespace)
    if (search) params.set("search", search)
    if (onlyVulnerable !== undefined) params.set("onlyVulnerable", onlyVulnerable.toString())
    if (sort) params.set("sort", sort)
    const query = params.toString()
    const url = `/api/v1/reports?type=${encodeURIComponent(typeName)}${query ? `&${query}` : ""}`
    return fetchApi<PaginatedResponse<Report>>(url, signal)
  },

  getReportDetails: (
    cluster: string,
    namespace: string,
    typeName: string,
    reportName: string,
    signal?: AbortSignal
  ): Promise<Report> => {
    return fetchApi<Report>(reportPath(cluster, typeName, namespace, reportName), signal)
  },

  getRescanStatus: (signal?: AbortSignal): Promise<RescanStatus> => fetchApi<RescanStatus>("/api/v1/rescan", signal),

  rescanReport: (cluster: string, namespace: string, typeName: string, reportName: string): Promise<{ rescan: RescanState }> =>
    postApi<{ rescan: RescanState }>(`${reportPath(cluster, typeName, namespace, reportName)}/rescan`),

  rescanBulk: (request: BulkRescanRequest): Promise<BulkRescanResult> => postApi<BulkRescanResult>("/api/v1/rescan", request),

  getVulnerabilities: (filter: ViewFilter, signal?: AbortSignal): Promise<VulnerabilityList> =>
    fetchApi<VulnerabilityList>(`/api/v1/vulnerabilities${viewQuery(filter)}`, signal),

  getImages: (filter: ViewFilter, signal?: AbortSignal): Promise<{ total: number; items: ImageEntry[] }> =>
    fetchApi<{ total: number; items: ImageEntry[] }>(`/api/v1/images${viewQuery(filter)}`, signal),

  getFixFirst: (filter: ViewFilter, signal?: AbortSignal): Promise<FixFirstList> =>
    fetchApi<FixFirstList>(`/api/v1/fixfirst${viewQuery(filter)}`, signal),

  getPosture: (filter: ViewFilter, signal?: AbortSignal): Promise<PostureList> =>
    fetchApi<PostureList>(`/api/v1/posture${viewQuery(filter)}`, signal),

  getAttackPaths: (filter: ViewFilter, signal?: AbortSignal): Promise<AttackPathList> =>
    fetchApi<AttackPathList>(`/api/v1/attackpaths${viewQuery(filter)}`, signal),

  getRuntimeAlerts: (filter: ViewFilter & { days?: number }, signal?: AbortSignal): Promise<RuntimeAlertList> => {
    const query = viewQuery(filter)
    const days = filter.days ? `${query ? "&" : "?"}days=${filter.days}` : ""
    return fetchApi<RuntimeAlertList>(`/api/v1/runtime/alerts${query}${days}`, signal)
  },

  getBackups: (signal?: AbortSignal): Promise<BackupsResponse> =>
    fetchApi<BackupsResponse>("/api/v1/backups", signal),

  getLifecycle: (filter: ViewFilter, signal?: AbortSignal): Promise<LifecycleSummary> =>
    fetchApi<LifecycleSummary>(`/api/v1/lifecycle${viewQuery(filter)}`, signal),

  getInsightsStatus: (signal?: AbortSignal): Promise<InsightsStatus> =>
    fetchApi<InsightsStatus>("/api/v1/insights/status", signal),
}
