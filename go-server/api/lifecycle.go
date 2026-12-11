package api

import (
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"trivy-ui/kubernetes"
	"trivy-ui/utils"
)

// Finding lifecycle: when a vulnerability appeared in a workload container,
// since when a fix exists, when it went away and whether it came back. Every
// trend sample (hourly, only from fully synced data) updates the history in
// DATA_PATH/finding-history.json.
//
// A finding counts as fixed only with evidence: its workload container was
// scanned in this round and the finding is gone, or the workload no longer
// exists. A report that is missing for a while (rescan, rollout) changes
// nothing, so there is no fixed/reopened flapping.
//
// Fix deadlines run from "fix available since" by priority (FIX_DEADLINE_DAYS,
// default P1=3,P2=14,P3=30; P4 has none). Accepted risks have no deadline.
// The history starts when this was first deployed: findings that existed
// then are marked baseline and their clocks start at that moment.

const findingHistoryRetention = 180 * 24 * time.Hour

type FindingState struct {
	Cluster           string     `json:"cluster"`
	Namespace         string     `json:"namespace"`
	Workload          string     `json:"workload"`
	Container         string     `json:"container,omitempty"`
	ID                string     `json:"id"`
	Package           string     `json:"package"`
	Image             string     `json:"image,omitempty"`
	Severity          string     `json:"severity"`
	Priority          string     `json:"priority,omitempty"`
	Fixed             string     `json:"fixed_version,omitempty"`
	FirstSeen         time.Time  `json:"first_seen"`
	LastSeen          time.Time  `json:"last_seen"`
	FixAvailableSince *time.Time `json:"fix_available_since,omitempty"`
	ResolvedAt        *time.Time `json:"resolved_at,omitempty"`
	ResolvedBy        string     `json:"resolved_by,omitempty"` // "fixed" or "removed"
	Reopened          int        `json:"reopened,omitempty"`
	ReopenedAt        *time.Time `json:"reopened_at,omitempty"`
	Baseline          bool       `json:"baseline,omitempty"`
	Accepted          bool       `json:"accepted,omitempty"`
}

func findingKey(cluster, namespace, workload, container, id, pkg string) string {
	return strings.Join([]string{cluster, namespace, workload, container, id, pkg}, "\x00")
}

func (f *FindingState) key() string {
	return findingKey(f.Cluster, f.Namespace, f.Workload, f.Container, f.ID, f.Package)
}

// liveFinding is one current finding, as the lifecycle sees it.
type liveFinding struct {
	FindingState
	scanned string // cluster/namespace/workload/container this came from
}

type FindingHistory struct {
	mu         sync.RWMutex
	findings   map[string]*FindingState
	baselineAt time.Time
	loaded     bool
	path       string
}

type findingHistoryFile struct {
	BaselineAt time.Time       `json:"baseline_at"`
	Findings   []*FindingState `json:"findings"`
}

var findingHistory = &FindingHistory{findings: map[string]*FindingState{}}

func GetFindingHistory() *FindingHistory { return findingHistory }

func (h *FindingHistory) file() string {
	if h.path != "" {
		return h.path
	}
	return feedPath("finding-history.json")
}

func (h *FindingHistory) load() {
	if h.loaded {
		return
	}
	h.loaded = true
	data, err := os.ReadFile(h.file())
	if err != nil {
		return
	}
	var file findingHistoryFile
	if json.Unmarshal(data, &file) != nil {
		return
	}
	h.baselineAt = file.BaselineAt
	for _, f := range file.Findings {
		h.findings[f.key()] = f
	}
}

func (h *FindingHistory) save() {
	file := findingHistoryFile{BaselineAt: h.baselineAt, Findings: make([]*FindingState, 0, len(h.findings))}
	for _, f := range h.findings {
		file.Findings = append(file.Findings, f)
	}
	data, err := json.Marshal(file)
	if err == nil {
		err = writePrivateAtomic(h.file(), data)
	}
	if err != nil {
		utils.LogWarning("Failed to save finding history", map[string]interface{}{"error": err.Error()})
	}
}

// Update applies one round of live findings. scanned lists the workload
// containers ("cluster/namespace/workload/container") that had a report in
// this round; existing lists the workloads ("cluster/namespace/workload")
// that still exist (nil: unknown, never resolve as removed).
func (h *FindingHistory) Update(now time.Time, live []liveFinding, scanned map[string]bool, existing map[string]bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.load()
	baseline := h.baselineAt.IsZero()
	if baseline {
		h.baselineAt = now
	}
	seen := make(map[string]bool, len(live))
	for i := range live {
		l := &live[i]
		key := l.key()
		seen[key] = true
		f := h.findings[key]
		if f == nil {
			state := l.FindingState
			state.FirstSeen, state.LastSeen, state.Baseline = now, now, baseline
			if state.Fixed != "" {
				t := now
				state.FixAvailableSince = &t
			}
			h.findings[key] = &state
			continue
		}
		if f.ResolvedAt != nil {
			f.ResolvedAt, f.ResolvedBy = nil, ""
			f.Reopened++
			t := now
			f.ReopenedAt = &t
		}
		f.LastSeen = now
		f.Severity, f.Priority, f.Image, f.Accepted = l.Severity, l.Priority, l.Image, l.Accepted
		if l.Fixed != "" && f.FixAvailableSince == nil {
			t := now
			f.FixAvailableSince = &t
		}
		f.Fixed = l.Fixed
	}
	for key, f := range h.findings {
		if seen[key] {
			continue
		}
		if f.ResolvedAt != nil {
			if now.Sub(*f.ResolvedAt) > findingHistoryRetention {
				delete(h.findings, key)
			}
			continue
		}
		workload := f.Cluster + "/" + f.Namespace + "/" + f.Workload
		switch {
		case scanned[workload+"/"+f.Container]:
			t := now
			f.ResolvedAt, f.ResolvedBy = &t, "fixed"
		case existing != nil && !existing[workload]:
			t := now
			f.ResolvedAt, f.ResolvedBy = &t, "removed"
		}
	}
	h.save()
}

// fixDeadlines returns days per priority from FIX_DEADLINE_DAYS
// ("P1=3,P2=14,P3=30"); a priority without an entry has no deadline.
func fixDeadlines() map[string]int {
	raw := os.Getenv("FIX_DEADLINE_DAYS")
	if strings.TrimSpace(raw) == "" {
		raw = "P1=3,P2=14,P3=30"
	}
	days := map[string]int{}
	for _, item := range strings.Split(raw, ",") {
		parts := strings.SplitN(strings.TrimSpace(item), "=", 2)
		if len(parts) != 2 {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && n > 0 {
			days[strings.ToUpper(strings.TrimSpace(parts[0]))] = n
		}
	}
	return days
}

// Due returns the fix deadline of an open finding, nil when it has none
// (no fix yet, accepted, or a priority without a deadline).
func (f *FindingState) Due(deadlines map[string]int) *time.Time {
	if f.ResolvedAt != nil || f.Accepted || f.FixAvailableSince == nil {
		return nil
	}
	days, ok := deadlines[f.Priority]
	if !ok {
		return nil
	}
	due := f.FixAvailableSince.Add(time.Duration(days) * 24 * time.Hour)
	return &due
}

// Lookup returns the state of a finding, nil when unknown.
func (h *FindingHistory) Lookup(cluster, namespace, workload, container, id, pkg string) *FindingState {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if f := h.findings[findingKey(cluster, namespace, workload, container, id, pkg)]; f != nil {
		copy := *f
		return &copy
	}
	return nil
}

type LifecycleSummary struct {
	BaselineAt    *time.Time         `json:"baseline_at,omitempty"`
	Deadlines     map[string]int     `json:"deadlines"`
	Open          map[string]int     `json:"open"`
	Overdue       map[string]int     `json:"overdue"`
	DueWithin7d   int                `json:"due_within_7d"`
	New7d         int                `json:"new_7d"`
	Fixed7d       int                `json:"fixed_7d"`
	Reopened7d    int                `json:"reopened_7d"`
	MedianFixDays map[string]float64 `json:"median_fix_days"`
	FixedCount90d map[string]int     `json:"fixed_90d"`
	OverdueTop    []FindingState     `json:"overdue_top"`
}

// Summary computes the lifecycle metrics for findings that pass include.
// Counts cover Critical, High and Medium findings with a priority.
func (h *FindingHistory) Summary(now time.Time, include func(*FindingState) bool) LifecycleSummary {
	h.mu.RLock()
	defer h.mu.RUnlock()
	deadlines := fixDeadlines()
	s := LifecycleSummary{Deadlines: deadlines, Open: map[string]int{}, Overdue: map[string]int{}, MedianFixDays: map[string]float64{}, FixedCount90d: map[string]int{}}
	if !h.baselineAt.IsZero() {
		t := h.baselineAt
		s.BaselineAt = &t
	}
	fixDays := map[string][]float64{}
	var overdue []FindingState
	week := now.Add(-7 * 24 * time.Hour)
	for _, f := range h.findings {
		if include != nil && !include(f) {
			continue
		}
		if f.ResolvedAt != nil {
			if f.ResolvedBy == "fixed" && f.ResolvedAt.After(week) {
				s.Fixed7d++
			}
			if f.ResolvedBy == "fixed" && f.ResolvedAt.After(now.Add(-90*24*time.Hour)) && f.Priority != "" {
				start := f.FirstSeen
				if f.FixAvailableSince != nil {
					start = *f.FixAvailableSince
				}
				fixDays[f.Priority] = append(fixDays[f.Priority], f.ResolvedAt.Sub(start).Hours()/24)
				s.FixedCount90d[f.Priority]++
			}
			continue
		}
		if f.Priority != "" && !f.Accepted {
			s.Open[f.Priority]++
		}
		if !f.Baseline && f.FirstSeen.After(week) {
			s.New7d++
		}
		if f.ReopenedAt != nil && f.ReopenedAt.After(week) {
			s.Reopened7d++
		}
		if due := f.Due(deadlines); due != nil {
			if due.Before(now) {
				s.Overdue[f.Priority]++
				overdue = append(overdue, *f)
			} else if due.Before(now.Add(7 * 24 * time.Hour)) {
				s.DueWithin7d++
			}
		}
	}
	for priority, list := range fixDays {
		sort.Float64s(list)
		s.MedianFixDays[priority] = round1(list[len(list)/2])
	}
	sort.Slice(overdue, func(i, j int) bool {
		if priorityRank[overdue[i].Priority] != priorityRank[overdue[j].Priority] {
			return priorityRank[overdue[i].Priority] < priorityRank[overdue[j].Priority]
		}
		return overdue[i].FixAvailableSince.Before(*overdue[j].FixAvailableSince)
	})
	if len(overdue) > 10 {
		overdue = overdue[:10]
	}
	s.OverdueTop = overdue
	return s
}

// recordLifecycle collects the live findings of all clusters and updates the
// history. Runs with the trend sample, after reports and ReplicaSets synced.
func (c *Cache) recordLifecycle() {
	registry := GetDefaultRegistry()
	resolve := registryWorkloadResolver(registry)
	accepted := GetAcceptedRisks()
	var live []liveFinding
	scanned := map[string]bool{}
	var existing map[string]bool
	for _, report := range c.ReportSummaries() {
		if reportFamily(report.Type) != familyVulnerabilities {
			continue
		}
		workload := resolve(report)
		if workload.Retired {
			continue
		}
		findings, ok := reportFindings(report)
		if !ok {
			continue
		}
		container := reportContainer(report)
		scanned[report.Cluster+"/"+report.Namespace+"/"+workload.Name+"/"+container] = true
		exposureIndex, kubescape := clusterIndexes(registry, report.Cluster)
		exposure := exposureIndex.Of(report.Namespace, workload.Name)
		image, digest := reportImage(report)
		if digest == "" {
			digest = exposureIndex.RunningDigest(report.Namespace, workload.Name, container)
		}
		scope := acceptanceScope(report.Namespace, workload.Name)
		for _, raw := range findings {
			finding, ok := raw.([]interface{})
			if !ok {
				continue
			}
			id := findingField(finding, kubernetes.FindingID)
			severity := findingField(finding, kubernetes.FindingSeverity)
			fixed := findingField(finding, kubernetes.FindingFixed)
			risk := findingRisk(id, severity, fixed != "", exposure, kubescape.Relevancy(report.Namespace, workload.Name, container, digest, id))
			live = append(live, liveFinding{FindingState: FindingState{
				Cluster: report.Cluster, Namespace: report.Namespace, Workload: workload.Name, Container: container,
				ID: id, Package: findingField(finding, kubernetes.FindingPackage), Image: image, Severity: severity,
				Priority: risk.Priority, Fixed: fixed, Accepted: accepted.Match(id, scope) != nil,
			}})
		}
	}
	for name, client := range registry.All() {
		exposureIndex, _ := clusterIndexes(registry, name)
		snapshot := exposureIndex.Snapshot()
		if client == nil || snapshot == nil {
			existing = nil
			break
		}
		if existing == nil {
			existing = map[string]bool{}
		}
		for key := range snapshot.Workloads {
			existing[name+"/"+key] = true
		}
	}
	findingHistory.Update(time.Now(), live, scanned, existing)
}

// GetLifecycleSummary handles GET /api/v1/lifecycle: fix deadlines and
// how findings come and go.
func (h *Handler) GetLifecycleSummary(w http.ResponseWriter, r *http.Request) {
	scope := h.parseViewScope(r)
	summary := findingHistory.Summary(time.Now(), func(f *FindingState) bool {
		if scope.cluster != "" && f.Cluster != scope.cluster {
			return false
		}
		if scope.namespaces != nil && !scope.namespaces[f.Namespace] {
			return false
		}
		return scope.access.CanRead(f.Cluster, f.Namespace)
	})
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: summary})
}
