package api

import (
	"path/filepath"
	"testing"
	"time"
)

func live(workload, id, fixed, priority string) liveFinding {
	return liveFinding{FindingState: FindingState{Cluster: "nuc", Namespace: "default", Workload: workload, Container: "app",
		ID: id, Package: "openssl", Severity: "high", Priority: priority, Fixed: fixed}}
}

func TestFindingLifecycle(t *testing.T) {
	t.Setenv("FIX_DEADLINE_DAYS", "P1=3,P2=14")
	h := &FindingHistory{findings: map[string]*FindingState{}, loaded: true, path: filepath.Join(t.TempDir(), "h.json")}
	day0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	scanned := map[string]bool{"nuc/default/web/app": true, "nuc/default/db/app": true}
	existing := map[string]bool{"nuc/default/web": true, "nuc/default/db": true}

	// Day 0 is the baseline; CVE-2 has no fix yet.
	h.Update(day0, []liveFinding{live("web", "CVE-1", "3.0.2", "P2"), live("web", "CVE-2", "", "P2"), live("web", "CVE-4", "1.0", "P2"), live("db", "CVE-3", "1.1", "P1")}, scanned, existing)
	// Day 1: a fix for CVE-2 appears. db's report is missing (rescan): CVE-3 must stay open.
	day1 := day0.Add(24 * time.Hour)
	h.Update(day1, []liveFinding{live("web", "CVE-1", "3.0.2", "P2"), live("web", "CVE-2", "2.0", "P2"), live("web", "CVE-4", "1.0", "P2")}, map[string]bool{"nuc/default/web/app": true}, existing)
	if f := h.Lookup("nuc", "default", "db", "app", "CVE-3", "openssl"); f == nil || f.ResolvedAt != nil {
		t.Fatalf("CVE-3 resolved without a scan: %+v", f)
	}
	if f := h.Lookup("nuc", "default", "web", "app", "CVE-2", "openssl"); f.FixAvailableSince == nil || !f.FixAvailableSince.Equal(day1) || !f.Baseline {
		t.Errorf("CVE-2 = %+v", f)
	}
	// Day 5: web scanned without CVE-1 and CVE-4 (fixed); db is gone (removed).
	day5 := day0.Add(5 * 24 * time.Hour)
	h.Update(day5, []liveFinding{live("web", "CVE-2", "2.0", "P2")}, map[string]bool{"nuc/default/web/app": true}, map[string]bool{"nuc/default/web": true})
	if f := h.Lookup("nuc", "default", "web", "app", "CVE-1", "openssl"); f.ResolvedBy != "fixed" {
		t.Errorf("CVE-1 = %+v", f)
	}
	if f := h.Lookup("nuc", "default", "db", "app", "CVE-3", "openssl"); f.ResolvedBy != "removed" {
		t.Errorf("CVE-3 = %+v", f)
	}
	// Day 6: CVE-1 comes back.
	day6 := day0.Add(6 * 24 * time.Hour)
	h.Update(day6, []liveFinding{live("web", "CVE-1", "3.0.2", "P2"), live("web", "CVE-2", "2.0", "P2"), live("web", "CVE-9", "", "P1")}, scanned, existing)
	if f := h.Lookup("nuc", "default", "web", "app", "CVE-1", "openssl"); f.ResolvedAt != nil || f.Reopened != 1 {
		t.Errorf("CVE-1 not reopened: %+v", f)
	}
	if f := h.Lookup("nuc", "default", "web", "app", "CVE-9", "openssl"); f.Baseline {
		t.Error("CVE-9 appeared after the baseline")
	}

	// Day 16: CVE-1 (fix since day 0, P2 = 14 days) is overdue, CVE-2 (since day 1) due on day 15 too.
	s := h.Summary(day0.Add(16*24*time.Hour), nil)
	if s.Overdue["P2"] != 2 || s.Reopened7d != 0 || s.Open["P2"] != 2 || s.Open["P1"] != 1 {
		t.Errorf("summary = %+v", s)
	}
	// CVE-4 stayed fixed (fix since day 0, gone on day 5); CVE-1 was reopened.
	if s.MedianFixDays["P2"] != 5 || s.FixedCount90d["P2"] != 1 {
		t.Errorf("median fix days = %+v (%+v)", s.MedianFixDays, s.FixedCount90d)
	}
	// Reloaded from disk, the history is the same.
	reloaded := &FindingHistory{findings: map[string]*FindingState{}, path: h.path}
	reloaded.mu.Lock()
	reloaded.load()
	reloaded.mu.Unlock()
	if len(reloaded.findings) != len(h.findings) || !reloaded.baselineAt.Equal(day0) {
		t.Errorf("reloaded %d findings, baseline %v", len(reloaded.findings), reloaded.baselineAt)
	}
}
