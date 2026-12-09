package api

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"trivy-ui/kubernetes"
)

func acceptedFromText(t *testing.T, text string, today string) *AcceptedRisks {
	t.Helper()
	path := filepath.Join(t.TempDir(), "accepted-risks.txt")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	now, _ := time.Parse("2006-01-02", today)
	a := &AcceptedRisks{path: path, now: func() time.Time { return now }}
	a.reloadIfChanged()
	return a
}

func TestAcceptedRisksMatchLikeTheDigest(t *testing.T) {
	a := acceptedFromText(t, `# comment
*                default/immich-db         2027-02-01  Immich pins this image upstream
private-key      default/n8n-postgres      2027-05-01  snakeoil key
CVE-2026-1*      */web                     2026-12-09  expires today
AVD-KSV-0047     /hub                      2026-12-08  expired yesterday
broken line
`, "2026-12-09")

	cases := []struct {
		id, scope string
		want      bool
	}{
		{"CVE-2026-0001", "default/immich-db", true},
		{"CVE-2026-0001", "default/immich", false},
		{"private-key", "default/n8n-postgres", true},
		{"CVE-2026-1234", "team/a/web", true}, // "*" also matches "/", like fnmatch
		{"CVE-2026-2234", "team/web", false},
		{"AVD-KSV-0047", "/hub", false},
	}
	for _, c := range cases {
		if got := a.Match(c.id, c.scope) != nil; got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.id, c.scope, got, c.want)
		}
	}
	if m := a.Match("x", "default/immich-db"); m == nil || m.Reason != "Immich pins this image upstream" || m.Expires != "2027-02-01" {
		t.Errorf("acceptance = %+v", m)
	}
	if len(a.Rules()) != 4 {
		t.Errorf("rules = %d, want 4 (comment and broken line skipped)", len(a.Rules()))
	}
}

func TestOverviewLeavesOutAcceptedFindings(t *testing.T) {
	derived := fixable(1, 1)
	derived["findings"] = []interface{}{
		[]interface{}{"CVE-1", "critical", "openssl", "3.0.1", "3.0.2", ""},
		[]interface{}{"CVE-2", "high", "perl", "5.36", "", ""},
		[]interface{}{"CVE-3", "high", "zlib", "1.2", "1.3", ""},
	}
	reports := []Report{testReport("nuc", "default", "vulnerabilityreports", "replicaset-db-7d9f6b5c4-db", "db-7d9f6b5c4", counts(1, 2, 0, 0, 0), derived)}
	resolve := func(report Report) kubernetes.Workload {
		return (*kubernetes.WorkloadResolver)(nil).Resolve(reportLabels(report), report.Name)
	}
	a := acceptedFromText(t, "CVE-[12] default/db 2027-01-01 upstream pins it\n", "2026-12-09")

	vulns := aggregateOverview(reports, nil, resolve, a).Families.Vulnerabilities
	if vulns.Critical != 0 || vulns.High != 1 || vulns.FixableCritical != 0 || vulns.FixableHigh != 1 {
		t.Errorf("open counts = %+v", vulns)
	}
	if vulns.AcceptedCritical != 1 || vulns.AcceptedHigh != 1 {
		t.Errorf("accepted counts = %+v", vulns)
	}
	// Trend records keep the full counts and record the accepted part, for
	// the fleet, the cluster and the namespace.
	records := vulnerabilityTrendRecords(reports, resolve, nil, a)
	if len(records) != 3 {
		t.Fatalf("records = %d, want 3", len(records))
	}
	for _, record := range records {
		if record.Critical != 1 || record.High != 2 || record.AcceptedCritical != 1 || record.AcceptedHigh != 1 || record.AcceptedFixable != 1 || !record.AcceptedRecorded {
			t.Errorf("trend record = %+v", record)
		}
	}
}

func TestScoreRisk(t *testing.T) {
	cases := []struct {
		name     string
		in       RiskInput
		score    float64
		priority string
	}{
		{"critical, KEV, open Ingress, fixable", RiskInput{Severity: "CRITICAL", KEV: true, Exposure: kubernetes.ExposureInternet, Fixable: true}, 68.4, "P1"},
		{"critical, KEV, Ingress behind SSO, fixable", RiskInput{Severity: "critical", KEV: true, Exposure: kubernetes.ExposureInternetGated, Fixable: true}, 41, "P1"},
		{"high, Ingress behind SSO, fixable", RiskInput{Severity: "high", Exposure: kubernetes.ExposureInternetGated, Fixable: true}, 11.5, "P3"},
		{"high, EPSS 0.6, cluster only, fixable", RiskInput{Severity: "high", EPSS: 0.6, EPSSKnown: true, Exposure: kubernetes.ExposureCluster, Fixable: true}, 19.2, "P2"},
		{"critical, fixable, cluster only", RiskInput{Severity: "critical", Exposure: kubernetes.ExposureCluster, Fixable: true}, 11.4, "P3"},
		{"critical, not loaded, no service", RiskInput{Severity: "critical", Exposure: kubernetes.ExposureNone, Relevancy: kubernetes.RelevancyNotLoaded}, 3.3, "P4"},
		// KEV floor: known exploited, fixable and reachable is at least P2.
		{"low, KEV, fixable, reachable", RiskInput{Severity: "low", KEV: true, Exposure: kubernetes.ExposureCluster, Fixable: true}, 14, "P2"},
		{"low, KEV, fixable, no service", RiskInput{Severity: "low", KEV: true, Exposure: kubernetes.ExposureNone, Fixable: true}, 5, "P4"},
	}
	for _, c := range cases {
		got := ScoreRisk(c.in)
		if got.Score != c.score || got.Priority != c.priority {
			t.Errorf("%s: got %.1f %s, want %.1f %s (%+v)", c.name, got.Score, got.Priority, c.score, c.priority, got.Factors)
		}
	}
}

func TestNewerTags(t *testing.T) {
	cases := []struct {
		current     string
		tags        []string
		newer, next string
	}{
		{"v1.15.3-ls186", []string{"v1.15.3-ls185", "v1.15.4-ls190", "v2.0.0-ls1", "1.16.0", "latest"}, "v1.15.4-ls190", "v2.0.0-ls1"},
		{"15.19-trixie", []string{"15.20-trixie", "15.20-bookworm", "16.4-trixie", "15.21rc1-trixie", "15.20"}, "15.20-trixie", "16.4-trixie"},
		{"4.19.2-r0-alpine", []string{"4.19.2-alpine", "4.19.3-r0-alpine", "4.20.0-r1-alpine"}, "4.20.0-r1-alpine", ""},
		{"2.50.8", []string{"2.50.7", "2.51.0", "2.51.1-exp.0", "3.0.0-beta.1"}, "2.51.0", ""},
		{"latest", []string{"1.0.0"}, "", ""},
		{"12.4", []string{"12.4.20261026-211555", "12.5", "13.0"}, "12.5", "13.0"},
	}
	for _, c := range cases {
		newer, next := newerTags(c.current, c.tags)
		if newer != c.newer || next != c.next {
			t.Errorf("newerTags(%q) = %q, %q; want %q, %q", c.current, newer, next, c.newer, c.next)
		}
	}
}
