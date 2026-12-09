package api

import (
	"strings"
	"testing"

	"trivy-ui/kubernetes"
)

func TestExploitFactorIgnoresEPSSOfLowFindings(t *testing.T) {
	if f := exploitFactor(exploit{severity: "low", epss: 0.73}); f != 0 {
		t.Errorf("low with high EPSS = %v, want 0", f)
	}
	if f := exploitFactor(exploit{severity: "low", kev: true}); f != 1 {
		t.Errorf("low in KEV = %v, want 1", f)
	}
	if f := exploitFactor(exploit{severity: "high", epss: 0.6}); f != 0.9 {
		t.Errorf("high with EPSS 60%% = %v, want 0.9", f)
	}
}

func TestBuildPathsFindsSharedCredentialsAndRespectsPolicies(t *testing.T) {
	t.Setenv("POD_CIDR", "10.42.0.0/16")
	app := &kubernetes.WorkloadInfo{Namespace: "default", Name: "immich", Labels: map[string]string{"app": "immich"},
		Exposure: kubernetes.ExposureInternet, Secrets: []string{"immich-secrets"}, Volumes: []string{"immich-library"}}
	db := &kubernetes.WorkloadInfo{Namespace: "default", Name: "immich-db", Labels: map[string]string{"app": "immich-db"}, Secrets: []string{"immich-secrets"}}
	snapshot := &kubernetes.Snapshot{Workloads: map[string]*kubernetes.WorkloadInfo{"default/immich": app, "default/immich-db": db}}
	jewels := map[string]bool{"default/immich-db": true}
	found := []exploit{{id: "CVE-1", severity: "critical", pkg: "openssl", fixed: "3.0.2", factor: 0.7}}

	paths := buildPaths("nuc", snapshot, app, found, entryFactor[app.Exposure], jewels)
	var credential *AttackPath
	for i := range paths {
		if strings.Contains(paths[i].ID, ">credential>") {
			credential = &paths[i]
		}
	}
	if credential == nil {
		t.Fatalf("no credential path in %+v", paths)
	}
	// open internet 1.0 x critical 0.7 x credentials with a network path 0.9
	if !strings.HasPrefix(credential.Title, "Internet → default/immich") {
		t.Errorf("title = %q", credential.Title)
	}
	if credential.Score != 63 || credential.Severity != "critical" {
		t.Errorf("score %.1f %s", credential.Score, credential.Severity)
	}
	keys := map[string]bool{}
	for _, fix := range credential.Fixes {
		keys[strings.SplitN(fix.Key, ":", 2)[0]] = true
	}
	if !keys["patch"] || !keys["sso"] || !keys["secret"] {
		t.Errorf("fixes = %+v", credential.Fixes)
	}
}
