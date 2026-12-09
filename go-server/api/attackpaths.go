package api

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"

	"trivy-ui/kubernetes"
)

// Attack paths: toxic combinations instead of single findings. A path
// starts at a workload reachable from outside that has an exploitable
// vulnerability and ends at what an attacker gains there:
//
//   data      the workload is a crown jewel, or mounts a crown jewel's volume
//   credential it holds a Secret a crown jewel also uses
//   lateral   NetworkPolicies let it connect to a crown jewel
//   cluster   its service account token has dangerous RBAC
//   node      it runs privileged or with sensitive host access
//   reach     it can connect to many other workloads (no egress policy)
//
// score = 100 × entry × exploit × impact; entry: open internet 1.0, node
// port/host network 0.7, internet behind SSO 0.4, LAN/VPN-only route 0.3; exploit: KEV 1.0, EPSS ≥ 50%
// 0.9, critical 0.7, EPSS ≥ 10% 0.6 (EPSS for Medium and above only). Every path names the fixes that break
// it; /api/v1/attackpaths ranks those fixes by the paths they remove.
//
// Crown jewels: CROWN_JEWELS ("namespace/workload,..."), what matters most
// (personal data, credentials, the identity provider).

type PathStep struct {
	Kind     string   `json:"kind"` // entry, exploit, runtime, credential, lateral, data, cluster, node, reach
	Node     string   `json:"node"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence,omitempty"`
}

type PathFix struct {
	Key    string `json:"key"`
	Action string `json:"action"`
}

type AttackPath struct {
	ID       string     `json:"id"`
	Cluster  string     `json:"cluster"`
	Title    string     `json:"title"`
	Severity string     `json:"severity"`
	Score    float64    `json:"score"`
	Entry    string     `json:"entry"`
	Target   string     `json:"target"`
	Steps    []PathStep `json:"steps"`
	Fixes    []PathFix  `json:"fixes"`
	// Active: the entry workload raised runtime alerts in the last 24 h.
	Active bool `json:"active,omitempty"`
}

type FixSummary struct {
	Key    string   `json:"key"`
	Action string   `json:"action"`
	Paths  int      `json:"paths"`
	Score  float64  `json:"score"`
	IDs    []string `json:"ids"`
}

type EntryPoint struct {
	Cluster     string             `json:"cluster"`
	Workload    string             `json:"workload"`
	Exposure    string             `json:"exposure"`
	Routes      []kubernetes.Route `json:"routes"`
	Exploitable int                `json:"exploitable"`
	KEV         int                `json:"kev"`
}

type exploit struct {
	id, severity, pkg, fixed string
	kev                      bool
	epss                     float64
	factor                   float64
}

func crownJewels() map[string]bool {
	set := map[string]bool{}
	for _, item := range strings.Split(os.Getenv("CROWN_JEWELS"), ",") {
		if item = strings.TrimSpace(item); item != "" {
			set[item] = true
		}
	}
	return set
}

// exploitFactor: KEV always counts; EPSS only for Medium and above, since
// old low-severity protocol issues (e.g. BEAST, CVE-2011-3389) carry high
// EPSS scores without being a realistic way into a server.
func exploitFactor(e exploit) float64 {
	epssCounts := e.severity == "critical" || e.severity == "high" || e.severity == "medium"
	switch {
	case e.kev:
		return 1.0
	case epssCounts && e.epss >= 0.5:
		return 0.9
	case e.severity == "critical":
		return 0.7
	case epssCounts && e.epss >= 0.1:
		return 0.6
	}
	return 0
}

var entryFactor = map[string]float64{
	kubernetes.ExposureInternet:      1.0,
	kubernetes.ExposureNode:          0.7,
	kubernetes.ExposureInternetGated: 0.4,
	kubernetes.ExposureLAN:           0.3,
}

func pathSeverity(score float64) string {
	switch {
	case score >= 60:
		return "critical"
	case score >= 30:
		return "high"
	case score >= 12:
		return "medium"
	}
	return "low"
}

var sensitiveHostPaths = []string{"/", "/etc", "/proc", "/sys", "/root", "/var/run", "/run", "/var/lib/kubelet", "/var/lib/rancher", "/var/run/docker.sock", "/run/containerd", "/var/log"}

func sensitiveHostPath(path string) bool {
	path = strings.TrimRight(path, "/")
	if path == "" {
		return true
	}
	for _, sensitive := range sensitiveHostPaths {
		if path == strings.TrimRight(sensitive, "/") || (sensitive != "/" && strings.HasPrefix(path, sensitive+"/")) {
			return true
		}
	}
	return strings.HasSuffix(path, ".sock")
}

var capabilityImpact = map[string]float64{
	"cluster-admin": 1.0, "create-pods": 1.0, "escalate": 1.0, "impersonate": 1.0,
	"read-secrets": 0.8, "exec-pods": 0.8, "node-proxy": 0.5,
}

var capabilityText = map[string]string{
	"cluster-admin": "full control of the cluster",
	"create-pods":   "can create pods or workloads (run anything, mount any secret)",
	"escalate":      "can grant itself more RBAC",
	"impersonate":   "can act as other users",
	"read-secrets":  "can read Secrets",
	"exec-pods":     "can run commands in other pods",
	"node-proxy":    "can call the kubelet API through the node proxy",
}

// GetAttackPaths handles GET /api/v1/attackpaths.
func (h *Handler) GetAttackPaths(w http.ResponseWriter, r *http.Request) {
	scope := h.parseViewScope(r)
	feeds := GetExploitFeeds()
	jewels := crownJewels()

	// Exploitable findings per cluster/namespace/workload.
	exploits := map[string][]exploit{}
	reports, workloads := h.vulnerabilityReports(viewScope{cluster: scope.cluster, access: scope.access, resolve: scope.resolve})
	seen := map[string]bool{}
	for i, report := range reports {
		findings, ok := reportFindings(report)
		if !ok {
			continue
		}
		key := report.Cluster + "/" + report.Namespace + "/" + workloads[i].Name
		for _, raw := range findings {
			finding, ok := raw.([]interface{})
			if !ok {
				continue
			}
			e := exploit{
				id:       findingField(finding, kubernetes.FindingID),
				severity: findingField(finding, kubernetes.FindingSeverity),
				pkg:      findingField(finding, kubernetes.FindingPackage),
				fixed:    findingField(finding, kubernetes.FindingFixed),
			}
			_, e.kev, _ = feeds.KEV(e.id)
			e.epss, _ = feeds.EPSS(e.id)
			if e.factor = exploitFactor(e); e.factor == 0 {
				continue
			}
			dedupe := key + "\x00" + e.id + "\x00" + e.pkg
			if seen[dedupe] {
				continue
			}
			seen[dedupe] = true
			exploits[key] = append(exploits[key], e)
		}
	}
	for key := range exploits {
		list := exploits[key]
		sort.Slice(list, func(i, j int) bool {
			if list[i].factor != list[j].factor {
				return list[i].factor > list[j].factor
			}
			return list[i].id < list[j].id
		})
	}

	var clusters []string
	if h.clusterReg != nil {
		for name := range h.clusterReg.All() {
			if scope.cluster == "" || scope.cluster == name {
				clusters = append(clusters, name)
			}
		}
	}
	sort.Strings(clusters)

	var paths []AttackPath
	var entries []EntryPoint
	ready := false
	activity := runtimeActivity()
	for _, cluster := range clusters {
		exposureIndex, _ := clusterIndexes(h.clusterReg, cluster)
		snapshot := exposureIndex.Snapshot()
		if snapshot == nil {
			continue
		}
		ready = true
		keys := make([]string, 0, len(snapshot.Workloads))
		for key := range snapshot.Workloads {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			wl := snapshot.Workloads[key]
			if !scope.access.CanRead(cluster, wl.Namespace) || (scope.namespaces != nil && !scope.namespaces[wl.Namespace]) {
				continue
			}
			entryF, exposed := entryFactor[wl.Exposure]
			if !exposed {
				continue
			}
			found := exploits[cluster+"/"+key]
			entry := EntryPoint{Cluster: cluster, Workload: key, Exposure: wl.Exposure, Routes: wl.Routes, Exploitable: len(found)}
			for _, e := range found {
				if e.kev {
					entry.KEV++
				}
			}
			entries = append(entries, entry)
			if len(found) == 0 {
				continue
			}
			built := buildPaths(cluster, snapshot, wl, found, entryF, jewels)
			if active := activity[key]; len(active) > 0 {
				built = withRuntimeActivity(built, key, active)
			}
			paths = append(paths, built...)
		}
	}

	sort.Slice(paths, func(i, j int) bool {
		if paths[i].Score != paths[j].Score {
			return paths[i].Score > paths[j].Score
		}
		return paths[i].ID < paths[j].ID
	})
	fixes := map[string]*FixSummary{}
	for _, path := range paths {
		for _, fix := range path.Fixes {
			summary := fixes[fix.Key]
			if summary == nil {
				summary = &FixSummary{Key: fix.Key, Action: fix.Action}
				fixes[fix.Key] = summary
			}
			summary.Paths++
			summary.Score += path.Score
			summary.IDs = append(summary.IDs, path.ID)
		}
	}
	fixList := make([]FixSummary, 0, len(fixes))
	for _, summary := range fixes {
		summary.Score = round1(summary.Score)
		fixList = append(fixList, *summary)
	}
	sort.Slice(fixList, func(i, j int) bool {
		if fixList[i].Score != fixList[j].Score {
			return fixList[i].Score > fixList[j].Score
		}
		return fixList[i].Key < fixList[j].Key
	})
	sort.Slice(entries, func(i, j int) bool {
		if entryFactor[entries[i].Exposure] != entryFactor[entries[j].Exposure] {
			return entryFactor[entries[i].Exposure] > entryFactor[entries[j].Exposure]
		}
		return entries[i].Workload < entries[j].Workload
	})
	jewelList := sortedSet(jewels)
	if paths == nil {
		paths = []AttackPath{}
	}
	if entries == nil {
		entries = []EntryPoint{}
	}
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: map[string]interface{}{
		"ready": ready, "paths": paths, "fixes": fixList, "entries": entries, "crown_jewels": jewelList,
	}})
}

func sortedSet(set map[string]bool) []string {
	list := make([]string, 0, len(set))
	for key := range set {
		list = append(list, key)
	}
	sort.Strings(list)
	return list
}

func describeEntry(wl *kubernetes.WorkloadInfo) (string, []string) {
	var evidence []string
	for _, route := range wl.Routes {
		gate := "no authentication in front"
		if route.LANOnly {
			gate = "IP allow-list " + strings.Join(route.Middlewares, ", ")
		} else if route.Gated {
			gate = "behind " + strings.Join(route.Middlewares, ", ")
		}
		evidence = append(evidence, fmt.Sprintf("%s %s %s (%s)", route.Kind, route.Name, strings.Join(route.Hosts, " "), gate))
	}
	switch wl.Exposure {
	case kubernetes.ExposureInternet:
		return "Reachable from the internet without SSO", evidence
	case kubernetes.ExposureInternetGated:
		return "Reachable from the internet behind SSO (needs a login or an auth bypass)", evidence
	case kubernetes.ExposureLAN:
		return "Reachable from the LAN/VPN only (needs a foothold there first)", evidence
	default:
		return "Reachable from the LAN (node port, host network or host port)", evidence
	}
}

func describeExploits(found []exploit) (string, []string, int) {
	var evidence []string
	fixable := 0
	for i, e := range found {
		if e.fixed != "" {
			fixable++
		}
		if i >= 5 {
			continue
		}
		tags := []string{e.severity}
		if e.kev {
			tags = append(tags, "KEV")
		}
		if e.epss >= 0.01 {
			tags = append(tags, fmt.Sprintf("EPSS %.0f%%", e.epss*100))
		}
		fix := "no fix"
		if e.fixed != "" {
			fix = "fix " + e.fixed
		}
		evidence = append(evidence, fmt.Sprintf("%s in %s (%s; %s)", e.id, e.pkg, strings.Join(tags, ", "), fix))
	}
	if len(found) > 5 {
		evidence = append(evidence, fmt.Sprintf("+%d more", len(found)-5))
	}
	return fmt.Sprintf("%d exploitable vulnerabilit%s (KEV, EPSS ≥ 10%% or critical)", len(found), map[bool]string{true: "y", false: "ies"}[len(found) == 1]), evidence, fixable
}

func buildPaths(cluster string, snapshot *kubernetes.Snapshot, wl *kubernetes.WorkloadInfo, found []exploit, entryF float64, jewels map[string]bool) []AttackPath {
	entryDetail, entryEvidence := describeEntry(wl)
	exploitDetail, exploitEvidence, fixable := describeExploits(found)
	base := []PathStep{
		{Kind: "entry", Node: wl.Key(), Detail: entryDetail, Evidence: entryEvidence},
		{Kind: "exploit", Node: wl.Key(), Detail: exploitDetail, Evidence: exploitEvidence},
	}
	commonFixes := []PathFix{}
	if fixable > 0 {
		commonFixes = append(commonFixes, PathFix{Key: "patch:" + wl.Key(), Action: fmt.Sprintf("Patch %s: %d of %d exploitable vulnerabilities have a fix (see Fix first)", wl.Key(), fixable, len(found))})
	}
	if wl.Exposure == kubernetes.ExposureInternet {
		commonFixes = append(commonFixes, PathFix{Key: "sso:" + wl.Key(), Action: fmt.Sprintf("Put %s behind SSO, or restrict who can reach it (IP allow-list, VPN)", wl.Key())})
	}
	exploitF := found[0].factor
	origin := map[string]string{
		kubernetes.ExposureInternet:      "Internet",
		kubernetes.ExposureInternetGated: "Internet (SSO)",
		kubernetes.ExposureLAN:           "LAN/VPN",
		kubernetes.ExposureNode:          "LAN (node port)",
	}[wl.Exposure]
	var paths []AttackPath
	add := func(kind, target, title string, impact float64, steps []PathStep, fixes []PathFix) {
		score := round1(100 * entryF * exploitF * impact)
		paths = append(paths, AttackPath{
			ID: cluster + "/" + wl.Key() + ">" + kind + ">" + target, Cluster: cluster, Title: title,
			Severity: pathSeverity(score), Score: score, Entry: wl.Key(), Target: target,
			Steps: append(append([]PathStep(nil), base...), steps...), Fixes: append(append([]PathFix(nil), commonFixes...), fixes...),
		})
	}

	// Data: the workload is a crown jewel or mounts a crown jewel's volume.
	if jewels[wl.Key()] {
		add("data", wl.Key(), fmt.Sprintf("%s → %s, a crown jewel", origin, wl.Key()), 1.0,
			[]PathStep{{Kind: "data", Node: wl.Key(), Detail: "Crown jewel: its data and volumes", Evidence: wl.Volumes}}, nil)
	}
	for _, jewelKey := range sortedSet(jewels) {
		jewel := snapshot.Workloads[jewelKey]
		if jewel == nil || jewelKey == wl.Key() {
			continue
		}
		if shared := intersect(wl.Volumes, jewel.Volumes); len(shared) > 0 {
			add("volume", jewelKey, fmt.Sprintf("%s mounts the data of %s", wl.Key(), jewelKey), 1.0,
				[]PathStep{{Kind: "data", Node: jewelKey, Detail: "Shares volumes with the crown jewel", Evidence: shared}},
				[]PathFix{{Key: "volume:" + wl.Key() + ">" + jewelKey, Action: fmt.Sprintf("Mount %s's volumes read-only in %s, or not at all", jewelKey, wl.Key())}})
		}
		connect := snapshot.CanConnect(wl, jewel)
		lateral := PathStep{Kind: "lateral", Node: jewelKey, Detail: "NetworkPolicies allow the connection"}
		lateralFix := PathFix{Key: "netpol:" + wl.Key() + ">" + jewelKey, Action: fmt.Sprintf("Deny %s → %s in NetworkPolicies, unless it needs it", wl.Key(), jewelKey)}
		if shared := intersect(wl.Secrets, jewel.Secrets); len(shared) > 0 {
			impact, steps := 0.3, []PathStep{{Kind: "credential", Node: jewelKey, Detail: "Holds credentials the crown jewel also uses", Evidence: secretEvidence(shared)}}
			fixes := []PathFix{{Key: "secret:" + wl.Key() + ">" + jewelKey, Action: fmt.Sprintf("Give %s its own, least-privilege credentials for %s instead of sharing %s", wl.Key(), jewelKey, strings.Join(shared, ", "))}}
			if connect {
				impact = 0.9
				steps = append(steps, lateral)
			} else {
				steps[0].Detail += " (the network path is blocked, so they only help elsewhere)"
			}
			steps = append(steps, PathStep{Kind: "data", Node: jewelKey, Detail: "Crown jewel: log in with the stolen credentials"})
			add("credential", jewelKey, fmt.Sprintf("%s → %s → credentials for %s", origin, wl.Key(), jewelKey), impact, steps, fixes)
			continue
		}
		if connect {
			add("lateral", jewelKey, fmt.Sprintf("%s → %s → network access to %s", origin, wl.Key(), jewelKey), 0.35,
				[]PathStep{lateral, {Kind: "data", Node: jewelKey, Detail: "Crown jewel: reachable, still needs its own weakness or credentials"}},
				[]PathFix{lateralFix})
		}
	}

	// Cluster: the service account token's RBAC.
	if wl.TokenMounted {
		best, impact := []string{}, 0.0
		for _, permission := range snapshot.Permissions[wl.Namespace+"/"+wl.ServiceAccount] {
			best = append(best, fmt.Sprintf("%s: %s (%s, %s)", permission.Capability, capabilityText[permission.Capability], permission.Scope, permission.Via))
			if capabilityImpact[permission.Capability] > impact {
				impact = capabilityImpact[permission.Capability]
			}
		}
		if impact > 0 {
			sort.Strings(best)
			add("cluster", "cluster", fmt.Sprintf("%s → %s → its service account token → the cluster", origin, wl.Key()), impact,
				[]PathStep{{Kind: "cluster", Node: wl.Namespace + "/" + wl.ServiceAccount, Detail: "Service account token mounted with dangerous RBAC", Evidence: best}},
				[]PathFix{{Key: "rbac:" + wl.Key(), Action: fmt.Sprintf("Trim the RBAC of %s/%s or set automountServiceAccountToken: false", wl.Namespace, wl.ServiceAccount)}})
		}
	}

	// Node: privileged or sensitive host access.
	var host []string
	if wl.Privileged {
		host = append(host, "privileged container")
	}
	if wl.HostPID {
		host = append(host, "host PID namespace")
	}
	for _, path := range wl.HostPaths {
		if sensitiveHostPath(path) {
			host = append(host, "hostPath "+path)
		}
	}
	for _, capability := range wl.AddedCaps {
		if capability == "SYS_ADMIN" || capability == "SYS_PTRACE" || capability == "SYS_MODULE" || capability == "DAC_READ_SEARCH" {
			host = append(host, "capability "+capability)
		}
	}
	if len(host) > 0 {
		add("node", "node", fmt.Sprintf("%s → %s → the node", origin, wl.Key()), 0.9,
			[]PathStep{{Kind: "node", Node: "node", Detail: "Container escape to the host is a configuration away", Evidence: host}},
			[]PathFix{{Key: "host:" + wl.Key(), Action: fmt.Sprintf("Remove privileged mode, host namespaces and sensitive hostPath mounts from %s", wl.Key())}})
	}

	// Reach: how much of the cluster the workload can connect to.
	var reachable []string
	for key, other := range snapshot.Workloads {
		if key == wl.Key() || jewels[key] {
			continue
		}
		if snapshot.CanConnect(wl, other) {
			reachable = append(reachable, key)
		}
	}
	sort.Strings(reachable)
	if len(reachable) >= 5 {
		evidence := reachable
		if len(evidence) > 12 {
			evidence = append(append([]string(nil), evidence[:12]...), fmt.Sprintf("+%d more", len(reachable)-12))
		}
		add("reach", "cluster", fmt.Sprintf("%s → %s → lateral movement to %d workloads", origin, wl.Key(), len(reachable)), 0.4,
			[]PathStep{{Kind: "reach", Node: wl.Key(), Detail: fmt.Sprintf("NetworkPolicies let it connect to %d other workloads", len(reachable)), Evidence: evidence}},
			[]PathFix{{Key: "egress:" + wl.Key(), Action: fmt.Sprintf("Add an egress NetworkPolicy for %s that allows only what it needs", wl.Key())}})
	}
	return paths
}

func intersect(a, b []string) []string {
	set := map[string]bool{}
	for _, item := range b {
		set[item] = true
	}
	var shared []string
	for _, item := range a {
		if set[item] {
			shared = append(shared, item)
		}
	}
	return shared
}

func secretEvidence(names []string) []string {
	evidence := make([]string, len(names))
	for i, name := range names {
		evidence[i] = "Secret " + name
	}
	return evidence
}

// withRuntimeActivity marks paths whose entry workload misbehaved at runtime
// in the last 24 h: a step with the alerts, score ×1.5 (at most 100). A
// suspicious process in an exposed, exploitable workload is the strongest
// sign the path is being walked.
func withRuntimeActivity(paths []AttackPath, workload string, alerts []RuntimeAlert) []AttackPath {
	rules := map[string]int{}
	for _, a := range alerts {
		rules[a.Rule]++
	}
	var evidence []string
	for _, rule := range sortedKeysInt(rules) {
		evidence = append(evidence, fmt.Sprintf("%s ×%d", rule, rules[rule]))
	}
	step := PathStep{Kind: "runtime", Node: workload, Detail: "Kubescape saw unexpected behaviour in the last 24 h", Evidence: evidence}
	for i := range paths {
		steps := append([]PathStep{}, paths[i].Steps[:2]...)
		steps = append(steps, step)
		paths[i].Steps = append(steps, paths[i].Steps[2:]...)
		paths[i].Score = round1(paths[i].Score * 1.5)
		if paths[i].Score > 100 {
			paths[i].Score = 100
		}
		paths[i].Severity = pathSeverity(paths[i].Score)
		paths[i].Active = true
		paths[i].Fixes = append(paths[i].Fixes, PathFix{Key: "runtime:" + workload, Action: fmt.Sprintf("Investigate the runtime alerts of %s (Runtime view) before anything else", workload)})
	}
	return paths
}

func sortedKeysInt(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
