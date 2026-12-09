package api

import (
	"net/http"
	"sort"
	"strings"

	"trivy-ui/kubernetes"
)

// Fix first: per image, what an upgrade removes. Findings with a fixed
// version are grouped by package; an image's removable risk is the sum of
// the risk scores of its fixable findings that rank P1-P3 (each
// vulnerability and package once, with the highest score among the workloads
// running the image). P4 findings are listed but do not rank an image, so
// thousands of low-risk findings cannot outweigh one that matters. Accepted
// risks are left out unless accepted=show.

type PackageFix struct {
	Package   string   `json:"package"`
	Installed string   `json:"installed"`
	Fixed     []string `json:"fixed"`
	IDs       []string `json:"ids"`
	Critical  int      `json:"critical"`
	High      int      `json:"high"`
	Medium    int      `json:"medium"`
	Low       int      `json:"low"`
	Risk      float64  `json:"risk"`
	KEV       int      `json:"kev,omitempty"`
}

type FixPlan struct {
	Image           string          `json:"image"`
	Registry        string          `json:"registry,omitempty"`
	Repository      string          `json:"repository"`
	Tag             string          `json:"tag,omitempty"`
	Digest          string          `json:"digest,omitempty"`
	Workloads       []ImageWorkload `json:"workloads"`
	Critical        int             `json:"critical"`
	High            int             `json:"high"`
	FixableCritical int             `json:"fixable_critical"`
	FixableHigh     int             `json:"fixable_high"`
	FixableKEV      int             `json:"fixable_kev,omitempty"`
	FixableP1       int             `json:"fixable_p1"`
	FixableP2       int             `json:"fixable_p2"`
	FixableP3       int             `json:"fixable_p3"`
	RemovableRisk   float64         `json:"removable_risk"`
	TotalRisk       float64         `json:"total_risk"`
	TopPriority     string          `json:"top_priority,omitempty"`
	Packages        []PackageFix    `json:"packages"`
	Advice          TagAdvice       `json:"advice"`
	// What to do: "rebuild" (built locally), "update" (a newer tag exists),
	// "repull" (the tag was rebuilt), "repin" (pinned by digest and the tag
	// was rebuilt: move the digest), "upstream" (wait for a newer release).
	Action   string `json:"action"`
	Accepted int    `json:"accepted,omitempty"`
}

type fixFinding struct {
	severity  string
	fixed     string
	installed string
	pkg       string
	id        string
	risk      RiskResult
	kev       bool
}

var priorityRank = map[string]int{"P1": 0, "P2": 1, "P3": 2, "P4": 3, "": 4}

// GetFixFirst handles GET /api/v1/fixfirst.
func (h *Handler) GetFixFirst(w http.ResponseWriter, r *http.Request) {
	scope := h.parseViewScope(r)
	showAccepted := r.URL.Query().Get("accepted") == "show"
	accepted := GetAcceptedRisks()
	feeds := GetExploitFeeds()
	reports, workloads := h.vulnerabilityReports(scope)

	type imageState struct {
		plan     *FixPlan
		findings map[string]*fixFinding
		seen     map[string]bool
	}
	images := map[string]*imageState{}
	indexed := len(reports) == 0
	for i, report := range reports {
		findings, ok := reportFindings(report)
		if !ok {
			continue
		}
		indexed = true
		server, repository, tag, digest := reportArtifact(report)
		if repository == "" {
			continue
		}
		workload := workloads[i]
		exposureIndex, kubescape := clusterIndexes(h.clusterReg, report.Cluster)
		container := reportContainer(report)
		if digest == "" {
			digest = exposureIndex.RunningDigest(report.Namespace, workload.Name, container)
		}
		image, _ := reportImage(report)
		state := images[image]
		if state == nil {
			state = &imageState{
				plan:     &FixPlan{Image: image, Registry: server, Repository: repository, Tag: tag},
				findings: map[string]*fixFinding{},
				seen:     map[string]bool{},
			}
			images[image] = state
		}
		if state.plan.Digest == "" {
			state.plan.Digest = digest
		}
		if exposureIndex.PinnedByDigest(report.Namespace, workload.Name, container) {
			state.plan.Advice.Pinned = true
		}
		ref := ReportRef{Cluster: report.Cluster, Namespace: report.Namespace, Type: report.Type, Name: report.Name}
		workloadKey := report.Cluster + "/" + report.Namespace + "/" + workload.Kind + "/" + workload.Name
		if !state.seen[workloadKey] {
			state.seen[workloadKey] = true
			state.plan.Workloads = append(state.plan.Workloads, ImageWorkload{Cluster: report.Cluster, Namespace: report.Namespace, Kind: workload.Kind, Name: workload.Name, Report: ref})
		}
		exposure := exposureIndex.Of(report.Namespace, workload.Name)
		workloadScope := acceptanceScope(report.Namespace, workload.Name)
		for _, raw := range findings {
			finding, ok := raw.([]interface{})
			if !ok {
				continue
			}
			id := findingField(finding, kubernetes.FindingID)
			pkg := findingField(finding, kubernetes.FindingPackage)
			if !showAccepted && accepted.Match(id, workloadScope) != nil {
				state.plan.Accepted++
				continue
			}
			f := &fixFinding{
				id: id, pkg: pkg,
				severity:  findingField(finding, kubernetes.FindingSeverity),
				installed: findingField(finding, kubernetes.FindingInstalled),
				fixed:     findingField(finding, kubernetes.FindingFixed),
			}
			relevancy := kubescape.Relevancy(report.Namespace, workload.Name, container, digest, id)
			f.risk = findingRisk(id, f.severity, f.fixed != "", exposure, relevancy)
			_, f.kev, _ = feeds.KEV(id)
			findingKey := id + "\x00" + pkg + "\x00" + f.installed
			if previous := state.findings[findingKey]; previous == nil || f.risk.Score > previous.risk.Score {
				state.findings[findingKey] = f
			}
		}
	}

	plans := make([]FixPlan, 0, len(images))
	withoutFix, lowRiskOnly := 0, 0
	for _, state := range images {
		plan := state.plan
		pinned := plan.Advice.Pinned
		packages := map[string]*PackageFix{}
		hasFix := false
		for _, f := range state.findings {
			ranked := f.risk.Score >= priorityP3
			if ranked {
				plan.TotalRisk += f.risk.Score
			}
			switch f.severity {
			case "critical":
				plan.Critical++
			case "high":
				plan.High++
			}
			if f.fixed == "" {
				continue
			}
			hasFix = true
			if ranked {
				plan.RemovableRisk += f.risk.Score
			}
			switch f.risk.Priority {
			case "P1":
				plan.FixableP1++
			case "P2":
				plan.FixableP2++
			case "P3":
				plan.FixableP3++
			}
			if priorityRank[f.risk.Priority] < priorityRank[plan.TopPriority] {
				plan.TopPriority = f.risk.Priority
			}
			switch f.severity {
			case "critical":
				plan.FixableCritical++
			case "high":
				plan.FixableHigh++
			}
			if f.kev {
				plan.FixableKEV++
			}
			pkgKey := f.pkg + "\x00" + f.installed
			fix := packages[pkgKey]
			if fix == nil {
				fix = &PackageFix{Package: f.pkg, Installed: f.installed}
				packages[pkgKey] = fix
			}
			fix.IDs = append(fix.IDs, f.id)
			fix.Risk += f.risk.Score
			if f.kev {
				fix.KEV++
			}
			for _, version := range strings.Split(f.fixed, ",") {
				if version = strings.TrimSpace(version); version != "" && !containsString(fix.Fixed, version) {
					fix.Fixed = append(fix.Fixed, version)
				}
			}
			switch f.severity {
			case "critical":
				fix.Critical++
			case "high":
				fix.High++
			case "medium":
				fix.Medium++
			case "low":
				fix.Low++
			}
		}
		if plan.RemovableRisk == 0 {
			if hasFix {
				lowRiskOnly++
			} else {
				withoutFix++
			}
			continue
		}
		for _, fix := range packages {
			sort.Strings(fix.IDs)
			sort.Strings(fix.Fixed)
			fix.Risk = round1(fix.Risk)
			plan.Packages = append(plan.Packages, *fix)
		}
		sort.Slice(plan.Packages, func(i, j int) bool {
			if plan.Packages[i].Risk != plan.Packages[j].Risk {
				return plan.Packages[i].Risk > plan.Packages[j].Risk
			}
			return plan.Packages[i].Package < plan.Packages[j].Package
		})
		plan.RemovableRisk, plan.TotalRisk = round1(plan.RemovableRisk), round1(plan.TotalRisk)
		plan.Advice = registryAdvisor.Advice(plan.Registry, plan.Repository, plan.Tag, plan.Digest)
		plan.Advice.Pinned = pinned
		switch {
		case plan.Advice.Local:
			plan.Action = "rebuild"
		case plan.Advice.Newer != "":
			plan.Action = "update"
		case plan.Advice.Rebuilt && pinned:
			plan.Action = "repin"
		case plan.Advice.Rebuilt:
			plan.Action = "repull"
		default:
			plan.Action = "upstream"
		}
		plans = append(plans, *plan)
	}
	sort.Slice(plans, func(i, j int) bool {
		a, b := plans[i], plans[j]
		if a.FixableP1 != b.FixableP1 {
			return a.FixableP1 > b.FixableP1
		}
		if a.FixableP2 != b.FixableP2 {
			return a.FixableP2 > b.FixableP2
		}
		if a.RemovableRisk != b.RemovableRisk {
			return a.RemovableRisk > b.RemovableRisk
		}
		return a.Image < b.Image
	})
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: map[string]interface{}{
		"items": plans, "total": len(plans), "without_fix": withoutFix, "low_risk_only": lowRiskOnly, "indexed": indexed,
		"feeds": GetExploitFeeds().Status(),
	}})
}

// reportArtifact returns the registry, repository, tag and digest of a
// vulnerability report's image.
func reportArtifact(report Report) (server, repository, tag, digest string) {
	data := reportData(report)
	body, _ := data["report"].(map[string]interface{})
	artifact, _ := body["artifact"].(map[string]interface{})
	registry, _ := body["registry"].(map[string]interface{})
	repository, _ = artifact["repository"].(string)
	tag, _ = artifact["tag"].(string)
	if i := strings.LastIndex(tag, ":"); i >= 0 {
		tag = tag[i+1:]
	}
	digest, _ = artifact["digest"].(string)
	server, _ = registry["server"].(string)
	return server, repository, tag, digest
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func round1(value float64) float64 {
	return float64(int64(value*10+0.5)) / 10
}
