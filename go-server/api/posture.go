package api

import (
	"net/http"
	"sort"
	"strings"

	"trivy-ui/kubernetes"
)

// Posture: Kubescape's failed controls, grouped by control, with the objects
// that fail each one. Kubescape scans every object kind (Deployments, but
// also RBAC bindings, Secrets, Services, ...), not only workloads. Accepted
// risks apply with the control ID and "namespace/name" ("/name" for
// cluster-scoped objects).

type PostureFinding struct {
	Cluster    string                   `json:"cluster"`
	Kind       string                   `json:"kind"`
	Namespace  string                   `json:"namespace"`
	Name       string                   `json:"name"`
	ReportedAt string                   `json:"reported_at,omitempty"`
	Paths      []kubernetes.PosturePath `json:"paths,omitempty"`
	Accepted   *Acceptance              `json:"accepted,omitempty"`
}

type PostureControlEntry struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Severity    string           `json:"severity"`
	ScoreFactor float64          `json:"score_factor"`
	Objects     []PostureFinding `json:"objects"`
	Accepted    int              `json:"accepted,omitempty"`
}

var postureSeverityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// GetPosture handles GET /api/v1/posture.
func (h *Handler) GetPosture(w http.ResponseWriter, r *http.Request) {
	scope := h.parseViewScope(r)
	query := r.URL.Query()
	severities := parseList(query.Get("severity"))
	search := strings.ToLower(strings.TrimSpace(query.Get("search")))
	showAccepted := query.Get("accepted") == "show"
	accepted := GetAcceptedRisks()

	available := false
	controls := map[string]*PostureControlEntry{}
	var clusters []string
	if h.clusterReg != nil {
		for name := range h.clusterReg.All() {
			clusters = append(clusters, name)
		}
	}
	sort.Strings(clusters)
	for _, cluster := range clusters {
		if scope.cluster != "" && cluster != scope.cluster {
			continue
		}
		_, kubescape := clusterIndexes(h.clusterReg, cluster)
		objects, ok := kubescape.Posture()
		if !ok {
			continue
		}
		available = true
		for _, object := range objects {
			if scope.namespaces != nil && !scope.namespaces[object.Namespace] {
				continue
			}
			if !scope.access.CanRead(cluster, object.Namespace) {
				continue
			}
			for _, control := range object.Controls {
				if len(severities) > 0 && !severities[control.Severity] {
					continue
				}
				entry := controls[control.ID]
				if entry == nil {
					entry = &PostureControlEntry{ID: control.ID, Name: control.Name, Severity: control.Severity, ScoreFactor: control.ScoreFactor, Objects: []PostureFinding{}}
					controls[control.ID] = entry
				}
				finding := PostureFinding{
					Cluster: cluster, Kind: object.Kind, Namespace: object.Namespace, Name: object.Name,
					ReportedAt: object.ReportedAt, Paths: control.Paths,
					Accepted: accepted.Match(control.ID, acceptanceScope(object.Namespace, object.Name)),
				}
				if finding.Accepted != nil && !showAccepted {
					entry.Accepted++
					continue
				}
				if search != "" && !postureMatches(entry, finding, search) {
					continue
				}
				entry.Objects = append(entry.Objects, finding)
			}
		}
	}

	items := make([]PostureControlEntry, 0, len(controls))
	for _, entry := range controls {
		if len(entry.Objects) == 0 {
			continue
		}
		sort.Slice(entry.Objects, func(i, j int) bool {
			a, b := entry.Objects[i], entry.Objects[j]
			return a.Cluster+"/"+a.Namespace+"/"+a.Kind+"/"+a.Name < b.Cluster+"/"+b.Namespace+"/"+b.Kind+"/"+b.Name
		})
		items = append(items, *entry)
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if postureSeverityRank[a.Severity] != postureSeverityRank[b.Severity] {
			return postureSeverityRank[a.Severity] < postureSeverityRank[b.Severity]
		}
		if a.ScoreFactor != b.ScoreFactor {
			return a.ScoreFactor > b.ScoreFactor
		}
		if len(a.Objects) != len(b.Objects) {
			return len(a.Objects) > len(b.Objects)
		}
		return a.ID < b.ID
	})
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: map[string]interface{}{
		"available": available, "total": len(items), "items": items,
	}})
}

func postureMatches(control *PostureControlEntry, finding PostureFinding, search string) bool {
	for _, text := range []string{control.ID, control.Name, finding.Kind, finding.Namespace, finding.Name} {
		if strings.Contains(strings.ToLower(text), search) {
			return true
		}
	}
	return false
}
