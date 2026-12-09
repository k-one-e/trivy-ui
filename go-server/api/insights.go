package api

import (
	"net/http"
	"strings"

	"trivy-ui/kubernetes"
)

// clusterIndexes returns a cluster's exposure and Kubescape indexes (nil
// when the cluster or the index is not there).
func clusterIndexes(registry *ClusterRegistry, cluster string) (*kubernetes.ExposureIndex, *kubernetes.KubescapeIndex) {
	if registry == nil {
		return nil, nil
	}
	client := registry.Get(cluster)
	if client == nil || client.Client == nil {
		return nil, nil
	}
	return client.Client.Exposure(), client.Client.Kubescape()
}

// findingRisk scores one finding in one workload.
func findingRisk(id, severity string, fixable bool, exposure, relevancy string) RiskResult {
	feeds := GetExploitFeeds()
	entry, listed, kevKnown := feeds.KEV(id)
	epss, epssKnown := feeds.EPSS(id)
	return ScoreRisk(RiskInput{
		Severity: severity, Fixable: fixable,
		KEV: listed, KEVKnown: kevKnown, KEVSince: entry.DateAdded,
		EPSS: epss, EPSSKnown: epssKnown,
		Exposure: exposure, Relevancy: relevancy,
	})
}

// reportContainer is the container a vulnerability report was made for.
func reportContainer(report Report) string {
	return reportLabels(report)["trivy-operator.container.name"]
}

func parseList(raw string) map[string]bool {
	set := map[string]bool{}
	for _, value := range strings.Split(raw, ",") {
		if value = strings.ToLower(strings.TrimSpace(value)); value != "" {
			set[value] = true
		}
	}
	return set
}

type InsightsStatus struct {
	Feeds         FeedStatus     `json:"feeds"`
	AcceptedRules []AcceptedRule `json:"accepted_rules"`
	Kubescape     bool           `json:"kubescape"`
	Exposure      bool           `json:"exposure"`
}

// GetInsightsStatus handles GET /api/v1/insights/status: which inputs of the
// risk score are available.
func (h *Handler) GetInsightsStatus(w http.ResponseWriter, r *http.Request) {
	status := InsightsStatus{Feeds: GetExploitFeeds().Status(), AcceptedRules: GetAcceptedRisks().Rules()}
	if status.AcceptedRules == nil {
		status.AcceptedRules = []AcceptedRule{}
	}
	if h.clusterReg != nil {
		for name := range h.clusterReg.All() {
			exposure, kubescape := clusterIndexes(h.clusterReg, name)
			if _, ok := kubescape.Posture(); ok {
				status.Kubescape = true
			}
			if exposure.Ready() {
				status.Exposure = true
			}
		}
	}
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: status})
}
