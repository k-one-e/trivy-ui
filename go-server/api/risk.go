package api

import (
	"fmt"
	"math"
	"strings"

	"trivy-ui/kubernetes"
)

// Risk score, after Triasca's risk-v3 model, reduced to the inputs trivy-ui
// has:
//
//	score = base(severity) × exploit × exposure × fixable × runtime
//
// base     critical 9.5, high 8.0, medium 5.5, low 2.0, unknown 5.5
// exploit  in KEV ×3.0, else EPSS ≥ 0.5 ×2.0, EPSS ≥ 0.1 ×1.4, else ×1
// exposure open Ingress ×2.0, node port/host network ×1.5, Ingress behind
//          SSO ×1.2, LAN/VPN-only Ingress ×1.1, ClusterIP ×1, no Service ×0.7,
//          unknown ×1
// fixable  a fixed version exists ×1.2
// runtime  Kubescape saw the package not loaded ×0.5, else ×1
//
// Priority: P1 ≥ 40, P2 ≥ 14, P3 ≥ 7, else P4. KEV floor: a KEV-listed
// finding with a fix in a reachable workload (any Service, node port or
// Ingress) is at least P2. Every factor is returned with its reason, so the
// UI can show why a finding ranks where it does.

const (
	priorityP1 = 40.0
	priorityP2 = 14.0
	priorityP3 = 7.0
)

var riskBase = map[string]float64{"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.0, "unknown": 5.5}

var exposureMultiplier = map[string]float64{
	kubernetes.ExposureInternet:      2.0,
	kubernetes.ExposureNode:          1.5,
	kubernetes.ExposureInternetGated: 1.2,
	kubernetes.ExposureLAN:           1.1,
	kubernetes.ExposureCluster:       1.0,
	kubernetes.ExposureNone:          0.7,
	kubernetes.ExposureUnknown:       1.0,
}

type RiskInput struct {
	Severity  string
	Fixable   bool
	KEV       bool
	KEVKnown  bool
	KEVSince  string
	EPSS      float64
	EPSSKnown bool
	Exposure  string
	Relevancy string
}

type RiskFactor struct {
	Factor     string  `json:"factor"`
	Multiplier float64 `json:"multiplier"`
	Reason     string  `json:"reason"`
}

type RiskResult struct {
	Score    float64      `json:"score"`
	Priority string       `json:"priority"`
	Factors  []RiskFactor `json:"factors"`
}

func ScoreRisk(in RiskInput) RiskResult {
	severity := strings.ToLower(in.Severity)
	base, ok := riskBase[severity]
	if !ok {
		severity, base = "unknown", riskBase["unknown"]
	}
	factors := []RiskFactor{{Factor: "base", Multiplier: base, Reason: fmt.Sprintf("%s severity", severity)}}
	score := base

	exploit := RiskFactor{Factor: "exploit", Multiplier: 1}
	switch {
	case in.KEV:
		exploit.Multiplier = 3.0
		exploit.Reason = "known exploited (CISA KEV)"
		if in.KEVSince != "" {
			exploit.Reason += " since " + in.KEVSince
		}
	case in.EPSSKnown && in.EPSS >= 0.5:
		exploit.Multiplier = 2.0
		exploit.Reason = fmt.Sprintf("high exploit probability (EPSS %.0f%%)", in.EPSS*100)
	case in.EPSSKnown && in.EPSS >= 0.1:
		exploit.Multiplier = 1.4
		exploit.Reason = fmt.Sprintf("elevated exploit probability (EPSS %.0f%%)", in.EPSS*100)
	case in.EPSSKnown:
		exploit.Reason = fmt.Sprintf("low exploit probability (EPSS %.1f%%)", in.EPSS*100)
	case in.KEVKnown:
		exploit.Reason = "not in KEV, no EPSS score"
	default:
		exploit.Reason = "exploit data not loaded"
	}
	factors = append(factors, exploit)
	score *= exploit.Multiplier

	exposure := RiskFactor{Factor: "exposure", Multiplier: exposureMultiplier[in.Exposure]}
	switch in.Exposure {
	case kubernetes.ExposureInternet:
		exposure.Reason = "reachable from the internet without authentication in front"
	case kubernetes.ExposureInternetGated:
		exposure.Reason = "reachable from the internet behind SSO (authentication middleware)"
	case kubernetes.ExposureNode:
		exposure.Reason = "reachable on the node (NodePort, LoadBalancer, host network or host port)"
	case kubernetes.ExposureLAN:
		exposure.Reason = "reachable from the LAN/VPN only (IP allow-list)"
	case kubernetes.ExposureCluster:
		exposure.Reason = "reachable inside the cluster only"
	case kubernetes.ExposureNone:
		exposure.Reason = "no Service selects it"
	default:
		exposure.Reason = "exposure unknown"
	}
	factors = append(factors, exposure)
	score *= exposure.Multiplier

	fixable := RiskFactor{Factor: "fixable", Multiplier: 1, Reason: "no fixed version yet"}
	if in.Fixable {
		fixable.Multiplier, fixable.Reason = 1.2, "a fixed version exists"
	}
	factors = append(factors, fixable)
	score *= fixable.Multiplier

	runtime := RiskFactor{Factor: "runtime", Multiplier: 1, Reason: "no runtime profile"}
	switch in.Relevancy {
	case kubernetes.RelevancyLoaded:
		runtime.Reason = "package loaded at runtime (Kubescape)"
	case kubernetes.RelevancyNotLoaded:
		runtime.Multiplier, runtime.Reason = 0.5, "package not loaded at runtime (Kubescape)"
	}
	factors = append(factors, runtime)
	score *= runtime.Multiplier

	score = math.Round(score*10) / 10
	priority := riskPriority(score)
	reachable := in.Exposure == kubernetes.ExposureInternet || in.Exposure == kubernetes.ExposureInternetGated || in.Exposure == kubernetes.ExposureLAN ||
		in.Exposure == kubernetes.ExposureNode || in.Exposure == kubernetes.ExposureCluster
	if in.KEV && in.Fixable && reachable && score < priorityP2 {
		factors = append(factors, RiskFactor{Factor: "floor", Multiplier: 1, Reason: fmt.Sprintf("raised from %s: known exploited, fixable and reachable", priority)})
		score, priority = priorityP2, "P2"
	}
	return RiskResult{Score: score, Priority: priority, Factors: factors}
}

func riskPriority(score float64) string {
	switch {
	case score >= priorityP1:
		return "P1"
	case score >= priorityP2:
		return "P2"
	case score >= priorityP3:
		return "P3"
	}
	return "P4"
}
