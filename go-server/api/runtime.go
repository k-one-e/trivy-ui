package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"trivy-ui/utils"
)

// Runtime alerts: what Kubescape's node-agent sees containers do that their
// learned behaviour does not explain (unexpected process, file access,
// network connection, crypto-miner, ...). The node-agent pushes them like
// to an Alertmanager; trivy-ui accepts them on a separate listener
// (ALERT_RECEIVER_ADDR, e.g. ":9093") that is not behind the Ingress, so
// only the cluster network (restricted by a NetworkPolicy) can post.
//
// Alerts are kept for 30 days (at most 5000) in DATA_PATH/runtime-alerts.json,
// shown in the Runtime view and raise attack paths through workloads that
// misbehave. High and critical alerts can go to Telegram
// (TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID), once per workload and rule per 6 h.

const (
	runtimeAlertMax    = 5000
	runtimeAlertMaxAge = 30 * 24 * time.Hour
	telegramCooldown   = 6 * time.Hour
)

type RuntimeAlert struct {
	ID          string            `json:"id"`
	ReceivedAt  time.Time         `json:"received_at"`
	StartsAt    time.Time         `json:"starts_at"`
	Rule        string            `json:"rule"`
	RuleID      string            `json:"rule_id,omitempty"`
	Severity    string            `json:"severity"`
	Namespace   string            `json:"namespace,omitempty"`
	Workload    string            `json:"workload,omitempty"`
	Kind        string            `json:"kind,omitempty"`
	Pod         string            `json:"pod,omitempty"`
	Container   string            `json:"container,omitempty"`
	Process     string            `json:"process,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	Description string            `json:"description,omitempty"`
	Fix         string            `json:"fix,omitempty"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type RuntimeAlertStore struct {
	mu       sync.RWMutex
	alerts   []RuntimeAlert
	notified map[string]time.Time
	dirty    bool
	loaded   bool
	now      func() time.Time
}

var runtimeAlerts = &RuntimeAlertStore{notified: map[string]time.Time{}, now: time.Now}

func GetRuntimeAlerts() *RuntimeAlertStore { return runtimeAlerts }

func runtimeAlertsPath() string { return feedPath("runtime-alerts.json") }

func (s *RuntimeAlertStore) load() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded {
		return
	}
	s.loaded = true
	if data, err := os.ReadFile(runtimeAlertsPath()); err == nil {
		_ = json.Unmarshal(data, &s.alerts)
	}
}

// first returns the first non-empty label among keys (node-agent versions
// name them differently).
func first(labels map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(labels[key]); value != "" {
			return value
		}
	}
	return ""
}

func normalizeSeverity(raw string) string {
	// Kubescape rules rate 1-10 (e.g. unexpected sensitive file access 5,
	// crypto miner 10).
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "10", "9":
		return "critical"
	case "high", "8", "7":
		return "high"
	case "medium", "warning", "6", "5", "4":
		return "medium"
	case "low", "info", "3", "2", "1", "0":
		return "low"
	}
	return "unknown"
}

type alertmanagerAlert struct {
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	StartsAt     time.Time         `json:"startsAt"`
	GeneratorURL string            `json:"generatorURL"`
}

func alertFromAlertmanager(in alertmanagerAlert, received time.Time) RuntimeAlert {
	l := in.Labels
	if l == nil {
		l = map[string]string{}
	}
	a := RuntimeAlert{
		ReceivedAt:  received,
		StartsAt:    in.StartsAt,
		Rule:        first(l, "rule_name", "alertname", "alert_name"),
		RuleID:      first(l, "rule_id", "ruleID"),
		Severity:    normalizeSeverity(first(l, "severity", "priority")),
		Namespace:   first(l, "namespace_name", "namespace", "workload_namespace"),
		Workload:    first(l, "workload_name", "workload"),
		Kind:        first(l, "workload_kind", "kind"),
		Pod:         first(l, "pod_name", "pod", "podName"),
		Container:   first(l, "container_name", "container", "containerName"),
		Process:     first(l, "comm", "process_name", "processName"),
		Summary:     first(in.Annotations, "summary", "title"),
		Description: first(in.Annotations, "description", "message"),
		Fix:         first(in.Annotations, "fix_suggestions", "fixSuggestions"),
		Labels:      l,
		Annotations: in.Annotations,
	}
	if a.StartsAt.IsZero() {
		a.StartsAt = received
	}
	if a.Workload == "" && a.Pod != "" {
		a.Workload = stripPodSuffix(a.Pod)
	}
	a.ID = fmt.Sprintf("%d-%s-%s-%s", a.StartsAt.UnixNano(), a.Namespace, a.Workload, a.RuleID+a.Rule)
	return a
}

// stripPodSuffix turns "web-7d9f6b5c4-x2x4z" into "web".
func stripPodSuffix(pod string) string {
	parts := strings.Split(pod, "-")
	if len(parts) >= 3 {
		return strings.Join(parts[:len(parts)-2], "-")
	}
	return pod
}

func (s *RuntimeAlertStore) Add(batch []RuntimeAlert) {
	s.load()
	s.mu.Lock()
	cutoff := s.now().Add(-runtimeAlertMaxAge)
	kept := s.alerts[:0]
	for _, a := range s.alerts {
		if a.ReceivedAt.After(cutoff) {
			kept = append(kept, a)
		}
	}
	s.alerts = append(kept, batch...)
	if len(s.alerts) > runtimeAlertMax {
		s.alerts = append([]RuntimeAlert(nil), s.alerts[len(s.alerts)-runtimeAlertMax:]...)
	}
	s.dirty = true
	s.mu.Unlock()
	s.notify(batch)
}

// persistLoop writes the alerts to disk at most every 30 s.
func (s *RuntimeAlertStore) persistLoop() {
	for range time.Tick(30 * time.Second) {
		s.mu.Lock()
		if !s.dirty {
			s.mu.Unlock()
			continue
		}
		data, err := json.Marshal(s.alerts)
		s.dirty = false
		s.mu.Unlock()
		if err == nil {
			if err := writePrivateAtomic(runtimeAlertsPath(), data); err != nil {
				utils.LogWarning("Failed to save runtime alerts", map[string]interface{}{"error": err.Error()})
			}
		}
	}
}

// Recent returns alerts received since the given time, newest first.
func (s *RuntimeAlertStore) Recent(since time.Time) []RuntimeAlert {
	s.load()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []RuntimeAlert
	for i := len(s.alerts) - 1; i >= 0; i-- {
		if s.alerts[i].ReceivedAt.After(since) {
			result = append(result, s.alerts[i])
		}
	}
	return result
}

var telegramClient = &http.Client{Timeout: 15 * time.Second}

func (s *RuntimeAlertStore) notify(batch []RuntimeAlert) {
	token, chat := os.Getenv("TELEGRAM_BOT_TOKEN"), os.Getenv("TELEGRAM_CHAT_ID")
	if token == "" || chat == "" {
		return
	}
	for _, a := range batch {
		if a.Severity != "critical" && a.Severity != "high" {
			continue
		}
		key := a.Namespace + "/" + a.Workload + "/" + a.RuleID + a.Rule
		s.mu.Lock()
		last := s.notified[key]
		recent := s.now().Sub(last) < telegramCooldown
		if !recent {
			s.notified[key] = s.now()
		}
		s.mu.Unlock()
		if recent {
			continue
		}
		text := fmt.Sprintf("🚨 Runtime %s: %s\n%s/%s", strings.ToUpper(a.Severity), a.Rule, a.Namespace, a.Workload)
		if a.Container != "" {
			text += " (" + a.Container + ")"
		}
		if a.Process != "" {
			text += "\nprocess: " + a.Process
		}
		if a.Description != "" {
			text += "\n" + a.Description
		}
		go func(text string) {
			form := url.Values{"chat_id": {chat}, "text": {text}, "disable_web_page_preview": {"true"}}
			resp, err := telegramClient.PostForm("https://api.telegram.org/bot"+token+"/sendMessage", form)
			if err != nil {
				utils.LogWarning("Telegram notification failed", map[string]interface{}{"error": err.Error()})
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				utils.LogWarning("Telegram notification failed", map[string]interface{}{"status": resp.StatusCode})
			}
		}(text)
	}
}

// StartRuntimeAlertReceiver serves the Alertmanager receive API on addr
// (ALERT_RECEIVER_ADDR). Without it, runtime alerts are off.
func StartRuntimeAlertReceiver() {
	addr := os.Getenv("ALERT_RECEIVER_ADDR")
	if addr == "" {
		return
	}
	go runtimeAlerts.persistLoop()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/alerts", receiveRuntimeAlerts)
	mux.HandleFunc("/api/v1/alerts", receiveRuntimeAlerts)
	mux.HandleFunc("/-/healthy", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/-/ready", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		utils.LogInfo("Runtime alert receiver listening", map[string]interface{}{"addr": addr})
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			utils.LogError("Runtime alert receiver stopped", map[string]interface{}{"error": err.Error()})
		}
	}()
}

type RuntimeGroup struct {
	Namespace string         `json:"namespace"`
	Workload  string         `json:"workload"`
	Rule      string         `json:"rule"`
	RuleID    string         `json:"rule_id,omitempty"`
	Severity  string         `json:"severity"`
	Count     int            `json:"count"`
	First     time.Time      `json:"first"`
	Last      time.Time      `json:"last"`
	Latest    RuntimeAlert   `json:"latest"`
	Processes []string       `json:"processes,omitempty"`
	Samples   []RuntimeAlert `json:"samples"`
}

var runtimeSeverityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}

// GetRuntimeAlerts handles GET /api/v1/runtime/alerts: alerts of the last
// `days` (default 7) grouped by workload and rule.
func (h *Handler) GetRuntimeAlerts(w http.ResponseWriter, r *http.Request) {
	scope := h.parseViewScope(r)
	days := 7
	if raw := r.URL.Query().Get("days"); raw != "" {
		fmt.Sscanf(raw, "%d", &days)
	}
	if days < 1 || days > 30 {
		days = 7
	}
	groups := map[string]*RuntimeGroup{}
	total := 0
	for _, a := range runtimeAlerts.Recent(time.Now().Add(-time.Duration(days) * 24 * time.Hour)) {
		if scope.namespaces != nil && !scope.namespaces[a.Namespace] {
			continue
		}
		cluster := scope.cluster
		if cluster == "" {
			cluster = "nuc"
		}
		if !scope.access.CanRead(cluster, a.Namespace) {
			continue
		}
		total++
		key := a.Namespace + "/" + a.Workload + "/" + a.RuleID + a.Rule
		g := groups[key]
		if g == nil {
			g = &RuntimeGroup{Namespace: a.Namespace, Workload: a.Workload, Rule: a.Rule, RuleID: a.RuleID, Severity: a.Severity, First: a.ReceivedAt, Last: a.ReceivedAt, Latest: a}
			groups[key] = g
		}
		g.Count++
		if a.ReceivedAt.Before(g.First) {
			g.First = a.ReceivedAt
		}
		if runtimeSeverityRank[a.Severity] < runtimeSeverityRank[g.Severity] {
			g.Severity = a.Severity
		}
		if a.Process != "" && !containsString(g.Processes, a.Process) && len(g.Processes) < 10 {
			g.Processes = append(g.Processes, a.Process)
		}
		if len(g.Samples) < 5 {
			g.Samples = append(g.Samples, a)
		}
	}
	items := make([]RuntimeGroup, 0, len(groups))
	for _, g := range groups {
		items = append(items, *g)
	}
	sort.Slice(items, func(i, j int) bool {
		if runtimeSeverityRank[items[i].Severity] != runtimeSeverityRank[items[j].Severity] {
			return runtimeSeverityRank[items[i].Severity] < runtimeSeverityRank[items[j].Severity]
		}
		return items[i].Last.After(items[j].Last)
	})
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: map[string]interface{}{
		"enabled": os.Getenv("ALERT_RECEIVER_ADDR") != "", "days": days, "total": total, "items": items,
	}})
}

// runtimeActivity returns medium-or-worse alerts per "namespace/workload" in
// the last 24 h, for attack paths.
func runtimeActivity() map[string][]RuntimeAlert {
	result := map[string][]RuntimeAlert{}
	for _, a := range runtimeAlerts.Recent(time.Now().Add(-24 * time.Hour)) {
		if a.Severity == "critical" || a.Severity == "high" || a.Severity == "medium" {
			key := a.Namespace + "/" + a.Workload
			result[key] = append(result[key], a)
		}
	}
	return result
}

// receiveRuntimeAlerts accepts the Alertmanager v2 receive API (a JSON array
// of alerts; v1 wraps them in {"alerts": [...]}).
func receiveRuntimeAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var payload []alertmanagerAlert
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err == nil {
		err = json.Unmarshal(body, &payload)
	}
	if err != nil {
		// Alertmanager v1 wraps alerts in {"alerts": [...]}.
		var wrapped struct {
			Alerts []alertmanagerAlert `json:"alerts"`
		}
		if json.Unmarshal(body, &wrapped) != nil {
			http.Error(w, "invalid alerts", http.StatusBadRequest)
			return
		}
		payload = wrapped.Alerts
	}
	now := time.Now()
	batch := make([]RuntimeAlert, 0, len(payload))
	for _, in := range payload {
		batch = append(batch, alertFromAlertmanager(in, now))
	}
	runtimeAlerts.Add(batch)
	utils.LogInfo("runtime_alerts_received", map[string]interface{}{"count": len(batch), "src_ip": r.RemoteAddr})
	w.WriteHeader(http.StatusOK)
}
