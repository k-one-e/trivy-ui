package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRuntimeAlertsAreReceivedAndRaiseAttackPaths(t *testing.T) {
	t.Setenv("DATA_PATH", t.TempDir())
	store := &RuntimeAlertStore{notified: map[string]time.Time{}, now: time.Now, loaded: true}
	previous := runtimeAlerts
	runtimeAlerts = store
	defer func() { runtimeAlerts = previous }()

	body := `[{"labels":{"alertname":"KubescapeRuleViolated","rule_name":"Unexpected process launched","rule_id":"R0001","severity":"7",
		"namespace_name":"default","pod_name":"immich-675766ffff-j4pbc","container_name":"server","comm":"sh"},
		"annotations":{"description":"Unexpected process sh"},"startsAt":"2026-12-09T12:00:00Z"}]`
	recorder := httptest.NewRecorder()
	receiveRuntimeAlerts(recorder, httptest.NewRequest(http.MethodPost, "/api/v2/alerts", bytes.NewBufferString(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status %d", recorder.Code)
	}

	alerts := store.Recent(time.Now().Add(-time.Hour))
	if len(alerts) != 1 {
		t.Fatalf("alerts = %d", len(alerts))
	}
	a := alerts[0]
	if a.Workload != "immich" || a.Severity != "high" || a.Rule != "Unexpected process launched" || a.Process != "sh" {
		t.Errorf("alert = %+v", a)
	}

	paths := withRuntimeActivity([]AttackPath{{Score: 21, Steps: []PathStep{{Kind: "entry"}, {Kind: "exploit"}, {Kind: "data"}}}}, "default/immich", runtimeActivity()["default/immich"])
	if !paths[0].Active || paths[0].Score != 31.5 || paths[0].Steps[2].Kind != "runtime" || paths[0].Severity != "high" {
		t.Errorf("path = %+v", paths[0])
	}
}
