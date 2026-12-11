package api

import (
	"testing"
	"time"
)

func TestEvaluateBackups(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ts := func(ago time.Duration) *int64 { v := now.Add(-ago).Unix(); return &v }
	levels := func(s *BackupStatusFile) map[string]int {
		out := map[string]int{}
		for _, c := range evaluateBackups(s, now) {
			out[c.Level]++
		}
		return out
	}

	healthy := &BackupStatusFile{LastSuccess: ts(6 * time.Hour), Mega: "ok",
		Photos:      BackupRepo{Snapshots: 3},
		RestoreTest: &BackupRestoreTest{At: now.Add(-48 * time.Hour).Unix(), OK: true}}
	if got := levels(healthy); got["critical"] != 0 || got["warning"] != 0 {
		t.Fatalf("healthy status reported problems: %v", got)
	}

	stale := *healthy
	stale.LastSuccess = ts(3 * 24 * time.Hour)
	stale.Mega = "failed"
	stale.Errors = []string{"copy to MEGA"}
	if got := levels(&stale); got["critical"] != 3 {
		t.Fatalf("stale backup + MEGA failure + error: want 3 critical, got %v", got)
	}

	first := &BackupStatusFile{LastSuccess: ts(time.Hour), Mega: "not-configured", Photos: BackupRepo{State: "partial"}}
	if got := levels(first); got["critical"] != 0 || got["warning"] != 3 {
		t.Fatalf("first run: want 3 warnings (photos in progress, no MEGA, no restore test), got %v", got)
	}

	if got := levels(&BackupStatusFile{}); got["critical"] != 1 {
		t.Fatalf("empty status must be critical (never succeeded), got %v", got)
	}
}
