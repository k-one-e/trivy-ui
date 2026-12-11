package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"trivy-ui/auth"
)

// Backups: the status the host backup job (restic) publishes as the ConfigMap
// backup-status, mounted at BACKUP_STATUS_FILE. Read-only; the backups belong
// to the node of BACKUP_CLUSTER, so only users who may read that cluster's
// cluster-scoped data (admins) see them.

type BackupSnapshot struct {
	ID           string `json:"id"`
	Time         int64  `json:"time"`
	DataAdded    *int64 `json:"data_added,omitempty"`
	FilesNew     *int64 `json:"files_new,omitempty"`
	FilesChanged *int64 `json:"files_changed,omitempty"`
	TotalBytes   *int64 `json:"total_bytes,omitempty"`
	Seconds      *int64 `json:"seconds,omitempty"`
}

type BackupRepo struct {
	Repo      string           `json:"repo"`
	Snapshots int              `json:"snapshots"`
	Bytes     int64            `json:"bytes"`
	Latest    *int64           `json:"latest"`
	State     string           `json:"state,omitempty"`
	History   []BackupSnapshot `json:"history"`
}

type BackupRestoreTest struct {
	At   int64  `json:"at"`
	From string `json:"from"`
	OK   bool   `json:"ok"`
}

type BackupStatusFile struct {
	LastRun     *int64             `json:"last_run"`
	LastSuccess *int64             `json:"last_success"`
	Errors      []string           `json:"errors"`
	Apps        BackupRepo         `json:"apps"`
	Photos      BackupRepo         `json:"photos"`
	Mega        string             `json:"mega"`
	MegaRepo    BackupRepo         `json:"mega_repo"`
	RestoreTest *BackupRestoreTest `json:"restore_test"`
	Schedule    string             `json:"schedule"`
}

type BackupCheck struct {
	Level   string `json:"level"` // ok, warning, critical
	Message string `json:"message"`
}

type BackupsResponse struct {
	Enabled bool              `json:"enabled"`
	Status  *BackupStatusFile `json:"status,omitempty"`
	Checks  []BackupCheck     `json:"checks"`
	Healthy bool              `json:"healthy"`
	// BrowseURL links to a UI that can browse and restore snapshots (Backrest).
	BrowseURL string `json:"browse_url,omitempty"`
}

func backupCluster() string {
	if c := os.Getenv("BACKUP_CLUSTER"); c != "" {
		return c
	}
	return "nuc"
}

func loadBackupStatus(path string) (*BackupStatusFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var status BackupStatusFile
	if err := json.Unmarshal(data, &status); err != nil {
		return nil, err
	}
	return &status, nil
}

// evaluateBackups mirrors the security digest's checks.
func evaluateBackups(s *BackupStatusFile, now time.Time) []BackupCheck {
	ageDays := func(ts *int64) float64 {
		if ts == nil || *ts == 0 {
			return 1e9
		}
		return now.Sub(time.Unix(*ts, 0)).Hours() / 24
	}
	checks := []BackupCheck{}
	add := func(level, format string, args ...interface{}) {
		checks = append(checks, BackupCheck{Level: level, Message: fmt.Sprintf(format, args...)})
	}
	if age := ageDays(s.LastSuccess); age > 2 {
		add("critical", "No successful backup for more than 2 days")
	} else {
		add("ok", "Last successful backup %s ago", humanAge(age))
	}
	for _, e := range s.Errors {
		add("critical", "Last run: %s", e)
	}
	switch {
	case s.Photos.Snapshots == 0 && s.Photos.State == "partial":
		add("warning", "Photos: first full backup still in progress (continues each night)")
	case s.Photos.Snapshots == 0:
		add("warning", "Photos: no snapshot yet")
	case s.Photos.State == "partial":
		add("warning", "Photos: last run hit its time window, continues next night")
	}
	switch s.Mega {
	case "ok":
		add("ok", "Off-site copy on MEGA up to date")
	case "failed":
		add("critical", "Off-site copy to MEGA failed")
	default:
		add("warning", "No off-site copy: run sudo restic-backup.sh setup-mega on the NUC")
	}
	if s.RestoreTest == nil {
		add("warning", "No restore test yet (runs Sundays and on the first run)")
	} else if !s.RestoreTest.OK {
		add("critical", "Last restore test failed")
	} else if ageDays(&s.RestoreTest.At) > 9 {
		add("warning", "Last successful restore test is older than 9 days")
	} else {
		add("ok", "Restore test passed %s ago", humanAge(ageDays(&s.RestoreTest.At)))
	}
	return checks
}

func humanAge(days float64) string {
	switch {
	case days < 1.0/24:
		return fmt.Sprintf("%.0f min", days*24*60)
	case days < 2:
		return fmt.Sprintf("%.0f h", days*24)
	default:
		return fmt.Sprintf("%.0f days", days)
	}
}

func (h *Handler) GetBackups(w http.ResponseWriter, r *http.Request) {
	if !requestAuth(r).Access.CanRead(backupCluster(), auth.ClusterScopedNamespace) {
		writeError(w, r, http.StatusForbidden, ErrAccessDenied, "Backups are visible to cluster administrators only")
		return
	}
	resp := BackupsResponse{Checks: []BackupCheck{}, BrowseURL: os.Getenv("BACKUP_BROWSE_URL")}
	if path := os.Getenv("BACKUP_STATUS_FILE"); path != "" {
		if status, err := loadBackupStatus(path); err == nil {
			resp.Enabled = true
			resp.Status = status
			resp.Checks = evaluateBackups(status, time.Now())
			resp.Healthy = true
			for _, c := range resp.Checks {
				if c.Level == "critical" {
					resp.Healthy = false
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: resp})
}
