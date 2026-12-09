package api

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"trivy-ui/config"
	"trivy-ui/utils"
)

// Exploit intelligence for the risk score:
//
//   - KEV: CISA's catalogue of vulnerabilities known to be exploited;
//   - EPSS: FIRST's probability that a vulnerability is exploited in the
//     next 30 days.
//
// Both are downloaded once a day into DATA_PATH and read from there after a
// restart. FEEDS=off turns this off (no outbound requests); KEV_URL and
// EPSS_URL point to mirrors.

const (
	defaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	defaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	feedRefresh    = 24 * time.Hour
	feedMaxBytes   = 64 << 20
)

type KEVEntry struct {
	DateAdded     string `json:"dateAdded"`
	Ransomware    string `json:"knownRansomwareCampaignUse"`
	RequiredByDue string `json:"dueDate"`
}

type ExploitFeeds struct {
	mu          sync.RWMutex
	kev         map[string]KEVEntry
	epss        map[string]float32
	kevLoaded   time.Time
	epssLoaded  time.Time
	kevVersion  string
	epssVersion string
}

var exploitFeeds = &ExploitFeeds{}

func GetExploitFeeds() *ExploitFeeds { return exploitFeeds }

// StartExploitFeeds loads the cached feeds and refreshes them daily.
func StartExploitFeeds() {
	if strings.EqualFold(os.Getenv("FEEDS"), "off") {
		utils.LogInfo("Exploit feeds (KEV, EPSS) are off", nil)
		return
	}
	go func() {
		exploitFeeds.loadCached()
		for {
			exploitFeeds.refresh()
			time.Sleep(feedRefresh)
		}
	}()
}

func feedPath(name string) string {
	cfg := config.Get()
	dir := "."
	if cfg != nil && cfg.DataPath != "" {
		dir = cfg.DataPath
	}
	return filepath.Join(dir, name)
}

func (f *ExploitFeeds) loadCached() {
	if data, err := os.ReadFile(feedPath("kev.json")); err == nil {
		if kev, version, err := parseKEV(data); err == nil {
			info, _ := os.Stat(feedPath("kev.json"))
			f.mu.Lock()
			f.kev, f.kevVersion, f.kevLoaded = kev, version, info.ModTime()
			f.mu.Unlock()
		}
	}
	if file, err := os.Open(feedPath("epss.csv.gz")); err == nil {
		epss, version, err := parseEPSS(file)
		file.Close()
		if err == nil {
			info, _ := os.Stat(feedPath("epss.csv.gz"))
			f.mu.Lock()
			f.epss, f.epssVersion, f.epssLoaded = epss, version, info.ModTime()
			f.mu.Unlock()
		}
	}
}

func (f *ExploitFeeds) refresh() {
	f.mu.RLock()
	kevFresh := time.Since(f.kevLoaded) < feedRefresh-time.Hour
	epssFresh := time.Since(f.epssLoaded) < feedRefresh-time.Hour
	f.mu.RUnlock()
	if !kevFresh {
		url := envOr("KEV_URL", defaultKEVURL)
		data, err := download(url)
		if err == nil {
			var kev map[string]KEVEntry
			var version string
			if kev, version, err = parseKEV(data); err == nil {
				_ = writePrivateAtomic(feedPath("kev.json"), data)
				f.mu.Lock()
				f.kev, f.kevVersion, f.kevLoaded = kev, version, time.Now()
				f.mu.Unlock()
				utils.LogInfo("KEV catalogue loaded", map[string]interface{}{"entries": len(kev), "version": version})
			}
		}
		if err != nil {
			utils.LogWarning("KEV catalogue not refreshed", map[string]interface{}{"url": url, "error": err.Error()})
		}
	}
	if !epssFresh {
		url := envOr("EPSS_URL", defaultEPSSURL)
		data, err := download(url)
		if err == nil {
			var epss map[string]float32
			var version string
			if epss, version, err = parseEPSS(strings.NewReader(string(data))); err == nil {
				_ = writePrivateAtomic(feedPath("epss.csv.gz"), data)
				f.mu.Lock()
				f.epss, f.epssVersion, f.epssLoaded = epss, version, time.Now()
				f.mu.Unlock()
				utils.LogInfo("EPSS scores loaded", map[string]interface{}{"entries": len(epss), "version": version})
			}
		}
		if err != nil {
			utils.LogWarning("EPSS scores not refreshed", map[string]interface{}{"url": url, "error": err.Error()})
		}
	}
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

var feedClient = &http.Client{Timeout: 2 * time.Minute}

func download(url string) ([]byte, error) {
	resp, err := feedClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, feedMaxBytes))
}

func parseKEV(data []byte) (map[string]KEVEntry, string, error) {
	var catalogue struct {
		Version         string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
			KEVEntry
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &catalogue); err != nil {
		return nil, "", err
	}
	if len(catalogue.Vulnerabilities) == 0 {
		return nil, "", fmt.Errorf("empty KEV catalogue")
	}
	kev := make(map[string]KEVEntry, len(catalogue.Vulnerabilities))
	for _, v := range catalogue.Vulnerabilities {
		kev[strings.ToUpper(v.CVE)] = v.KEVEntry
	}
	return kev, catalogue.Version, nil
}

// parseEPSS reads the gzipped CSV: a "#model_version:...,score_date:..."
// comment, the header "cve,epss,percentile", then one row per CVE.
func parseEPSS(r io.Reader) (map[string]float32, string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, "", err
	}
	defer gz.Close()
	scanner := bufio.NewScanner(gz)
	epss := make(map[string]float32, 300000)
	version := ""
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") {
			version = strings.TrimPrefix(line, "#")
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 || !strings.HasPrefix(parts[0], "CVE-") {
			continue
		}
		score, err := strconv.ParseFloat(parts[1], 32)
		if err != nil {
			continue
		}
		epss[parts[0]] = float32(score)
	}
	if err := scanner.Err(); err != nil {
		return nil, "", err
	}
	if len(epss) == 0 {
		return nil, "", fmt.Errorf("empty EPSS file")
	}
	return epss, version, nil
}

// KEV returns the catalogue entry of a CVE; known reports whether the
// catalogue is loaded at all.
func (f *ExploitFeeds) KEV(id string) (entry KEVEntry, listed, known bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.kev == nil {
		return KEVEntry{}, false, false
	}
	entry, listed = f.kev[strings.ToUpper(id)]
	return entry, listed, true
}

// EPSS returns the probability of a CVE, ok=false when unknown.
func (f *ExploitFeeds) EPSS(id string) (float64, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	score, ok := f.epss[strings.ToUpper(id)]
	return float64(score), ok
}

type FeedStatus struct {
	KEVEntries  int        `json:"kev_entries"`
	KEVVersion  string     `json:"kev_version,omitempty"`
	KEVLoaded   *time.Time `json:"kev_loaded,omitempty"`
	EPSSEntries int        `json:"epss_entries"`
	EPSSVersion string     `json:"epss_version,omitempty"`
	EPSSLoaded  *time.Time `json:"epss_loaded,omitempty"`
}

func (f *ExploitFeeds) Status() FeedStatus {
	f.mu.RLock()
	defer f.mu.RUnlock()
	status := FeedStatus{KEVEntries: len(f.kev), KEVVersion: f.kevVersion, EPSSEntries: len(f.epss), EPSSVersion: f.epssVersion}
	if !f.kevLoaded.IsZero() {
		t := f.kevLoaded
		status.KEVLoaded = &t
	}
	if !f.epssLoaded.IsZero() {
		t := f.epssLoaded
		status.EPSSLoaded = &t
	}
	return status
}
