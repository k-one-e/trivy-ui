package api

import (
	"bufio"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"trivy-ui/utils"
)

// Accepted risks: findings that were reviewed and accepted until an expiry
// date. The file format is the security digest's accepted-risks.txt, so the
// UI and the digest agree on what still needs action:
//
//	<id-glob> <scope-glob> <expires YYYY-MM-DD> <reason...>
//
// The id is a vulnerability or check ID, the scope "namespace/workload"
// ("/name" for cluster-scoped objects). Globs follow fnmatch: "*" also
// matches "/". A rule applies up to and including its expiry date.

type AcceptedRule struct {
	ID      string `json:"id"`
	Scope   string `json:"scope"`
	Expires string `json:"expires"`
	Reason  string `json:"reason"`
	idRe    *regexp.Regexp
	scopeRe *regexp.Regexp
	expires time.Time
}

// Acceptance is the rule that accepts a finding, as shown in the UI.
type Acceptance struct {
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	Rule    string `json:"rule"`
}

type AcceptedRisks struct {
	mu        sync.RWMutex
	path      string
	rules     []AcceptedRule
	modTime   time.Time
	checkedAt time.Time
	now       func() time.Time
}

var acceptedRisks = &AcceptedRisks{path: os.Getenv("ACCEPTED_RISKS_FILE"), now: time.Now}

// GetAcceptedRisks returns the server's accepted risks (empty without
// ACCEPTED_RISKS_FILE).
func GetAcceptedRisks() *AcceptedRisks {
	acceptedRisks.reloadIfChanged()
	return acceptedRisks
}

// reloadIfChanged re-reads the file at most every 30 s when its modification
// time changed (a mounted ConfigMap is replaced by Kubernetes).
func (a *AcceptedRisks) reloadIfChanged() {
	if a.path == "" {
		return
	}
	a.mu.RLock()
	recent := a.now().Sub(a.checkedAt) < 30*time.Second
	a.mu.RUnlock()
	if recent {
		return
	}
	info, err := os.Stat(a.path)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.checkedAt = a.now()
	if err != nil {
		if a.rules != nil {
			utils.LogWarning("Accepted risks file not readable", map[string]interface{}{"path": a.path, "error": err.Error()})
		}
		a.rules = nil
		return
	}
	if info.ModTime().Equal(a.modTime) {
		return
	}
	file, err := os.Open(a.path)
	if err != nil {
		return
	}
	defer file.Close()
	a.rules = parseAcceptedRules(file)
	a.modTime = info.ModTime()
	utils.LogInfo("Accepted risks loaded", map[string]interface{}{"path": a.path, "rules": len(a.rules)})
}

func parseAcceptedRules(file *os.File) []AcceptedRule {
	var rules []AcceptedRule
	scanner := bufio.NewScanner(file)
	line := 0
	for scanner.Scan() {
		line++
		if rule, ok := parseAcceptedLine(scanner.Text()); ok {
			rules = append(rules, rule)
		} else if text := strings.TrimSpace(scanner.Text()); text != "" && !strings.HasPrefix(text, "#") {
			utils.LogWarning("Ignoring accepted-risks line", map[string]interface{}{"line": line})
		}
	}
	return rules
}

func parseAcceptedLine(line string) (AcceptedRule, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return AcceptedRule{}, false
	}
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return AcceptedRule{}, false
	}
	expires, err := time.Parse("2006-01-02", fields[2])
	if err != nil {
		return AcceptedRule{}, false
	}
	// The reason is the rest of the line, with its own spacing.
	reason := line
	for i := 0; i < 3; i++ {
		reason = strings.TrimSpace(reason[strings.Index(reason, fields[i])+len(fields[i]):])
	}
	return AcceptedRule{
		ID: fields[0], Scope: fields[1], Expires: fields[2], Reason: reason,
		idRe: fnmatchRegexp(fields[0]), scopeRe: fnmatchRegexp(fields[1]), expires: expires,
	}, true
}

// fnmatchRegexp translates a Python fnmatch pattern: * and ? match any
// character including "/", [...] is a character class ([!...] negated).
func fnmatchRegexp(pattern string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			end := strings.IndexByte(pattern[i+1:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := pattern[i+1 : i+1+end]
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			b.WriteString("[" + strings.ReplaceAll(class, `\`, `\\`) + "]")
			i += end + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return regexp.MustCompile("^" + regexp.QuoteMeta(pattern) + "$")
	}
	return re
}

// Match returns the first unexpired rule that accepts id in scope.
func (a *AcceptedRisks) Match(id, scope string) *Acceptance {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	today := a.now()
	today = time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC)
	for _, rule := range a.rules {
		if rule.expires.Before(today) {
			continue
		}
		if rule.idRe.MatchString(id) && rule.scopeRe.MatchString(scope) {
			return &Acceptance{Reason: rule.Reason, Expires: rule.Expires, Rule: rule.ID + " " + rule.Scope}
		}
	}
	return nil
}

// Revision changes whenever the rules change, for memoized results.
func (a *AcceptedRisks) Revision() int64 {
	if a == nil {
		return 0
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.modTime.UnixNano()
}

// Rules returns the loaded rules, including expired ones.
func (a *AcceptedRisks) Rules() []AcceptedRule {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]AcceptedRule(nil), a.rules...)
}

// acceptanceScope is the scope a finding is accepted in: the workload
// (Deployment rather than ReplicaSet) like the digest, "/name" when
// cluster-scoped.
func acceptanceScope(namespace, workload string) string {
	return namespace + "/" + workload
}
