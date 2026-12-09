package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"trivy-ui/utils"
)

// Registry checks for the fix-first view: is there a newer tag in the same
// version scheme, a newer major version, or was the running tag rebuilt
// (same tag, new digest — typically base-image fixes)? Only anonymous
// read access to public registries is used. REGISTRY_CHECK=off turns it off;
// LOCAL_IMAGES lists repositories built locally (no registry to ask).

const (
	registryCheckTTL   = 12 * time.Hour
	registryMaxPages   = 30
	registryHTTPTimout = 20 * time.Second
)

type TagAdvice struct {
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	Error     string     `json:"error,omitempty"`
	// Built locally (LOCAL_IMAGES): rebuild it to pick up base-image fixes.
	Local bool `json:"local,omitempty"`
	// Highest newer tag with the same scheme and major version.
	Newer string `json:"newer,omitempty"`
	// Highest tag with the same scheme and a higher major version.
	NewerMajor string `json:"newer_major,omitempty"`
	// The tag now points to another image than the one running.
	Rebuilt bool `json:"rebuilt,omitempty"`
	// The workload names the image by digest: a redeploy keeps the old build.
	Pinned bool `json:"pinned,omitempty"`
}

type registryCheck struct {
	advice   TagAdvice
	checking bool
}

type RegistryAdvisor struct {
	mu      sync.Mutex
	checks  map[string]*registryCheck
	client  *http.Client
	enabled bool
	local   map[string]bool
	sem     chan struct{}
}

var registryAdvisor = newRegistryAdvisor()

func newRegistryAdvisor() *RegistryAdvisor {
	local := map[string]bool{}
	for _, name := range strings.Split(os.Getenv("LOCAL_IMAGES"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			local[name] = true
		}
	}
	return &RegistryAdvisor{
		checks:  map[string]*registryCheck{},
		client:  &http.Client{Timeout: registryHTTPTimout},
		enabled: !strings.EqualFold(os.Getenv("REGISTRY_CHECK"), "off"),
		local:   local,
		sem:     make(chan struct{}, 3),
	}
}

// Advice returns what is known about an image and starts a check in the
// background when there is none or it is older than registryCheckTTL.
func (r *RegistryAdvisor) Advice(server, repository, tag, runningDigest string) TagAdvice {
	if r.isLocal(repository) {
		return TagAdvice{Local: true}
	}
	if !r.enabled || tag == "" {
		return TagAdvice{}
	}
	key := server + "/" + repository + ":" + tag + "@" + runningDigest
	r.mu.Lock()
	defer r.mu.Unlock()
	check := r.checks[key]
	if check == nil {
		check = &registryCheck{}
		r.checks[key] = check
	}
	stale := check.advice.CheckedAt == nil || time.Since(*check.advice.CheckedAt) > registryCheckTTL
	if stale && !check.checking {
		check.checking = true
		go func() {
			r.sem <- struct{}{}
			advice := r.check(server, repository, tag, runningDigest)
			<-r.sem
			now := time.Now()
			advice.CheckedAt = &now
			r.mu.Lock()
			check.advice, check.checking = advice, false
			r.mu.Unlock()
		}()
	}
	return check.advice
}

func (r *RegistryAdvisor) isLocal(repository string) bool {
	name := repository
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return r.local[name] || r.local[repository]
}

func registryHost(server string) string {
	switch server {
	case "", "docker.io", "index.docker.io":
		return "registry-1.docker.io"
	}
	return server
}

func (r *RegistryAdvisor) check(server, repository, tag, runningDigest string) TagAdvice {
	host := registryHost(server)
	if host == "registry-1.docker.io" && !strings.Contains(repository, "/") {
		repository = "library/" + repository
	}
	session := &registrySession{client: r.client, host: host, repository: repository}
	tags, err := session.tags()
	if err != nil {
		utils.LogWarning("Registry check failed", map[string]interface{}{"image": host + "/" + repository + ":" + tag, "error": err.Error()})
		return TagAdvice{Error: err.Error()}
	}
	advice := TagAdvice{}
	advice.Newer, advice.NewerMajor = newerTags(tag, tags)
	if runningDigest != "" {
		if digests, err := session.tagDigests(tag); err == nil && len(digests) > 0 && !digests[runningDigest] {
			advice.Rebuilt = true
		}
	}
	return advice
}

type registrySession struct {
	client     *http.Client
	host       string
	repository string
	token      string
}

var bearerParam = regexp.MustCompile(`(\w+)="([^"]*)"`)

// do sends a GET (or HEAD) and, on 401, fetches an anonymous token from the
// realm in WWW-Authenticate and retries once.
func (s *registrySession) do(method, rawURL string, accept []string) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequest(method, rawURL, nil)
		if err != nil {
			return nil, err
		}
		for _, value := range accept {
			req.Header.Add("Accept", value)
		}
		if s.token != "" {
			req.Header.Set("Authorization", "Bearer "+s.token)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusUnauthorized || attempt > 0 {
			return resp, nil
		}
		challenge := resp.Header.Get("WWW-Authenticate")
		resp.Body.Close()
		if err := s.fetchToken(challenge); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("unauthorized")
}

func (s *registrySession) fetchToken(challenge string) error {
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return fmt.Errorf("registry wants %q authentication", strings.SplitN(challenge, " ", 2)[0])
	}
	params := map[string]string{}
	for _, match := range bearerParam.FindAllStringSubmatch(challenge, -1) {
		params[strings.ToLower(match[1])] = match[2]
	}
	if params["realm"] == "" {
		return fmt.Errorf("no token realm")
	}
	query := url.Values{}
	if params["service"] != "" {
		query.Set("service", params["service"])
	}
	scope := params["scope"]
	if scope == "" {
		scope = "repository:" + s.repository + ":pull"
	}
	query.Set("scope", scope)
	resp, err := s.client.Get(params["realm"] + "?" + query.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("token request: HTTP %d", resp.StatusCode)
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return err
	}
	s.token = body.Token
	if s.token == "" {
		s.token = body.AccessToken
	}
	return nil
}

var linkNext = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="?next"?`)

func (s *registrySession) tags() ([]string, error) {
	next := "https://" + s.host + "/v2/" + s.repository + "/tags/list?n=1000"
	var tags []string
	for page := 0; next != "" && page < registryMaxPages; page++ {
		resp, err := s.do(http.MethodGet, next, nil)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("tags list: HTTP %d", resp.StatusCode)
		}
		var body struct {
			Tags []string `json:"tags"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&body)
		link := resp.Header.Get("Link")
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		tags = append(tags, body.Tags...)
		next = ""
		if match := linkNext.FindStringSubmatch(link); match != nil {
			if strings.HasPrefix(match[1], "/") {
				next = "https://" + s.host + match[1]
			} else {
				next = match[1]
			}
		}
	}
	return tags, nil
}

var manifestTypes = []string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}

// tagDigests returns the digest a tag points to and, for a multi-platform
// index, the digests of its platform images: a pod's imageID can be either.
func (s *registrySession) tagDigests(tag string) (map[string]bool, error) {
	resp, err := s.do(http.MethodGet, "https://"+s.host+"/v2/"+s.repository+"/manifests/"+tag, manifestTypes)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest: HTTP %d", resp.StatusCode)
	}
	digests := map[string]bool{}
	if digest := resp.Header.Get("Docker-Content-Digest"); digest != "" {
		digests[digest] = true
	}
	var index struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&index) == nil {
		for _, manifest := range index.Manifests {
			digests[manifest.Digest] = true
		}
	}
	return digests, nil
}

// versionTag splits a tag into its numbers and its scheme: "v1.15.3-ls186"
// has the numbers [1 15 3 186] and the scheme "v#.#.#-ls#".
type versionTag struct {
	tag     string
	numbers []int
	scheme  string
}

var (
	tagNumber  = regexp.MustCompile(`\d+`)
	prerelease = regexp.MustCompile(`(?i)(^|[.\-_+\d])(rc|beta|alpha|dev|nightly|preview|snapshot)`)
)

func parseVersionTag(tag string) (versionTag, bool) {
	matches := tagNumber.FindAllStringIndex(tag, -1)
	if len(matches) < 2 || matches[0][0] > 1 {
		// Needs at least major.minor at the start ("1.2", "v1.2");
		// "latest", "2026120716" or "sha-abc" are not versions.
		return versionTag{}, false
	}
	v := versionTag{tag: tag}
	var scheme strings.Builder
	last := 0
	for _, m := range matches {
		n, err := strconv.Atoi(tag[m[0]:m[1]])
		if err != nil {
			return versionTag{}, false
		}
		v.numbers = append(v.numbers, n)
		scheme.WriteString(tag[last:m[0]] + "#")
		last = m[1]
	}
	scheme.WriteString(tag[last:])
	v.scheme = scheme.String()
	if !strings.Contains(v.scheme, "#.#") {
		return versionTag{}, false
	}
	return v, true
}

func compareNumbers(a, b []int) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return len(a) - len(b)
}

// newerTags returns the highest tag with the same scheme and major version
// that is newer than current, and the highest one with a higher major.
// Pre-releases (rc, beta, alpha, dev) are skipped unless current is one.
func newerTags(current string, tags []string) (newer, newerMajor string) {
	cur, ok := parseVersionTag(current)
	if !ok {
		return "", ""
	}
	allowPre := prerelease.MatchString(current)
	var sameMajor, higherMajor []versionTag
	for _, tag := range tags {
		v, ok := parseVersionTag(tag)
		if !ok || v.scheme != cur.scheme || (!allowPre && prerelease.MatchString(tag)) {
			continue
		}
		if compareNumbers(v.numbers, cur.numbers) <= 0 {
			continue
		}
		if v.numbers[0] == cur.numbers[0] {
			sameMajor = append(sameMajor, v)
		} else {
			higherMajor = append(higherMajor, v)
		}
	}
	highest := func(list []versionTag) string {
		if len(list) == 0 {
			return ""
		}
		sort.Slice(list, func(i, j int) bool { return compareNumbers(list[i].numbers, list[j].numbers) > 0 })
		return list[0].tag
	}
	return highest(sameMajor), highest(higherMajor)
}
