package kubernetes

import (
	"context"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"trivy-ui/utils"
)

// Kubescape's results live in its aggregated storage API. Lists there leave
// out the spec, so every object is read once more with a GET.
var (
	kubescapeConfigScanGVR = schema.GroupVersionResource{Group: "spdx.softwarecomposition.kubescape.io", Version: "v1beta1", Resource: "workloadconfigurationscans"}
	kubescapeVulnGVR       = schema.GroupVersionResource{Group: "spdx.softwarecomposition.kubescape.io", Version: "v1beta1", Resource: "vulnerabilitymanifests"}
)

const kubescapeRefresh = 30 * time.Minute

// PosturePath is one failed setting of a control and, when Kubescape knows
// it, the value that fixes it.
type PosturePath struct {
	Failed   string `json:"failed,omitempty"`
	Fix      string `json:"fix,omitempty"`
	FixValue string `json:"fix_value,omitempty"`
}

type PostureControl struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Severity    string        `json:"severity"`
	ScoreFactor float64       `json:"score_factor"`
	Paths       []PosturePath `json:"paths,omitempty"`
}

// PostureObject is a Kubernetes object with the Kubescape controls it fails.
type PostureObject struct {
	Kind       string           `json:"kind"`
	Namespace  string           `json:"namespace"`
	Name       string           `json:"name"`
	ReportedAt string           `json:"reported_at,omitempty"`
	Controls   []PostureControl `json:"controls"`
}

// KubescapeIndex holds what trivy-ui reads from Kubescape: failed posture
// controls per object and, for workloads Kubescape has profiled at runtime,
// which vulnerabilities are in packages the container actually loads.
type KubescapeIndex struct {
	mu        sync.RWMutex
	available bool
	ready     bool
	posture   []PostureObject
	relevant  map[string]map[string]struct{}
	stop      chan struct{}
	stopOnce  sync.Once
}

// StartKubescapeIndex polls Kubescape's results. Without Kubescape (or the
// RBAC to read it) the index stays empty and reports itself unavailable.
func (c *Client) StartKubescapeIndex(clusterName string) *KubescapeIndex {
	if c.kubescape != nil {
		return c.kubescape
	}
	index := &KubescapeIndex{relevant: map[string]map[string]struct{}{}, stop: make(chan struct{})}
	c.kubescape = index
	if c.dynamic == nil {
		return index
	}
	go func() {
		ticker := time.NewTicker(kubescapeRefresh)
		defer ticker.Stop()
		for {
			if err := index.collect(c); err != nil {
				if apierrors.IsNotFound(err) {
					utils.LogInfo("Kubescape not installed; posture view and runtime relevancy are off", map[string]interface{}{"cluster": clusterName})
				} else {
					fields := map[string]interface{}{"cluster": clusterName, "error": err.Error()}
					if apierrors.IsForbidden(err) {
						fields["hint"] = "grant get/list on spdx.softwarecomposition.kubescape.io workloadconfigurationscans and vulnerabilitymanifests"
					}
					utils.LogWarning("Kubescape results not collected", fields)
				}
			}
			select {
			case <-index.stop:
				return
			case <-ticker.C:
			}
		}
	}()
	return index
}

// Kubescape returns the client's Kubescape index, or nil before it was started.
func (c *Client) Kubescape() *KubescapeIndex {
	return c.kubescape
}

func (k *KubescapeIndex) collect(c *Client) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	scans, err := c.dynamic.Resource(kubescapeConfigScanGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	var posture []PostureObject
	for _, item := range scans.Items {
		full, err := c.dynamic.Resource(kubescapeConfigScanGVR).Namespace(item.GetNamespace()).Get(ctx, item.GetName(), metav1.GetOptions{})
		if err != nil {
			continue
		}
		if object, ok := postureObject(full); ok {
			posture = append(posture, object)
		}
	}

	relevant := map[string]map[string]struct{}{}
	manifests, err := c.dynamic.Resource(kubescapeVulnGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err == nil {
		for _, item := range manifests.Items {
			// Only workload manifests are filtered by runtime relevancy; image
			// manifests list everything in the image.
			if item.GetLabels()["kubescape.io/workload-name"] == "" {
				continue
			}
			full, err := c.dynamic.Resource(kubescapeVulnGVR).Namespace(item.GetNamespace()).Get(ctx, item.GetName(), metav1.GetOptions{})
			if err != nil {
				continue
			}
			if key, ids, ok := relevantVulnerabilities(full); ok {
				relevant[key] = ids
			}
		}
	}

	k.mu.Lock()
	k.available = true
	k.ready = true
	k.posture = posture
	k.relevant = relevant
	k.mu.Unlock()
	return nil
}

func postureObject(u *unstructured.Unstructured) (PostureObject, bool) {
	labels := u.GetLabels()
	object := PostureObject{
		Kind:       labels["kubescape.io/workload-kind"],
		Namespace:  labels["kubescape.io/workload-namespace"],
		Name:       labels["kubescape.io/workload-name"],
		ReportedAt: u.GetAnnotations()["kubescape.io/report-created-at"],
	}
	controls, _, _ := unstructured.NestedMap(u.Object, "spec", "controls")
	for _, raw := range controls {
		control, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		status, _, _ := unstructured.NestedString(control, "status", "status")
		if status != "failed" {
			continue
		}
		entry := PostureControl{}
		entry.ID, _, _ = unstructured.NestedString(control, "controlID")
		entry.Name, _, _ = unstructured.NestedString(control, "name")
		entry.Severity, _, _ = unstructured.NestedString(control, "severity", "severity")
		entry.Severity = strings.ToLower(entry.Severity)
		if factor, ok, _ := unstructured.NestedFieldNoCopy(control, "severity", "scoreFactor"); ok {
			entry.ScoreFactor = floatValue(factor)
		}
		rules, _, _ := unstructured.NestedSlice(control, "rules")
		for _, rawRule := range rules {
			rule, ok := rawRule.(map[string]interface{})
			if !ok {
				continue
			}
			paths, _, _ := unstructured.NestedSlice(rule, "paths")
			for _, rawPath := range paths {
				path, ok := rawPath.(map[string]interface{})
				if !ok {
					continue
				}
				p := PosturePath{Failed: stringValue(path["failedPath"]), Fix: stringValue(path["fixPath"]), FixValue: stringValue(path["fixPathValue"])}
				if p != (PosturePath{}) {
					entry.Paths = append(entry.Paths, p)
				}
			}
		}
		object.Controls = append(object.Controls, entry)
	}
	return object, len(object.Controls) > 0
}

// relevantVulnerabilities returns the key (namespace/workload/container and
// image digest) and the vulnerability IDs of a complete runtime-filtered
// manifest. IDs include related CVE IDs, as Grype may list a GHSA ID first.
func relevantVulnerabilities(u *unstructured.Unstructured) (string, map[string]struct{}, bool) {
	annotations := u.GetAnnotations()
	if annotations["kubescape.io/completion"] != "complete" || annotations["kubescape.io/status"] != "ready" {
		return "", nil, false
	}
	labels := u.GetLabels()
	digest := ImageDigest(annotations["kubescape.io/image-id"])
	if digest == "" {
		return "", nil, false
	}
	key := RelevancyKey(labels["kubescape.io/workload-namespace"], labels["kubescape.io/workload-name"], labels["kubescape.io/workload-container-name"], digest)
	ids := map[string]struct{}{}
	matches, _, _ := unstructured.NestedSlice(u.Object, "spec", "payload", "matches")
	for _, raw := range matches {
		match, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if id, _, _ := unstructured.NestedString(match, "vulnerability", "id"); id != "" {
			ids[id] = struct{}{}
		}
		related, _, _ := unstructured.NestedSlice(match, "relatedVulnerabilities")
		for _, rawRelated := range related {
			if r, ok := rawRelated.(map[string]interface{}); ok {
				if id := stringValue(r["id"]); id != "" {
					ids[id] = struct{}{}
				}
			}
		}
	}
	return key, ids, true
}

// ImageDigest returns the "sha256:..." part of an image reference or digest.
func ImageDigest(ref string) string {
	if i := strings.LastIndex(ref, "sha256:"); i >= 0 {
		return ref[i:]
	}
	return ""
}

func RelevancyKey(namespace, workload, container, digest string) string {
	return namespace + "/" + workload + "/" + container + "@" + digest
}

// Relevancy values for a finding.
const (
	RelevancyLoaded    = "loaded"
	RelevancyNotLoaded = "not_loaded"
	RelevancyUnknown   = ""
)

// Relevancy tells whether Kubescape saw the vulnerable package loaded in this
// workload container running exactly this image (digest), RelevancyUnknown
// when it has no complete runtime profile for it.
func (k *KubescapeIndex) Relevancy(namespace, workload, container, digest, vulnerabilityID string) string {
	if k == nil || digest == "" {
		return RelevancyUnknown
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	ids, ok := k.relevant[RelevancyKey(namespace, workload, container, ImageDigest(digest))]
	if !ok {
		return RelevancyUnknown
	}
	if _, loaded := ids[vulnerabilityID]; loaded {
		return RelevancyLoaded
	}
	return RelevancyNotLoaded
}

// Posture returns the failed controls per object and whether Kubescape
// results are available at all.
func (k *KubescapeIndex) Posture() ([]PostureObject, bool) {
	if k == nil {
		return nil, false
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.posture, k.available
}

func (k *KubescapeIndex) Stop() {
	if k != nil {
		k.stopOnce.Do(func() { close(k.stop) })
	}
}

func floatValue(value interface{}) float64 {
	switch number := value.(type) {
	case float64:
		return number
	case int64:
		return float64(number)
	case int:
		return float64(number)
	}
	return 0
}
