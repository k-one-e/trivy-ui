package kubernetes

import (
	"context"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"trivy-ui/utils"
)

// Exposure levels of a workload, most exposed first.
const (
	ExposureInternet      = "internet"       // an Ingress without authentication in front routes to it
	ExposureNode          = "node"           // NodePort/LoadBalancer Service, hostNetwork or hostPort
	ExposureInternetGated = "internet_gated" // only Ingresses with an authentication middleware (SSO) route to it
	ExposureLAN           = "lan"            // only routes with an IP allow-list middleware (LAN/VPN) reach it
	ExposureCluster       = "cluster"        // only a ClusterIP Service
	ExposureNone          = "none"           // no Service selects it
	ExposureUnknown       = ""               // not collected (yet, or no permission)
)

const contextRefresh = 5 * time.Minute

// podTemplate is the part of a workload that decides how it is reachable.
type podTemplate struct {
	namespace, name string
	labels          map[string]string
	hostReachable   bool
}

// ExposureIndex tells how reachable each workload (namespace/name) is, from
// Ingresses, Services and the workloads' pod templates, and which image
// digest each workload container runs (from its pods). It is refreshed by
// polling; nothing here needs to be exact to the second.
type ExposureIndex struct {
	mu        sync.RWMutex
	exposure  map[string]string
	digests   map[string]string
	pinned    map[string]bool
	snapshot  *Snapshot
	ready     bool
	stop      chan struct{}
	stopOnce  sync.Once
	collected time.Time
}

// StartExposureIndex polls the cluster's workloads, Services and Ingresses.
// Missing RBAC leaves every workload's exposure unknown.
func (c *Client) StartExposureIndex(clusterName string) *ExposureIndex {
	if c.exposure != nil {
		return c.exposure
	}
	index := &ExposureIndex{exposure: map[string]string{}, stop: make(chan struct{})}
	c.exposure = index
	if c.clientset == nil {
		return index
	}
	go func() {
		ticker := time.NewTicker(contextRefresh)
		defer ticker.Stop()
		for {
			if err := index.collect(c); err != nil {
				fields := map[string]interface{}{"cluster": clusterName, "error": err.Error()}
				if apierrors.IsForbidden(err) {
					fields["hint"] = "grant list on deployments, statefulsets, daemonsets, pods, services and ingresses for exposure in the risk score"
				}
				utils.LogWarning("Workload exposure not collected", fields)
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

// Exposure returns the client's exposure index, or nil before it was started.
func (c *Client) Exposure() *ExposureIndex {
	return c.exposure
}

func (x *ExposureIndex) collect(c *Client) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	opts := metav1.ListOptions{}
	apps := c.clientset.AppsV1()
	deployments, err := apps.Deployments(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return err
	}
	statefulSets, err := apps.StatefulSets(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return err
	}
	daemonSets, err := apps.DaemonSets(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return err
	}
	services, err := c.clientset.CoreV1().Services(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return err
	}
	ingresses, err := c.clientset.NetworkingV1().Ingresses(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return err
	}
	var templates []podTemplate
	for _, d := range deployments.Items {
		templates = append(templates, templateOf(d.Namespace, d.Name, d.Spec.Template))
	}
	for _, s := range statefulSets.Items {
		templates = append(templates, templateOf(s.Namespace, s.Name, s.Spec.Template))
	}
	for _, d := range daemonSets.Items {
		templates = append(templates, templateOf(d.Namespace, d.Name, d.Spec.Template))
	}
	exposure := computeExposure(templates, services.Items, ingresses.Items)
	snapshot, err := collectSnapshot(ctx, c)
	if err != nil {
		return err
	}
	attachRoutes(ctx, c, snapshot, services.Items, ingresses.Items)
	applyRouteExposure(exposure, snapshot)
	pods, err := c.clientset.CoreV1().Pods(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return err
	}
	digests, pinned := runningDigests(pods.Items)
	x.mu.Lock()
	x.exposure = exposure
	x.digests = digests
	x.pinned = pinned
	x.snapshot = snapshot
	x.ready = true
	x.collected = time.Now()
	x.mu.Unlock()
	return nil
}

// Ready reports whether exposure was collected at least once.
func (x *ExposureIndex) Ready() bool {
	if x == nil {
		return false
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.ready
}

// Of returns the exposure of a workload, ExposureUnknown when not collected.
func (x *ExposureIndex) Of(namespace, name string) string {
	if x == nil {
		return ExposureUnknown
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	if !x.ready {
		return ExposureUnknown
	}
	if level, ok := x.exposure[namespace+"/"+name]; ok {
		return level
	}
	return ExposureUnknown
}

// RunningDigest returns the image digest ("sha256:...") a workload
// container runs, "" when unknown.
func (x *ExposureIndex) RunningDigest(namespace, workload, container string) string {
	if x == nil {
		return ""
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.digests[namespace+"/"+workload+"/"+container]
}

// PinnedByDigest reports whether the workload container's image reference
// names a digest ("repo:tag@sha256:..."), so redeploying cannot pick up a
// rebuilt tag.
func (x *ExposureIndex) PinnedByDigest(namespace, workload, container string) bool {
	if x == nil {
		return false
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.pinned[namespace+"/"+workload+"/"+container]
}

// runningDigests maps namespace/workload/container (init containers too) to
// the digest of the image its running pods use, and tells which image
// references are pinned by digest. A pod of a ReplicaSet belongs to the
// Deployment named like the ReplicaSet without its pod-template-hash.
func runningDigests(pods []corev1.Pod) (map[string]string, map[string]bool) {
	digests := map[string]string{}
	pinned := map[string]bool{}
	for _, pod := range pods {
		if pod.Status.Phase != corev1.PodRunning {
			continue
		}
		workload := ""
		for _, owner := range pod.OwnerReferences {
			if owner.Controller == nil || !*owner.Controller {
				continue
			}
			workload = owner.Name
			if owner.Kind == "ReplicaSet" {
				if hash := pod.Labels["pod-template-hash"]; hash != "" {
					workload = strings.TrimSuffix(owner.Name, "-"+hash)
				}
			}
		}
		if workload == "" {
			workload = pod.Name
		}
		prefix := pod.Namespace + "/" + workload + "/"
		for _, status := range append(append([]corev1.ContainerStatus(nil), pod.Status.ContainerStatuses...), pod.Status.InitContainerStatuses...) {
			if digest := ImageDigest(status.ImageID); digest != "" {
				digests[prefix+status.Name] = digest
			}
		}
		for _, container := range append(append([]corev1.Container(nil), pod.Spec.Containers...), pod.Spec.InitContainers...) {
			if strings.Contains(container.Image, "@sha256:") {
				pinned[prefix+container.Name] = true
			}
		}
	}
	return digests, pinned
}

func (x *ExposureIndex) Stop() {
	if x != nil {
		x.stopOnce.Do(func() { close(x.stop) })
	}
}

func templateOf(namespace, name string, template corev1.PodTemplateSpec) podTemplate {
	t := podTemplate{namespace: namespace, name: name, labels: template.Labels, hostReachable: template.Spec.HostNetwork}
	for _, container := range template.Spec.Containers {
		for _, port := range container.Ports {
			if port.HostPort != 0 {
				t.hostReachable = true
			}
		}
	}
	return t
}

var exposureRank = map[string]int{ExposureInternet: 6, ExposureNode: 5, ExposureInternetGated: 4, ExposureLAN: 3, ExposureCluster: 2, ExposureNone: 1}

// applyRouteExposure refines Ingress exposure with what is in front of each
// route: open when any route has no authentication middleware, gated when
// all have one. IngressRoutes count as well.
func applyRouteExposure(exposure map[string]string, snapshot *Snapshot) {
	for key, w := range snapshot.Workloads {
		if len(w.Routes) == 0 {
			if exposure[key] == ExposureInternet {
				exposure[key] = ExposureCluster
			}
			w.Exposure = exposure[key]
			continue
		}
		// The most exposed route decides: open beats SSO beats LAN-only.
		level := ExposureLAN
		for _, route := range w.Routes {
			switch {
			case route.LANOnly:
			case route.Gated:
				if exposureRank[ExposureInternetGated] > exposureRank[level] {
					level = ExposureInternetGated
				}
			default:
				level = ExposureInternet
			}
		}
		if level == ExposureInternet || exposureRank[level] > exposureRank[exposure[key]] || exposure[key] == ExposureInternet {
			exposure[key] = level
		}
		w.Exposure = exposure[key]
	}
}

// Snapshot returns the last collected cluster snapshot, nil before the first.
func (x *ExposureIndex) Snapshot() *Snapshot {
	if x == nil {
		return nil
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.snapshot
}

// computeExposure gives every workload its most exposed level: an Ingress
// path to a Service that selects its pods, a NodePort/LoadBalancer Service,
// hostNetwork or a hostPort, any other Service, or none. Traefik
// IngressRoutes and Gateway routes are not followed.
func computeExposure(templates []podTemplate, services []corev1.Service, ingresses []networkingv1.Ingress) map[string]string {
	exposure := make(map[string]string, len(templates))
	raise := func(key, level string) {
		if exposureRank[level] > exposureRank[exposure[key]] {
			exposure[key] = level
		}
	}
	selected := func(svc corev1.Service) []string {
		var names []string
		if len(svc.Spec.Selector) == 0 {
			return names
		}
		for _, t := range templates {
			if t.namespace != svc.Namespace {
				continue
			}
			match := true
			for k, v := range svc.Spec.Selector {
				if t.labels[k] != v {
					match = false
					break
				}
			}
			if match {
				names = append(names, t.namespace+"/"+t.name)
			}
		}
		return names
	}
	for _, t := range templates {
		key := t.namespace + "/" + t.name
		raise(key, ExposureNone)
		if t.hostReachable {
			raise(key, ExposureNode)
		}
	}
	byName := make(map[string]corev1.Service, len(services))
	for _, svc := range services {
		byName[svc.Namespace+"/"+svc.Name] = svc
		level := ExposureCluster
		if svc.Spec.Type == corev1.ServiceTypeNodePort || svc.Spec.Type == corev1.ServiceTypeLoadBalancer || len(svc.Spec.ExternalIPs) > 0 {
			level = ExposureNode
		}
		for _, key := range selected(svc) {
			raise(key, level)
		}
	}
	for _, ing := range ingresses {
		var backends []string
		if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
			backends = append(backends, ing.Spec.DefaultBackend.Service.Name)
		}
		for _, rule := range ing.Spec.Rules {
			if rule.HTTP == nil {
				continue
			}
			for _, path := range rule.HTTP.Paths {
				if path.Backend.Service != nil {
					backends = append(backends, path.Backend.Service.Name)
				}
			}
		}
		for _, name := range backends {
			if svc, ok := byName[ing.Namespace+"/"+name]; ok {
				for _, key := range selected(svc) {
					raise(key, ExposureInternet)
				}
			}
		}
	}
	return exposure
}
