package kubernetes

import (
	"context"
	"net"
	"os"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// The cluster as an attacker sees it: how each workload is reached, what it
// runs with (service account token, privileges, host access), which secrets
// and volumes it holds, and which other workloads it can connect to under
// the NetworkPolicies. Collected with the exposure poll.

var ingressRouteGVR = schema.GroupVersionResource{Group: "traefik.io", Version: "v1alpha1", Resource: "ingressroutes"}

// Route is one way in from outside: an Ingress or Traefik IngressRoute.
type Route struct {
	Kind  string   `json:"kind"`
	Name  string   `json:"name"`
	Hosts []string `json:"hosts,omitempty"`
	// Gated: an authentication middleware (GATED_MIDDLEWARES) sits in front.
	Gated bool `json:"gated"`
	// LANOnly: an IP allow-list middleware (LAN_ONLY_MIDDLEWARES) restricts it.
	LANOnly     bool     `json:"lan_only,omitempty"`
	Middlewares []string `json:"middlewares,omitempty"`
}

// WorkloadInfo is what the attack-path analysis knows about a workload.
type WorkloadInfo struct {
	Namespace      string            `json:"namespace"`
	Name           string            `json:"name"`
	Kind           string            `json:"kind"`
	Labels         map[string]string `json:"-"`
	ServiceAccount string            `json:"service_account"`
	TokenMounted   bool              `json:"token_mounted"`
	Privileged     bool              `json:"privileged,omitempty"`
	HostNetwork    bool              `json:"host_network,omitempty"`
	HostPID        bool              `json:"host_pid,omitempty"`
	HostPaths      []string          `json:"host_paths,omitempty"`
	AddedCaps      []string          `json:"added_caps,omitempty"`
	Secrets        []string          `json:"secrets,omitempty"`
	Volumes        []string          `json:"volumes,omitempty"`
	Routes         []Route           `json:"routes,omitempty"`
	Exposure       string            `json:"exposure"`
}

func (w *WorkloadInfo) Key() string { return w.Namespace + "/" + w.Name }

// Snapshot is one consistent view of the cluster for the graph.
type Snapshot struct {
	Workloads       map[string]*WorkloadInfo
	NetworkPolicies []networkingv1.NetworkPolicy
	NamespaceLabels map[string]map[string]string
	// Dangerous permissions per service account ("namespace/name").
	Permissions map[string][]Permission
	PodCIDR     *net.IPNet
}

// Permission is an RBAC capability that matters to an attacker.
type Permission struct {
	Capability string `json:"capability"` // cluster-admin, read-secrets, create-pods, exec-pods, node-proxy, escalate, impersonate
	Scope      string `json:"scope"`      // "cluster" or a namespace
	Via        string `json:"via"`        // the role
}

func gatedMiddlewares() []string {
	raw := os.Getenv("GATED_MIDDLEWARES")
	if strings.TrimSpace(raw) == "" {
		raw = "authelia,oauth2-proxy,forward-auth,basic-auth,auth"
	}
	var names []string
	for _, name := range strings.Split(raw, ",") {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func lanOnlyMiddlewares() []string {
	raw := os.Getenv("LAN_ONLY_MIDDLEWARES")
	if strings.TrimSpace(raw) == "" {
		raw = "lan-only,ipallowlist,ip-allowlist,ipwhitelist,ip-whitelist"
	}
	var names []string
	for _, name := range strings.Split(raw, ",") {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func isLANOnly(middlewares []string, annotations map[string]string) bool {
	if annotations["nginx.ingress.kubernetes.io/whitelist-source-range"] != "" || annotations["nginx.ingress.kubernetes.io/allowlist-source-range"] != "" {
		return true
	}
	for _, middleware := range middlewares {
		lower := strings.ToLower(middleware)
		for _, name := range lanOnlyMiddlewares() {
			if strings.Contains(lower, name) {
				return true
			}
		}
	}
	return false
}

func isGated(middlewares []string, annotations map[string]string) bool {
	if annotations["nginx.ingress.kubernetes.io/auth-url"] != "" || annotations["nginx.ingress.kubernetes.io/auth-signin"] != "" {
		return true
	}
	for _, middleware := range middlewares {
		lower := strings.ToLower(middleware)
		for _, gate := range gatedMiddlewares() {
			if strings.Contains(lower, gate) {
				return true
			}
		}
	}
	return false
}

func podCIDR() *net.IPNet {
	cidr := os.Getenv("POD_CIDR")
	if cidr == "" {
		cidr = "10.42.0.0/16"
	}
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		_, network, _ = net.ParseCIDR("10.42.0.0/16")
	}
	return network
}

func workloadOf(namespace, name, kind string, template corev1.PodTemplateSpec) *WorkloadInfo {
	spec := template.Spec
	w := &WorkloadInfo{
		Namespace: namespace, Name: name, Kind: kind, Labels: template.Labels,
		ServiceAccount: spec.ServiceAccountName,
		HostNetwork:    spec.HostNetwork, HostPID: spec.HostPID,
	}
	if w.ServiceAccount == "" {
		w.ServiceAccount = "default"
	}
	secrets, volumes := map[string]bool{}, map[string]bool{}
	for _, volume := range spec.Volumes {
		switch {
		case volume.Secret != nil:
			secrets[volume.Secret.SecretName] = true
		case volume.PersistentVolumeClaim != nil:
			volumes[volume.PersistentVolumeClaim.ClaimName] = true
		case volume.HostPath != nil:
			w.HostPaths = append(w.HostPaths, volume.HostPath.Path)
		case volume.Projected != nil:
			for _, source := range volume.Projected.Sources {
				if source.Secret != nil {
					secrets[source.Secret.Name] = true
				}
			}
		}
	}
	caps := map[string]bool{}
	for _, container := range append(append([]corev1.Container(nil), spec.Containers...), spec.InitContainers...) {
		for _, env := range container.Env {
			if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil {
				secrets[env.ValueFrom.SecretKeyRef.Name] = true
			}
		}
		for _, from := range container.EnvFrom {
			if from.SecretRef != nil {
				secrets[from.SecretRef.Name] = true
			}
		}
		if sc := container.SecurityContext; sc != nil {
			if sc.Privileged != nil && *sc.Privileged {
				w.Privileged = true
			}
			if sc.Capabilities != nil {
				for _, c := range sc.Capabilities.Add {
					caps[string(c)] = true
				}
			}
		}
	}
	w.Secrets, w.Volumes, w.AddedCaps = sortedKeys(secrets), sortedKeys(volumes), sortedKeys(caps)
	return w
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// tokenMounted applies the rules for automountServiceAccountToken: the pod
// setting wins, then the service account's; the default is to mount.
func tokenMounted(podSetting *bool, accounts map[string]*bool, namespace, account string) bool {
	if podSetting != nil {
		return *podSetting
	}
	if setting := accounts[namespace+"/"+account]; setting != nil {
		return *setting
	}
	return true
}

// collectSnapshot reads everything the graph needs. Workloads, Services and
// Ingresses are required; NetworkPolicies, RBAC and IngressRoutes are added
// when readable.
func collectSnapshot(ctx context.Context, c *Client) (*Snapshot, error) {
	opts := metav1.ListOptions{}
	apps := c.clientset.AppsV1()
	snapshot := &Snapshot{Workloads: map[string]*WorkloadInfo{}, NamespaceLabels: map[string]map[string]string{}, Permissions: map[string][]Permission{}, PodCIDR: podCIDR()}
	type templated struct {
		namespace, name, kind string
		template              corev1.PodTemplateSpec
	}
	var all []templated
	deployments, err := apps.Deployments(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return nil, err
	}
	for _, d := range deployments.Items {
		all = append(all, templated{d.Namespace, d.Name, "Deployment", d.Spec.Template})
	}
	statefulSets, err := apps.StatefulSets(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return nil, err
	}
	for _, s := range statefulSets.Items {
		all = append(all, templated{s.Namespace, s.Name, "StatefulSet", s.Spec.Template})
	}
	daemonSets, err := apps.DaemonSets(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return nil, err
	}
	for _, d := range daemonSets.Items {
		all = append(all, templated{d.Namespace, d.Name, "DaemonSet", d.Spec.Template})
	}

	accounts := map[string]*bool{}
	if list, err := c.clientset.CoreV1().ServiceAccounts(metav1.NamespaceAll).List(ctx, opts); err == nil {
		for _, sa := range list.Items {
			accounts[sa.Namespace+"/"+sa.Name] = sa.AutomountServiceAccountToken
		}
	}
	for _, t := range all {
		w := workloadOf(t.namespace, t.name, t.kind, t.template)
		w.TokenMounted = tokenMounted(t.template.Spec.AutomountServiceAccountToken, accounts, t.namespace, w.ServiceAccount)
		snapshot.Workloads[w.Key()] = w
	}
	if list, err := c.clientset.CoreV1().Namespaces().List(ctx, opts); err == nil {
		for _, ns := range list.Items {
			snapshot.NamespaceLabels[ns.Name] = ns.Labels
		}
	}
	if list, err := c.clientset.NetworkingV1().NetworkPolicies(metav1.NamespaceAll).List(ctx, opts); err == nil {
		snapshot.NetworkPolicies = list.Items
	}
	snapshot.Permissions = dangerousPermissions(ctx, c)
	return snapshot, nil
}

// attachRoutes records the Ingresses and IngressRoutes that reach each
// workload (through a Service selecting its pods).
func attachRoutes(ctx context.Context, c *Client, snapshot *Snapshot, services []corev1.Service, ingresses []networkingv1.Ingress) {
	selected := func(namespace, serviceName string) []*WorkloadInfo {
		var result []*WorkloadInfo
		for _, svc := range services {
			if svc.Namespace != namespace || svc.Name != serviceName || len(svc.Spec.Selector) == 0 {
				continue
			}
			selector := labels.SelectorFromSet(svc.Spec.Selector)
			for _, w := range snapshot.Workloads {
				if w.Namespace == namespace && selector.Matches(labels.Set(w.Labels)) {
					result = append(result, w)
				}
			}
		}
		return result
	}
	for _, ing := range ingresses {
		middlewares := splitList(ing.Annotations["traefik.ingress.kubernetes.io/router.middlewares"])
		route := Route{Kind: "Ingress", Name: ing.Namespace + "/" + ing.Name, Middlewares: middlewares, Gated: isGated(middlewares, ing.Annotations), LANOnly: isLANOnly(middlewares, ing.Annotations)}
		backends := map[string]bool{}
		if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
			backends[ing.Spec.DefaultBackend.Service.Name] = true
		}
		for _, rule := range ing.Spec.Rules {
			if rule.Host != "" {
				route.Hosts = append(route.Hosts, rule.Host)
			}
			if rule.HTTP == nil {
				continue
			}
			for _, path := range rule.HTTP.Paths {
				if path.Backend.Service != nil {
					backends[path.Backend.Service.Name] = true
				}
			}
		}
		for name := range backends {
			for _, w := range selected(ing.Namespace, name) {
				w.Routes = append(w.Routes, route)
			}
		}
	}
	if c.dynamic == nil {
		return
	}
	list, err := c.dynamic.Resource(ingressRouteGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return
	}
	for _, item := range list.Items {
		routes, _, _ := unstructured.NestedSlice(item.Object, "spec", "routes")
		for _, raw := range routes {
			r, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			var middlewares []string
			mws, _, _ := unstructured.NestedSlice(r, "middlewares")
			for _, m := range mws {
				if mm, ok := m.(map[string]interface{}); ok {
					middlewares = append(middlewares, stringValue(mm["name"]))
				}
			}
			match, _, _ := unstructured.NestedString(r, "match")
			route := Route{Kind: "IngressRoute", Name: item.GetNamespace() + "/" + item.GetName(), Middlewares: middlewares, Gated: isGated(middlewares, nil), LANOnly: isLANOnly(middlewares, nil)}
			if match != "" {
				route.Hosts = []string{match}
			}
			svcs, _, _ := unstructured.NestedSlice(r, "services")
			for _, s := range svcs {
				sm, ok := s.(map[string]interface{})
				if !ok {
					continue
				}
				namespace := item.GetNamespace()
				if ns := stringValue(sm["namespace"]); ns != "" {
					namespace = ns
				}
				for _, w := range selected(namespace, stringValue(sm["name"])) {
					w.Routes = append(w.Routes, route)
				}
			}
		}
	}
}

func splitList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// dangerousPermissions maps service accounts to the RBAC capabilities that
// let an attacker holding their token take more of the cluster.
func dangerousPermissions(ctx context.Context, c *Client) map[string][]Permission {
	result := map[string][]Permission{}
	rbac := c.clientset.RbacV1()
	clusterRoles := map[string][]rbacv1.PolicyRule{}
	if list, err := rbac.ClusterRoles().List(ctx, metav1.ListOptions{}); err == nil {
		for _, role := range list.Items {
			clusterRoles[role.Name] = role.Rules
		}
	} else {
		return result
	}
	roles := map[string][]rbacv1.PolicyRule{}
	if list, err := rbac.Roles(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		for _, role := range list.Items {
			roles[role.Namespace+"/"+role.Name] = role.Rules
		}
	}
	add := func(subjects []rbacv1.Subject, bindingNamespace string, rules []rbacv1.PolicyRule, scope, via string) {
		for _, subject := range subjects {
			if subject.Kind != "ServiceAccount" {
				continue
			}
			namespace := subject.Namespace
			if namespace == "" {
				namespace = bindingNamespace
			}
			key := namespace + "/" + subject.Name
			for _, capability := range ruleCapabilities(rules) {
				result[key] = append(result[key], Permission{Capability: capability, Scope: scope, Via: via})
			}
		}
	}
	if list, err := rbac.ClusterRoleBindings().List(ctx, metav1.ListOptions{}); err == nil {
		for _, binding := range list.Items {
			add(binding.Subjects, "", clusterRoles[binding.RoleRef.Name], "cluster", "ClusterRole "+binding.RoleRef.Name)
		}
	}
	if list, err := rbac.RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		for _, binding := range list.Items {
			rules := roles[binding.Namespace+"/"+binding.RoleRef.Name]
			if binding.RoleRef.Kind == "ClusterRole" {
				rules = clusterRoles[binding.RoleRef.Name]
			}
			add(binding.Subjects, binding.Namespace, rules, binding.Namespace, binding.RoleRef.Kind+" "+binding.RoleRef.Name)
		}
	}
	return result
}

func ruleCapabilities(rules []rbacv1.PolicyRule) []string {
	found := map[string]bool{}
	has := func(list []string, values ...string) bool {
		for _, item := range list {
			if item == "*" {
				return true
			}
			for _, value := range values {
				if item == value {
					return true
				}
			}
		}
		return false
	}
	for _, rule := range rules {
		core := has(rule.APIGroups, "")
		switch {
		case has(rule.APIGroups, "*") && has(rule.Resources, "*") && has(rule.Verbs, "*"):
			found["cluster-admin"] = true
		}
		if core && has(rule.Resources, "secrets") && has(rule.Verbs, "get", "list", "watch") {
			found["read-secrets"] = true
		}
		if (core && has(rule.Resources, "pods") && has(rule.Verbs, "create")) ||
			(has(rule.APIGroups, "apps", "batch") && has(rule.Resources, "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs") && has(rule.Verbs, "create", "patch", "update")) {
			found["create-pods"] = true
		}
		if core && has(rule.Resources, "pods/exec", "pods/attach") && has(rule.Verbs, "create", "get") {
			found["exec-pods"] = true
		}
		if core && has(rule.Resources, "nodes/proxy") && has(rule.Verbs, "get", "create") {
			found["node-proxy"] = true
		}
		if has(rule.APIGroups, "rbac.authorization.k8s.io") && has(rule.Verbs, "escalate", "bind") {
			found["escalate"] = true
		}
		if has(rule.Verbs, "impersonate") && has(rule.Resources, "users", "groups", "serviceaccounts") {
			found["impersonate"] = true
		}
	}
	return sortedKeys(found)
}

// CanConnect evaluates the NetworkPolicies for a connection from one
// workload's pods to another's (any port): egress of the source and ingress
// of the destination must both allow it. ipBlocks count for pods when they
// contain the pod network and do not except it.
func (s *Snapshot) CanConnect(from, to *WorkloadInfo) bool {
	return s.allowed(from, to, networkingv1.PolicyTypeEgress) && s.allowed(to, from, networkingv1.PolicyTypeIngress)
}

func (s *Snapshot) allowed(subject, peer *WorkloadInfo, direction networkingv1.PolicyType) bool {
	selected := false
	for _, policy := range s.NetworkPolicies {
		if policy.Namespace != subject.Namespace || !hasPolicyType(policy, direction) {
			continue
		}
		selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
		if err != nil || !selector.Matches(labels.Set(subject.Labels)) {
			continue
		}
		selected = true
		var peers [][]networkingv1.NetworkPolicyPeer
		if direction == networkingv1.PolicyTypeEgress {
			for _, rule := range policy.Spec.Egress {
				peers = append(peers, rule.To)
			}
		} else {
			for _, rule := range policy.Spec.Ingress {
				peers = append(peers, rule.From)
			}
		}
		for _, rulePeers := range peers {
			if len(rulePeers) == 0 {
				return true
			}
			for _, p := range rulePeers {
				if s.peerMatches(policy.Namespace, p, peer) {
					return true
				}
			}
		}
	}
	return !selected
}

func hasPolicyType(policy networkingv1.NetworkPolicy, direction networkingv1.PolicyType) bool {
	if len(policy.Spec.PolicyTypes) == 0 {
		return direction == networkingv1.PolicyTypeIngress || len(policy.Spec.Egress) > 0
	}
	for _, t := range policy.Spec.PolicyTypes {
		if t == direction {
			return true
		}
	}
	return false
}

func (s *Snapshot) peerMatches(policyNamespace string, p networkingv1.NetworkPolicyPeer, peer *WorkloadInfo) bool {
	if p.IPBlock != nil {
		_, block, err := net.ParseCIDR(p.IPBlock.CIDR)
		if err != nil || !block.Contains(s.PodCIDR.IP) {
			return false
		}
		for _, except := range p.IPBlock.Except {
			if _, ex, err := net.ParseCIDR(except); err == nil && ex.Contains(s.PodCIDR.IP) {
				return false
			}
		}
		return true
	}
	if p.NamespaceSelector != nil {
		selector, err := metav1.LabelSelectorAsSelector(p.NamespaceSelector)
		if err != nil || !selector.Matches(labels.Set(s.NamespaceLabels[peer.Namespace])) {
			return false
		}
	} else if peer.Namespace != policyNamespace {
		return false
	}
	if p.PodSelector != nil {
		selector, err := metav1.LabelSelectorAsSelector(p.PodSelector)
		if err != nil || !selector.Matches(labels.Set(peer.Labels)) {
			return false
		}
	}
	return true
}
