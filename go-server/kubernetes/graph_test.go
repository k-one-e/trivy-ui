package kubernetes

import (
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func policy(name string, selector map[string]string, types []networkingv1.PolicyType, egress []networkingv1.NetworkPolicyEgressRule, ingress []networkingv1.NetworkPolicyIngressRule) networkingv1.NetworkPolicy {
	return networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name},
		Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: selector}, PolicyTypes: types, Egress: egress, Ingress: ingress},
	}
}

func TestCanConnectFollowsNetworkPolicies(t *testing.T) {
	app := &WorkloadInfo{Namespace: "default", Name: "app", Labels: map[string]string{"app": "app"}}
	db := &WorkloadInfo{Namespace: "default", Name: "db", Labels: map[string]string{"app": "db"}}
	other := &WorkloadInfo{Namespace: "default", Name: "other", Labels: map[string]string{"app": "other"}}
	snapshot := &Snapshot{PodCIDR: podCIDR(), NamespaceLabels: map[string]map[string]string{"default": {"kubernetes.io/metadata.name": "default"}}}

	if !snapshot.CanConnect(other, db) {
		t.Fatal("without policies everything connects")
	}
	egress := networkingv1.PolicyTypeEgress
	ingress := networkingv1.PolicyTypeIngress
	snapshot.NetworkPolicies = []networkingv1.NetworkPolicy{
		// Internet only: the pod network is excepted.
		policy("egress-baseline", nil, []networkingv1.PolicyType{egress}, []networkingv1.NetworkPolicyEgressRule{{
			To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"10.0.0.0/8"}}}},
		}}, nil),
		policy("egress-app", map[string]string{"app": "app"}, []networkingv1.PolicyType{egress}, []networkingv1.NetworkPolicyEgressRule{{
			To: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}}},
		}}, nil),
		policy("db-ingress", map[string]string{"app": "db"}, []networkingv1.PolicyType{ingress}, nil, []networkingv1.NetworkPolicyIngressRule{{
			From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "app"}}}},
		}}),
	}
	if !snapshot.CanConnect(app, db) {
		t.Error("app -> db is allowed by egress-app and db-ingress")
	}
	if snapshot.CanConnect(other, db) {
		t.Error("other -> db: egress-baseline excepts the pod network")
	}
	if snapshot.CanConnect(app, other) {
		t.Error("app -> other: no egress rule allows it")
	}
}

func TestRuleCapabilities(t *testing.T) {
	got := ruleCapabilities([]rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}},
		{APIGroups: []string{""}, Resources: []string{"nodes/proxy"}, Verbs: []string{"get"}},
		{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"*"}},
	})
	if len(got) != 2 || got[0] != "node-proxy" || got[1] != "read-secrets" {
		t.Errorf("capabilities = %v", got)
	}
	if got := ruleCapabilities([]rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}); len(got) == 0 || got[0] != "cluster-admin" {
		t.Errorf("wildcard = %v", got)
	}
}

func TestApplyRouteExposure(t *testing.T) {
	snapshot := &Snapshot{Workloads: map[string]*WorkloadInfo{
		"default/photos": {Namespace: "default", Name: "photos", Routes: []Route{{LANOnly: true}}},
		"default/app":    {Namespace: "default", Name: "app", Routes: []Route{{LANOnly: true}, {Gated: true}}},
		"default/media":  {Namespace: "default", Name: "media", Routes: []Route{{Gated: true}, {}}},
	}}
	exposure := map[string]string{"default/photos": ExposureInternet, "default/app": ExposureInternet, "default/media": ExposureInternet}
	applyRouteExposure(exposure, snapshot)
	want := map[string]string{"default/photos": ExposureLAN, "default/app": ExposureInternetGated, "default/media": ExposureInternet}
	for key, level := range want {
		if exposure[key] != level {
			t.Errorf("%s = %q, want %q", key, exposure[key], level)
		}
	}
}

func TestIsGated(t *testing.T) {
	if !isGated([]string{"default-authelia-cookie@kubernetescrd"}, nil) || isGated([]string{"default-strip-remote-user@kubernetescrd"}, nil) {
		t.Error("authelia middlewares gate, strip-remote-user does not")
	}
}
