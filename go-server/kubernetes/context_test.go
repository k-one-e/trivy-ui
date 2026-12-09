package kubernetes

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestComputeExposure(t *testing.T) {
	templates := []podTemplate{
		{"default", "web", map[string]string{"app": "web"}, false},
		{"default", "db", map[string]string{"app": "db"}, false},
		{"default", "turn", map[string]string{"app": "turn"}, true},
		{"default", "job", map[string]string{"app": "job"}, false},
		{"other", "web", map[string]string{"app": "web"}, false},
	}
	services := []corev1.Service{
		{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "web"}}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "db"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "db"}}},
	}
	ingresses := []networkingv1.Ingress{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web"},
		Spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{{IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{
			Paths: []networkingv1.HTTPIngressPath{{Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "web"}}}},
		}}}}},
	}}
	got := computeExposure(templates, services, ingresses)
	want := map[string]string{"default/web": ExposureInternet, "default/db": ExposureCluster, "default/turn": ExposureNode, "default/job": ExposureNone, "other/web": ExposureNone}
	for key, level := range want {
		if got[key] != level {
			t.Errorf("%s = %q, want %q", key, got[key], level)
		}
	}
}

func TestRunningDigestsMapPodsToWorkloads(t *testing.T) {
	controller := true
	pods := []corev1.Pod{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web-7d9f6b5c4-abcde", Labels: map[string]string{"pod-template-hash": "7d9f6b5c4"},
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-7d9f6b5c4", Controller: &controller}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", ImageID: "docker.io/library/web@sha256:abc"}}},
	}}
	pods[0].Spec.InitContainers = []corev1.Container{{Name: "seed", Image: "docker.io/library/web:1@sha256:def"}}
	pods[0].Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "seed", ImageID: "docker.io/library/web@sha256:def"}}
	digests, pinned := runningDigests(pods)
	if digests["default/web/app"] != "sha256:abc" || digests["default/web/seed"] != "sha256:def" {
		t.Errorf("digests = %v", digests)
	}
	if pinned["default/web/app"] || !pinned["default/web/seed"] {
		t.Errorf("pinned = %v", pinned)
	}
}
