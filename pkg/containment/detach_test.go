package containment

import (
	"context"
	"testing"

	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func detachFixture() (*corev1.Pod, *corev1.Service, *corev1.Service) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-1",
			Namespace: "ztre-test",
			Labels:    map[string]string{"app": "web", "tier": "frontend", "version": "v1"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	selecting := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ztre-test"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "web", "tier": "frontend"}},
	}
	other := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "ztre-test"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "database"}},
	}
	return pod, selecting, other
}

func TestQuarantine_DetachesFromSelectingServices(t *testing.T) {
	pod, selecting, other := detachFixture()
	client := fake.NewSimpleClientset(pod, selecting, other)
	logger, _ := zap.NewDevelopment()
	ex := NewExecutor(client, logger)

	if err := ex.Quarantine(context.Background(), "ztre-test", "web-1", 85); err != nil {
		t.Fatalf("quarantine: %v", err)
	}

	got, _ := client.CoreV1().Pods("ztre-test").Get(context.Background(), "web-1", metav1.GetOptions{})
	if got.Labels[QuarantineLabelKey] != QuarantineLabelValue {
		t.Fatalf("quarantine label missing: %v", got.Labels)
	}
	for _, key := range []string{"app", "tier"} {
		if _, ok := got.Labels[key]; ok {
			t.Errorf("selector label %q should be removed, labels=%v", key, got.Labels)
		}
	}
	if got.Labels["version"] != "v1" {
		t.Errorf("non-selector label must be kept, labels=%v", got.Labels)
	}
	if want := `{"app":"web","tier":"frontend"}`; got.Annotations[AnnotationOriginalLabels] != want {
		t.Errorf("original labels annotation = %q, want %q", got.Annotations[AnnotationOriginalLabels], want)
	}
	if got.Status.Phase != corev1.PodRunning {
		t.Errorf("pod must keep running, phase=%s", got.Status.Phase)
	}
}

func TestUnquarantine_RestoresServiceLabels(t *testing.T) {
	pod, selecting, other := detachFixture()
	client := fake.NewSimpleClientset(pod, selecting, other)
	logger, _ := zap.NewDevelopment()
	ex := NewExecutor(client, logger)

	if err := ex.Quarantine(context.Background(), "ztre-test", "web-1", 85); err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	if err := ex.Unquarantine(context.Background(), "ztre-test", "web-1", "analysis done"); err != nil {
		t.Fatalf("unquarantine: %v", err)
	}

	got, _ := client.CoreV1().Pods("ztre-test").Get(context.Background(), "web-1", metav1.GetOptions{})
	if _, ok := got.Labels[QuarantineLabelKey]; ok {
		t.Errorf("quarantine label should be removed, labels=%v", got.Labels)
	}
	if got.Labels["app"] != "web" || got.Labels["tier"] != "frontend" || got.Labels["version"] != "v1" {
		t.Errorf("labels not restored: %v", got.Labels)
	}
	if _, ok := got.Annotations[AnnotationOriginalLabels]; ok {
		t.Errorf("original labels annotation should be cleared")
	}
}

func TestQuarantine_ServiceLookupFailureFailsOpen(t *testing.T) {
	pod, selecting, _ := detachFixture()
	client := fake.NewSimpleClientset(pod, selecting)
	client.PrependReactor("list", "services", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, k8serrors.NewForbidden(schema.GroupResource{Resource: "services"}, "", nil)
	})
	logger, _ := zap.NewDevelopment()
	ex := NewExecutor(client, logger)

	if err := ex.Quarantine(context.Background(), "ztre-test", "web-1", 85); err != nil {
		t.Fatalf("quarantine must still succeed when service lookup is forbidden: %v", err)
	}
	got, _ := client.CoreV1().Pods("ztre-test").Get(context.Background(), "web-1", metav1.GetOptions{})
	if got.Labels[QuarantineLabelKey] != QuarantineLabelValue {
		t.Fatalf("quarantine label missing: %v", got.Labels)
	}
	if got.Labels["app"] != "web" {
		t.Errorf("labels must be untouched when lookup fails: %v", got.Labels)
	}
}

func TestQuarantine_NoSelectingServiceKeepsLabels(t *testing.T) {
	pod, _, other := detachFixture()
	client := fake.NewSimpleClientset(pod, other)
	logger, _ := zap.NewDevelopment()
	ex := NewExecutor(client, logger)

	if err := ex.Quarantine(context.Background(), "ztre-test", "web-1", 85); err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	got, _ := client.CoreV1().Pods("ztre-test").Get(context.Background(), "web-1", metav1.GetOptions{})
	if got.Labels["app"] != "web" || got.Labels["tier"] != "frontend" {
		t.Errorf("labels must be kept when no service selects the pod: %v", got.Labels)
	}
	if _, ok := got.Annotations[AnnotationOriginalLabels]; ok {
		t.Errorf("no original labels annotation expected")
	}
}
