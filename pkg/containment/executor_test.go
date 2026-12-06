package containment

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestQuarantine_SuccessfulPatch(t *testing.T) {
	// Create mock pod in namespace "ztre-test"
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "vulnerable-web",
			Namespace: "ztre-test",
			Labels: map[string]string{
				"app": "frontend",
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
		},
	}

	fakeClient := fake.NewSimpleClientset(pod)
	logger, _ := zap.NewDevelopment()
	executor := NewExecutor(fakeClient, logger)

	err := executor.Quarantine(context.Background(), "ztre-test", "vulnerable-web", 85.0)
	if err != nil {
		t.Fatalf("expected successful quarantine, got error: %v", err)
	}

	// Fetch updated pod from fake client
	updatedPod, err := fakeClient.CoreV1().Pods("ztre-test").Get(context.Background(), "vulnerable-web", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to fetch updated pod: %v", err)
	}

	// Verify quarantine label exists
	val, ok := updatedPod.Labels[QuarantineLabelKey]
	if !ok || val != QuarantineLabelValue {
		t.Errorf("expected label %s=%s, got %s (exists=%v)", QuarantineLabelKey, QuarantineLabelValue, val, ok)
	}

	// Verify original label wasn't wiped out (merge patch preservation)
	if updatedPod.Labels["app"] != "frontend" {
		t.Errorf("expected original label 'app: frontend' to be preserved, got %s", updatedPod.Labels["app"])
	}
}

func TestQuarantine_PodNotFound(t *testing.T) {
	fakeClient := fake.NewSimpleClientset()
	logger := zap.NewNop()
	executor := NewExecutor(fakeClient, logger)

	err := executor.Quarantine(context.Background(), "ztre-test", "nonexistent-pod", 90.0)
	if err == nil {
		t.Fatalf("expected error when pod does not exist, got nil")
	}
}

// TestSafety_NoProcessKillInCodebase verifies PRD NFR-01: Zero process kill commands
// exist in the ZTRE agent codebase (only network quarantine label patching allowed).
func TestSafety_NoProcessKillInCodebase(t *testing.T) {
	rootPath := "../../"

	forbiddenPatterns := []string{
		"syscall.SIGKILL",
		"SIGKILL",
		"syscall.Kill",
		"unix.Kill",
		"os.Kill",
	}

	err := filepath.Walk(rootPath, func(path string, info fs.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			name := info.Name()
			if name == ".git" || name == "bin" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}

		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		// Skip this test file itself so checking forbidden words doesn't fail
		if strings.HasSuffix(path, "executor_test.go") {
			return nil
		}

		content, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}

		for _, forbidden := range forbiddenPatterns {
			if strings.Contains(string(content), forbidden) {
				t.Errorf("CRITICAL SAFETY VIOLATION (NFR-01): File %s contains forbidden process-kill construct %q", path, forbidden)
			}
		}
		return nil
	})

	if err != nil {
		t.Fatalf("failed to scan codebase for safety: %v", err)
	}
}

// TestQuarantine_Idempotent verifies that patching an already-quarantined pod
// (label already present) succeeds without error.
func TestQuarantine_Idempotent(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "already-quarantined",
			Namespace: "ztre-test",
			Labels: map[string]string{
				"app":               "frontend",
				QuarantineLabelKey: QuarantineLabelValue, // already quarantined
			},
		},
	}
	fakeClient := fake.NewSimpleClientset(pod)
	executor := NewExecutor(fakeClient, zap.NewNop())

	// First call
	if err := executor.Quarantine(context.Background(), "ztre-test", "already-quarantined", 85.0); err != nil {
		t.Fatalf("first quarantine should succeed: %v", err)
	}
	// Second call — idempotent
	if err := executor.Quarantine(context.Background(), "ztre-test", "already-quarantined", 90.0); err != nil {
		t.Fatalf("idempotent quarantine should succeed: %v", err)
	}
}

// TestQuarantine_ContextCancelled verifies that a cancelled context causes
// Quarantine to return an error promptly (no hang inside retry loop).
func TestQuarantine_ContextCancelled(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ctx-test", Namespace: "ztre-test",
			Labels: map[string]string{"app": "frontend"},
		},
	}
	fakeClient := fake.NewSimpleClientset(pod)
	executor := NewExecutor(fakeClient, zap.NewNop())

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	// The fake client may or may not honour context cancellation but Quarantine
	// must return (not hang) — and the fake client does return immediately.
	// This test guards against future changes to real client behaviour.
	done := make(chan error, 1)
	go func() {
		done <- executor.Quarantine(ctx, "ztre-test", "ctx-test", 85.0)
	}()
	select {
	case <-done:
		// returned — acceptable (fake ignores ctx cancellation, patch succeeds)
	case <-time.After(3 * time.Second):
		t.Fatal("Quarantine hung on cancelled context")
	}
}

func TestQuarantine_DeduplicationCache(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "dedup-test",
			Namespace: "ztre-test",
			Labels:    map[string]string{"app": "frontend"},
		},
	}
	fakeClient := fake.NewSimpleClientset(pod)
	var patchCount int32
	fakeClient.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&patchCount, 1)
		return false, nil, nil
	})

	executor := NewExecutor(fakeClient, zap.NewNop())

	// First call should execute patch
	if err := executor.Quarantine(context.Background(), "ztre-test", "dedup-test", 80.0); err != nil {
		t.Fatalf("first call failed: %v", err)
	}
	if atomic.LoadInt32(&patchCount) != 1 {
		t.Fatalf("expected 1 patch call, got %d", atomic.LoadInt32(&patchCount))
	}
	if !executor.IsQuarantined("ztre-test", "dedup-test") {
		t.Fatal("expected pod to be tracked in quarantine cache")
	}

	// Subsequent calls should hit cache and NOT invoke K8s API patch
	for i := 0; i < 5; i++ {
		if err := executor.Quarantine(context.Background(), "ztre-test", "dedup-test", 85.0); err != nil {
			t.Fatalf("cached call %d failed: %v", i, err)
		}
	}
	if atomic.LoadInt32(&patchCount) != 1 {
		t.Fatalf("expected patchCount to remain 1 after cached calls, got %d", atomic.LoadInt32(&patchCount))
	}
}

func TestQuarantine_ConflictRetried(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "conflict-test",
			Namespace: "ztre-test",
			Labels:    map[string]string{"app": "frontend"},
		},
	}
	fakeClient := fake.NewSimpleClientset(pod)
	var attempts int32
	fakeClient.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		att := atomic.AddInt32(&attempts, 1)
		if att < 3 {
			return true, nil, k8serrors.NewConflict(schema.GroupResource{Resource: "pods"}, "conflict-test", nil)
		}
		return false, nil, nil
	})

	executor := NewExecutor(fakeClient, zap.NewNop())
	err := executor.Quarantine(context.Background(), "ztre-test", "conflict-test", 85.0)
	if err != nil {
		t.Fatalf("expected retry on conflict to eventually succeed, got: %v", err)
	}
	if atomic.LoadInt32(&attempts) != 3 {
		t.Fatalf("expected 3 attempts before conflict resolved, got %d", atomic.LoadInt32(&attempts))
	}
}

func TestQuarantine_ConcurrentDeduplication(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "concurrent-dedup",
			Namespace: "ztre-test",
			Labels:    map[string]string{"app": "frontend"},
		},
	}
	fakeClient := fake.NewSimpleClientset(pod)
	var patchCount int32
	fakeClient.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&patchCount, 1)
		time.Sleep(10 * time.Millisecond) // simulate network latency
		return false, nil, nil
	})

	executor := NewExecutor(fakeClient, zap.NewNop())

	const workers = 20
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			_ = executor.Quarantine(context.Background(), "ztre-test", "concurrent-dedup", 85.0)
		}()
	}
	wg.Wait()

	if atomic.LoadInt32(&patchCount) != 1 {
		t.Fatalf("expected exactly 1 API patch call under concurrent quarantine, got %d", atomic.LoadInt32(&patchCount))
	}
}

func TestQuarantineWithContext_ForensicAnnotations(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "forensic-pod",
			Namespace: "ztre-test",
			UID:       k8stypes.UID("uid-forensic-1"),
			Labels:    map[string]string{"app": "api"},
		},
	}
	fakeClient := fake.NewSimpleClientset(pod)
	executor := NewExecutor(fakeClient, zap.NewNop())

	err := executor.QuarantineWithContext(context.Background(), QuarantineRequest{
		Namespace:      "ztre-test",
		PodName:        "forensic-pod",
		RiskScore:      92.5,
		Classification: "ANOMALOUS",
		TriggerBinary:  "/bin/nc",
		ParentBinary:   "/usr/sbin/nginx",
		TriggerPID:     4242,
		Reason:         "reverse shell detected",
	})
	if err != nil {
		t.Fatalf("QuarantineWithContext failed: %v", err)
	}

	updated, err := fakeClient.CoreV1().Pods("ztre-test").Get(context.Background(), "forensic-pod", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get pod failed: %v", err)
	}
	if updated.Labels[QuarantineLabelKey] != QuarantineLabelValue {
		t.Fatalf("expected quarantine label, got %v", updated.Labels)
	}
	if updated.Annotations[AnnotationQuarantinedAt] == "" {
		t.Error("expected ztre/quarantined-at annotation")
	}
	if updated.Annotations[AnnotationRiskScore] != "92.5" {
		t.Errorf("expected risk score 92.5, got %q", updated.Annotations[AnnotationRiskScore])
	}
	if updated.Annotations[AnnotationClassification] != "ANOMALOUS" {
		t.Errorf("expected classification ANOMALOUS, got %q", updated.Annotations[AnnotationClassification])
	}
	if updated.Annotations[AnnotationTriggerBinary] != "/bin/nc" {
		t.Errorf("expected trigger binary /bin/nc, got %q", updated.Annotations[AnnotationTriggerBinary])
	}
	if updated.Annotations[AnnotationTriggerParent] != "/usr/sbin/nginx" {
		t.Errorf("expected trigger parent /usr/sbin/nginx, got %q", updated.Annotations[AnnotationTriggerParent])
	}
	if updated.Annotations[AnnotationTriggerPID] != "4242" {
		t.Errorf("expected trigger pid 4242, got %q", updated.Annotations[AnnotationTriggerPID])
	}
	if updated.Annotations[AnnotationReason] != "reverse shell detected" {
		t.Errorf("expected reason annotation, got %q", updated.Annotations[AnnotationReason])
	}
	if executor.QuarantinedCount() != 1 {
		t.Errorf("expected QuarantinedCount=1, got %d", executor.QuarantinedCount())
	}
}

func TestUnquarantine_RemovesLabelAndEvictsCache(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "release-pod",
			Namespace: "ztre-test",
			UID:       k8stypes.UID("uid-release-1"),
			Labels:    map[string]string{"app": "web"},
		},
	}
	fakeClient := fake.NewSimpleClientset(pod)
	var patchCalls int32
	fakeClient.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&patchCalls, 1)
		return false, nil, nil
	})

	executor := NewExecutor(fakeClient, zap.NewNop())

	if err := executor.Quarantine(context.Background(), "ztre-test", "release-pod", 85.0); err != nil {
		t.Fatalf("quarantine failed: %v", err)
	}
	if !executor.IsQuarantined("ztre-test", "release-pod") {
		t.Fatal("expected pod to be quarantined")
	}

	if err := executor.Unquarantine(context.Background(), "ztre-test", "release-pod", "analyst cleared"); err != nil {
		t.Fatalf("unquarantine failed: %v", err)
	}
	if executor.IsQuarantined("ztre-test", "release-pod") {
		t.Fatal("expected pod to be evicted from quarantine cache after Unquarantine")
	}
	if executor.QuarantinedCount() != 0 {
		t.Fatalf("expected QuarantinedCount=0, got %d", executor.QuarantinedCount())
	}

	updated, err := fakeClient.CoreV1().Pods("ztre-test").Get(context.Background(), "release-pod", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get pod failed: %v", err)
	}
	if _, exists := updated.Labels[QuarantineLabelKey]; exists {
		t.Fatalf("expected quarantine label to be removed, still present: %v", updated.Labels)
	}
	if updated.Labels["app"] != "web" {
		t.Fatalf("expected unrelated label app=web preserved, got %v", updated.Labels)
	}
	if updated.Annotations[AnnotationReleasedAt] == "" {
		t.Error("expected ztre/released-at annotation")
	}
	if updated.Annotations[AnnotationReleaseReason] != "analyst cleared" {
		t.Errorf("expected release reason 'analyst cleared', got %q", updated.Annotations[AnnotationReleaseReason])
	}

	// Re-quarantining the same pod must issue a fresh patch now that cache was evicted.
	if err := executor.Quarantine(context.Background(), "ztre-test", "release-pod", 95.0); err != nil {
		t.Fatalf("re-quarantine failed: %v", err)
	}
	if atomic.LoadInt32(&patchCalls) != 3 {
		t.Fatalf("expected 3 patch calls (quarantine, unquarantine, re-quarantine), got %d", atomic.LoadInt32(&patchCalls))
	}
}

func TestQuarantineWithContext_PodUIDReplacement(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "stateful-0",
			Namespace: "ztre-test",
			UID:       k8stypes.UID("uid-old"),
			Labels:    map[string]string{"app": "db"},
		},
	}
	fakeClient := fake.NewSimpleClientset(pod)
	var patchCalls int32
	fakeClient.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&patchCalls, 1)
		return false, nil, nil
	})

	executor := NewExecutor(fakeClient, zap.NewNop())

	if err := executor.QuarantineWithContext(context.Background(), QuarantineRequest{
		Namespace: "ztre-test", PodName: "stateful-0", PodUID: "uid-old", RiskScore: 80.0,
	}); err != nil {
		t.Fatalf("first quarantine failed: %v", err)
	}

	// Same pod UID -> deduplicated
	if err := executor.QuarantineWithContext(context.Background(), QuarantineRequest{
		Namespace: "ztre-test", PodName: "stateful-0", PodUID: "uid-old", RiskScore: 85.0,
	}); err != nil {
		t.Fatalf("dedup quarantine failed: %v", err)
	}
	if atomic.LoadInt32(&patchCalls) != 1 {
		t.Fatalf("expected 1 patch for same UID, got %d", atomic.LoadInt32(&patchCalls))
	}

	// Recreated pod with same name but new UID -> must patch again
	if err := executor.QuarantineWithContext(context.Background(), QuarantineRequest{
		Namespace: "ztre-test", PodName: "stateful-0", PodUID: "uid-new", RiskScore: 90.0,
	}); err != nil {
		t.Fatalf("new UID quarantine failed: %v", err)
	}
	if atomic.LoadInt32(&patchCalls) != 2 {
		t.Fatalf("expected 2 patches after PodUID changed, got %d", atomic.LoadInt32(&patchCalls))
	}
}

func TestStartWatch_HydrationAndEviction(t *testing.T) {
	preQuarantined := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pre-quarantined",
			Namespace: "ztre-test",
			UID:       k8stypes.UID("uid-pre"),
			Labels:    map[string]string{QuarantineLabelKey: QuarantineLabelValue},
		},
	}
	ephemeral := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ephemeral-pod",
			Namespace: "ztre-test",
			UID:       k8stypes.UID("uid-eph-1"),
			Labels:    map[string]string{"app": "worker"},
		},
	}

	fakeClient := fake.NewSimpleClientset(preQuarantined, ephemeral)
	executor := NewExecutor(fakeClient, zap.NewNop())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	watchDone := make(chan error, 1)
	go func() {
		watchDone <- executor.StartWatch(ctx)
	}()

	waitForCondition(t, 3*time.Second, "initial hydration of pre-quarantined pod", func() bool {
		return executor.IsQuarantined("ztre-test", "pre-quarantined")
	})

	// External label removal via Update must evict pre-quarantined from cache
	updatedPre := preQuarantined.DeepCopy()
	delete(updatedPre.Labels, QuarantineLabelKey)
	if _, err := fakeClient.CoreV1().Pods("ztre-test").Update(ctx, updatedPre, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update pod failed: %v", err)
	}
	waitForCondition(t, 3*time.Second, "cache eviction after external label removal", func() bool {
		return !executor.IsQuarantined("ztre-test", "pre-quarantined")
	})

	// Quarantine ephemeral pod, then delete it -> cache must evict
	if err := executor.Quarantine(ctx, "ztre-test", "ephemeral-pod", 88.0); err != nil {
		t.Fatalf("quarantine ephemeral pod failed: %v", err)
	}
	if !executor.IsQuarantined("ztre-test", "ephemeral-pod") {
		t.Fatal("expected ephemeral-pod to be cached")
	}
	if err := fakeClient.CoreV1().Pods("ztre-test").Delete(ctx, "ephemeral-pod", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete pod failed: %v", err)
	}
	waitForCondition(t, 3*time.Second, "cache eviction after pod deletion", func() bool {
		return !executor.IsQuarantined("ztre-test", "ephemeral-pod")
	})

	cancel()
	if err := <-watchDone; err != nil {
		t.Fatalf("StartWatch returned unexpected error: %v", err)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
