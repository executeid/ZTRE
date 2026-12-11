package containment

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/executeid/ztre/pkg/observability"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/retry"
)

const (
	QuarantineLabelKey   = "ztre/quarantine"
	QuarantineLabelValue = "true"

	AnnotationQuarantinedAt  = "ztre/quarantined-at"
	AnnotationRiskScore      = "ztre/risk-score"
	AnnotationClassification = "ztre/classification"
	AnnotationTriggerBinary  = "ztre/trigger-binary"
	AnnotationTriggerParent  = "ztre/trigger-parent"
	AnnotationTriggerPID     = "ztre/trigger-pid"
	AnnotationReason         = "ztre/reason"
	AnnotationReleasedAt     = "ztre/released-at"
	AnnotationReleaseReason  = "ztre/release-reason"

	defaultAPITimeout    = 5 * time.Second
	defaultInformerSync  = 5 * time.Minute
)

// QuarantineRequest carries the target Pod identity and forensic incident context.
type QuarantineRequest struct {
	Namespace      string
	PodName        string
	PodUID         string
	RiskScore      float64
	Classification string
	TriggerBinary  string
	ParentBinary   string
	TriggerPID     uint32
	Reason         string
}

type quarantineEntry struct {
	podUID        string
	pending       bool
	quarantinedAt time.Time
	riskScore     float64
}

// ContainmentExecutor defines the interface for applying and managing workload containment.
type ContainmentExecutor interface {
	Quarantine(ctx context.Context, namespace, podName string, riskScore float64) error
	QuarantineWithContext(ctx context.Context, req QuarantineRequest) error
	Unquarantine(ctx context.Context, namespace, podName, reason string) error
	StartWatch(ctx context.Context) error
}

// Executor implements automated pod quarantine lifecycle via Kubernetes API label patching
// and Pod informer state synchronization.
// By adding "ztre/quarantine: true" to pod labels, CiliumNetworkPolicy immediately
// drops all ingress and egress network packets without terminating the container process.
type Executor struct {
	client  kubernetes.Interface
	logger  *zap.Logger
	mu      sync.Mutex
	entries map[string]quarantineEntry // key: "namespace/podName"
}

// NewExecutor creates a containment executor with a supplied Kubernetes clientset.
func NewExecutor(client kubernetes.Interface, logger *zap.Logger) *Executor {
	return &Executor{
		client:  client,
		logger:  logger,
		entries: make(map[string]quarantineEntry),
	}
}

// NewInClusterExecutor creates an executor configured for in-cluster DaemonSet execution,
// with graceful fallback to local ~/.kube/config or KUBECONFIG env for local testing.
func NewInClusterExecutor(logger *zap.Logger) (*Executor, error) {
	config, err := rest.InClusterConfig()
	if err != nil {
		kubeconfig := os.Getenv("KUBECONFIG")
		if kubeconfig == "" {
			home, _ := os.UserHomeDir()
			kubeconfig = filepath.Join(home, ".kube", "config")
		}
		var localErr error
		config, localErr = clientcmd.BuildConfigFromFlags("", kubeconfig)
		if localErr != nil {
			return nil, fmt.Errorf("failed to get in-cluster and local k8s config: in-cluster(%w), local(%v)", err, localErr)
		}
		logger.Info("using local kubeconfig for containment executor", zap.String("path", kubeconfig))
	} else {
		logger.Info("using in-cluster serviceaccount for containment executor")
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create k8s clientset: %w", err)
	}

	return NewExecutor(clientset, logger), nil
}

func podCacheKey(namespace, podName string) string {
	return fmt.Sprintf("%s/%s", namespace, podName)
}

// StartWatch runs a Kubernetes Pod informer to hydrate initial quarantine state on startup
// and evict stale deduplication entries when pods are deleted, recreated, or manually un-quarantined.
// It blocks until ctx is canceled.
func (e *Executor) StartWatch(ctx context.Context) error {
	factory := informers.NewSharedInformerFactory(e.client, defaultInformerSync)
	podInformer := factory.Core().V1().Pods().Informer()

	_, err := podInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			if pod, ok := extractPod(obj); ok {
				e.handlePodUpsert(pod)
			}
		},
		UpdateFunc: func(_, newObj interface{}) {
			if pod, ok := extractPod(newObj); ok {
				e.handlePodUpsert(pod)
			}
		},
		DeleteFunc: func(obj interface{}) {
			if pod, ok := extractPod(obj); ok {
				e.handlePodDelete(pod)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("register pod informer handler: %w", err)
	}

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), podInformer.HasSynced) {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("timed out waiting for pod informer cache sync")
	}

	e.logger.Info("containment pod watch synchronized",
		zap.Int("quarantined_pods", e.QuarantinedCount()),
	)

	<-ctx.Done()
	return nil
}

func extractPod(obj interface{}) (*corev1.Pod, bool) {
	if pod, ok := obj.(*corev1.Pod); ok {
		return pod, true
	}
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		if pod, ok := tombstone.Obj.(*corev1.Pod); ok {
			return pod, true
		}
	}
	return nil, false
}

func (e *Executor) handlePodUpsert(pod *corev1.Pod) {
	key := podCacheKey(pod.Namespace, pod.Name)
	uid := string(pod.UID)
	hasLabel := pod.Labels != nil && pod.Labels[QuarantineLabelKey] == QuarantineLabelValue

	e.mu.Lock()
	defer e.mu.Unlock()

	existing, exists := e.entries[key]
	if hasLabel {
		if !exists || existing.pending || existing.podUID != uid {
			e.entries[key] = quarantineEntry{
				podUID:        uid,
				pending:       false,
				quarantinedAt: existing.quarantinedAt,
				riskScore:     existing.riskScore,
			}
			e.syncGaugeLocked()
		}
		return
	}

	// Label is absent on the live pod: evict any confirmed entry (or stale UID).
	if exists && !existing.pending && (existing.podUID == "" || uid == "" || existing.podUID == uid) {
		delete(e.entries, key)
		e.syncGaugeLocked()
		e.logger.Info("pod quarantine label removed externally; evicted from dedup cache",
			zap.String("namespace", pod.Namespace),
			zap.String("pod", pod.Name),
			zap.String("uid", uid),
		)
	}
}

func (e *Executor) handlePodDelete(pod *corev1.Pod) {
	key := podCacheKey(pod.Namespace, pod.Name)
	uid := string(pod.UID)

	e.mu.Lock()
	defer e.mu.Unlock()

	existing, exists := e.entries[key]
	if !exists {
		return
	}
	if existing.podUID == "" || uid == "" || existing.podUID == uid {
		delete(e.entries, key)
		e.syncGaugeLocked()
		e.logger.Debug("pod deleted; evicted from quarantine cache",
			zap.String("namespace", pod.Namespace),
			zap.String("pod", pod.Name),
			zap.String("uid", uid),
		)
	}
}

// Quarantine applies the quarantine label to the target Pod using StrategicMergePatch.
// CRITICAL: This operation NEVER terminates the pod or its processes (zero process kill).
func (e *Executor) Quarantine(ctx context.Context, namespace, podName string, riskScore float64) error {
	return e.QuarantineWithContext(ctx, QuarantineRequest{
		Namespace: namespace,
		PodName:   podName,
		RiskScore: riskScore,
	})
}

// QuarantineWithContext applies the quarantine label and forensic incident annotations
// to the target Pod using StrategicMergePatch with retry backoff and Pod-UID-aware deduplication.
// CRITICAL: This operation NEVER terminates the pod or its processes (zero process kill).
func (e *Executor) QuarantineWithContext(ctx context.Context, req QuarantineRequest) error {
	podKey := podCacheKey(req.Namespace, req.PodName)
	now := time.Now().UTC()

	e.mu.Lock()
	if existing, already := e.entries[podKey]; already {
		// Skip if same pod (or UID unknown on either side) is already quarantined or in flight.
		if req.PodUID == "" || existing.podUID == "" || existing.podUID == req.PodUID {
			e.mu.Unlock()
			e.logger.Debug("pod already in quarantine cache, skipping redundant API patch",
				zap.String("namespace", req.Namespace),
				zap.String("pod", req.PodName),
			)
			return nil
		}
	}
	e.entries[podKey] = quarantineEntry{
		podUID:        req.PodUID,
		pending:       true,
		quarantinedAt: now,
		riskScore:     req.RiskScore,
	}
	e.mu.Unlock()

	startTime := time.Now()

	annotations := map[string]string{
		AnnotationQuarantinedAt: now.Format(time.RFC3339),
		AnnotationRiskScore:     fmt.Sprintf("%.1f", req.RiskScore),
	}
	if req.Classification != "" {
		annotations[AnnotationClassification] = req.Classification
	}
	if req.TriggerBinary != "" {
		annotations[AnnotationTriggerBinary] = req.TriggerBinary
	}
	if req.ParentBinary != "" {
		annotations[AnnotationTriggerParent] = req.ParentBinary
	}
	if req.TriggerPID > 0 {
		annotations[AnnotationTriggerPID] = strconv.FormatUint(uint64(req.TriggerPID), 10)
	}
	if req.Reason != "" {
		annotations[AnnotationReason] = req.Reason
	}

	patchLabels := map[string]interface{}{
		QuarantineLabelKey: QuarantineLabelValue,
	}

	// Detach the Pod from Service endpoints by removing the labels Service selectors use.
	// Fail open: if the lookup fails, the network quarantine label is still applied.
	var detached []string
	if removed, lookupErr := e.serviceSelectorLabels(ctx, req.Namespace, req.PodName); lookupErr != nil {
		e.logger.Warn("service detach lookup failed; applying quarantine label only",
			zap.String("namespace", req.Namespace),
			zap.String("pod", req.PodName),
			zap.Error(lookupErr),
		)
	} else if len(removed) > 0 {
		encoded, encErr := encodeOriginalLabels(removed)
		if encErr == nil {
			annotations[AnnotationOriginalLabels] = encoded
			for key := range removed {
				patchLabels[key] = nil
				detached = append(detached, key)
			}
		}
	}

	patchMap := map[string]interface{}{
		"metadata": map[string]interface{}{
			"labels":      patchLabels,
			"annotations": annotations,
		},
	}
	patchData, err := json.Marshal(patchMap)
	if err != nil {
		e.releasePending(podKey, req.PodUID)
		return fmt.Errorf("marshal patch payload: %w", err)
	}

	patchedPod, err := e.patchPodWithRetry(ctx, req.Namespace, req.PodName, patchData)
	latency := time.Since(startTime)

	if err != nil {
		e.releasePending(podKey, req.PodUID)
		observability.ApiErrorsTotal.Inc()
		e.logger.Error("AUTOMATED CONTAINMENT FAILED",
			zap.String("namespace", req.Namespace),
			zap.String("pod", req.PodName),
			zap.Float64("risk_score", req.RiskScore),
			zap.Duration("latency", latency),
			zap.Error(err),
		)
		return fmt.Errorf("quarantine pod %s/%s failed after retries: %w", req.Namespace, req.PodName, err)
	}

	resolvedUID := req.PodUID
	if patchedPod != nil && patchedPod.UID != "" {
		resolvedUID = string(patchedPod.UID)
	}

	e.mu.Lock()
	e.entries[podKey] = quarantineEntry{
		podUID:        resolvedUID,
		pending:       false,
		quarantinedAt: now,
		riskScore:     req.RiskScore,
	}
	e.syncGaugeLocked()
	e.mu.Unlock()

	observability.ContainmentActionsTotal.Inc()
	e.logger.Info("AUTOMATED CONTAINMENT EXECUTED SUCCESSFULLY",
		zap.String("action", "AUTO_CONTAINMENT"),
		zap.String("namespace", req.Namespace),
		zap.String("pod", req.PodName),
		zap.String("pod_uid", resolvedUID),
		zap.String("applied_label", fmt.Sprintf("%s=%s", QuarantineLabelKey, QuarantineLabelValue)),
		zap.Float64("risk_score", req.RiskScore),
		zap.Duration("latency", latency),
		zap.Strings("detached_service_labels", detached),
		zap.String("enforcement", "CiliumNetworkPolicy active (Deny All Ingress/Egress)"),
		zap.String("forensic_status", "Pod preserved running; volatile memory intact (zero process kill)"),
	)

	return nil
}

// Unquarantine removes the quarantine label from the target Pod, records release annotations,
// and evicts the pod from the local deduplication cache so subsequent threats can re-trigger containment.
func (e *Executor) Unquarantine(ctx context.Context, namespace, podName, reason string) error {
	podKey := podCacheKey(namespace, podName)
	startTime := time.Now()

	annotations := map[string]interface{}{
		AnnotationReleasedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if reason != "" {
		annotations[AnnotationReleaseReason] = reason
	}

	restoreLabels := map[string]interface{}{
		QuarantineLabelKey: nil,
	}

	// Restore the Service selector labels removed at quarantine time.
	if pod, getErr := e.client.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{}); getErr == nil {
		original, decErr := decodeOriginalLabels(pod.Annotations[AnnotationOriginalLabels])
		if decErr != nil {
			e.logger.Warn("cannot restore original labels", zap.Error(decErr))
		}
		for key, value := range original {
			restoreLabels[key] = value
		}
		if len(original) > 0 {
			annotations[AnnotationOriginalLabels] = nil
		}
	}

	patchMap := map[string]interface{}{
		"metadata": map[string]interface{}{
			"labels":      restoreLabels,
			"annotations": annotations,
		},
	}
	patchData, err := json.Marshal(patchMap)
	if err != nil {
		return fmt.Errorf("marshal unquarantine payload: %w", err)
	}

	if _, err := e.patchPodWithRetry(ctx, namespace, podName, patchData); err != nil {
		observability.ApiErrorsTotal.Inc()
		return fmt.Errorf("unquarantine pod %s/%s failed after retries: %w", namespace, podName, err)
	}

	e.mu.Lock()
	delete(e.entries, podKey)
	e.syncGaugeLocked()
	e.mu.Unlock()

	observability.UnquarantineActionsTotal.Inc()
	e.logger.Info("POD QUARANTINE RELEASED",
		zap.String("namespace", namespace),
		zap.String("pod", podName),
		zap.String("reason", reason),
		zap.Duration("latency", time.Since(startTime)),
	)

	return nil
}

func (e *Executor) patchPodWithRetry(ctx context.Context, namespace, podName string, patchData []byte) (*corev1.Pod, error) {
	callCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		callCtx, cancel = context.WithTimeout(ctx, defaultAPITimeout)
		defer cancel()
	}

	backoff := retry.DefaultBackoff
	backoff.Duration = 100 * time.Millisecond
	backoff.Steps = 3

	isRetryable := func(err error) bool {
		if k8serrors.IsNotFound(err) || k8serrors.IsInvalid(err) {
			return false
		}
		return err != nil
	}

	var patched *corev1.Pod
	err := retry.OnError(backoff, isRetryable, func() error {
		pod, patchErr := e.client.CoreV1().Pods(namespace).Patch(
			callCtx,
			podName,
			k8stypes.StrategicMergePatchType,
			patchData,
			metav1.PatchOptions{},
		)
		if patchErr == nil {
			patched = pod
		}
		return patchErr
	})
	return patched, err
}

func (e *Executor) releasePending(podKey, podUID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if existing, ok := e.entries[podKey]; ok && existing.pending && existing.podUID == podUID {
		delete(e.entries, podKey)
		e.syncGaugeLocked()
	}
}

func (e *Executor) confirmedCountLocked() int {
	count := 0
	for _, entry := range e.entries {
		if !entry.pending {
			count++
		}
	}
	return count
}

func (e *Executor) syncGaugeLocked() {
	observability.QuarantinedPodsGauge.Set(float64(e.confirmedCountLocked()))
}

// IsQuarantined reports whether the pod is recorded in the quarantine cache.
func (e *Executor) IsQuarantined(namespace, podName string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.entries[podCacheKey(namespace, podName)]
	return ok
}

// QuarantinedCount returns the number of confirmed quarantined pods in the cache.
func (e *Executor) QuarantinedCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.confirmedCountLocked()
}

// ResetCache clears the in-memory quarantine cache.
func (e *Executor) ResetCache() {
	e.mu.Lock()
	defer e.mu.Unlock()
	clear(e.entries)
	e.syncGaugeLocked()
}
