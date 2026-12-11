package containment

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// AnnotationOriginalLabels stores, as JSON, the labels ZTRE removed from a quarantined
// Pod to detach it from Service endpoints, so Unquarantine can restore them.
const AnnotationOriginalLabels = "ztre/original-labels"

// serviceSelectorLabels returns the labels of the Pod that are used by the selector of
// any Service in its namespace that currently selects the Pod.
//
// Adding ztre/quarantine alone leaves every Service selector matching, so the Pod would
// keep receiving user traffic. Removing these labels detaches the Pod from the Service
// endpoints (orphan pod decoupling). When the owning ReplicaSet selects on the same label,
// it also releases the Pod and starts a clean replacement, while the quarantined Pod keeps
// running for forensics.
func (e *Executor) serviceSelectorLabels(ctx context.Context, namespace, podName string) (map[string]string, error) {
	pod, err := e.client.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get pod: %w", err)
	}
	if len(pod.Labels) == 0 {
		return nil, nil
	}

	services, err := e.client.CoreV1().Services(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}

	podLabels := labels.Set(pod.Labels)
	removed := map[string]string{}
	for _, svc := range services.Items {
		if len(svc.Spec.Selector) == 0 {
			continue // headless/manual endpoints: not driven by a selector
		}
		if !labels.SelectorFromSet(svc.Spec.Selector).Matches(podLabels) {
			continue
		}
		for key := range svc.Spec.Selector {
			if key == QuarantineLabelKey {
				continue
			}
			removed[key] = pod.Labels[key]
		}
	}
	if len(removed) == 0 {
		return nil, nil
	}
	return removed, nil
}

func encodeOriginalLabels(removed map[string]string) (string, error) {
	keys := make([]string, 0, len(removed))
	for k := range removed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make(map[string]string, len(removed))
	for _, k := range keys {
		ordered[k] = removed[k]
	}
	data, err := json.Marshal(ordered)
	return string(data), err
}

func decodeOriginalLabels(raw string) (map[string]string, error) {
	if raw == "" {
		return nil, nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("decode %s: %w", AnnotationOriginalLabels, err)
	}
	return out, nil
}
