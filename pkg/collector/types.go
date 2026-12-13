package collector

import (
	"time"
)

// EventType represents the category of the security event intercepted by Tetragon.
type EventType string

const (
	EventTypeExecve     EventType = "execve"
	EventTypeExit       EventType = "exit"
	EventTypeFileAccess EventType = "file_access"
	EventTypeKprobe     EventType = "kprobe"
	EventTypeUnknown    EventType = "unknown"
)

// SecurityEvent is the normalized, structured security event data model for ZTRE.
type SecurityEvent struct {
	Timestamp    time.Time `json:"timestamp"`
	EventType    EventType `json:"event_type"`
	PID          uint32    `json:"pid"`
	Binary       string    `json:"binary"`
	Arguments    string    `json:"arguments"`
	ParentPID    uint32    `json:"parent_pid"`
	ParentBinary string    `json:"parent_binary"`
	Namespace    string    `json:"namespace"`
	PodName      string    `json:"pod_name"`
	ContainerID  string    `json:"container_id"`
	NodeName     string    `json:"node_name"`
	WorkloadKind string    `json:"workload_kind,omitempty"`
	WorkloadName string    `json:"workload_name,omitempty"`
	// FilePath is the path argument of a file kprobe (e.g. sys_openat).
	FilePath string `json:"file_path,omitempty"`
	// FileWrite is true when the file kprobe opened the path for writing
	// (O_WRONLY, O_RDWR, O_CREAT or O_TRUNC).
	FileWrite bool `json:"file_write,omitempty"`
}
