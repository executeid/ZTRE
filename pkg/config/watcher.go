package config

import (
	"context"
	"crypto/sha256"
	"os"
	"time"
)

// WatchFiles polls the given file paths at interval and invokes onChange whenever
// any readable file's SHA-256 content changes (or a previously missing file appears).
// Content-hash polling reliably detects Kubernetes ConfigMap symlink (..data) swaps.
func WatchFiles(ctx context.Context, paths []string, interval time.Duration, onChange func(changed []string)) {
	if interval <= 0 {
		interval = 5 * time.Second
	}

	hashes := make(map[string][32]byte, len(paths))
	present := make(map[string]bool, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		if sum, ok := fileSHA256(p); ok {
			hashes[p] = sum
			present[p] = true
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var changed []string
			for _, p := range paths {
				if p == "" {
					continue
				}
				sum, ok := fileSHA256(p)
				if !ok {
					continue
				}
				if !present[p] || hashes[p] != sum {
					hashes[p] = sum
					present[p] = true
					changed = append(changed, p)
				}
			}
			if len(changed) > 0 && onChange != nil {
				onChange(changed)
			}
		}
	}
}

func fileSHA256(path string) ([32]byte, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(data), true
}
