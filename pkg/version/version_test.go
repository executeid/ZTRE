package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionMatchesRootFile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("failed to read root VERSION file: %v", err)
	}
	expected := "v" + strings.TrimSpace(string(data))
	if Version != expected {
		t.Errorf("pkg/version.Version = %q, want %q (from VERSION file)", Version, expected)
	}
}

func TestInfo(t *testing.T) {
	got := Info()
	if !strings.Contains(got, Version) {
		t.Errorf("Info() = %q, expected it to contain Version %q", got, Version)
	}
}
