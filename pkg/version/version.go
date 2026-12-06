package version

import "fmt"

// Build-time metadata variables, overridden via -ldflags at compile time.
var (
	// Version is the semantic version of the ZTRE agent (prefixed with "v").
	Version = "v0.5.0"

	// Commit is the short Git commit SHA baked into the binary.
	Commit = "unknown"

	// BuildDate is the UTC RFC3339 build timestamp baked into the binary.
	BuildDate = "unknown"
)

// Info returns a human-readable version summary string.
func Info() string {
	return fmt.Sprintf("ztre-agent %s (commit=%s, built=%s)", Version, Commit, BuildDate)
}
