//go:build !darwin

package cmdrun

import "time"

// logViolations needs the macOS unified log; elsewhere the estimate stands.
func logViolations(string, time.Time) (map[string]int, bool) { return nil, false }
