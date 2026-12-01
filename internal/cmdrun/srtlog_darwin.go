//go:build darwin

package cmdrun

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// logViolations reads this run's sandbox denials from the unified log by the tag
// srt attached to them, and classifies each by the operation the kernel names.
// ok is false when the log cannot be read; the caller keeps its estimate.
func logViolations(tag string, since time.Time) (map[string]int, bool) {
	read := func() (string, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/usr/bin/log", "show", "--style", "compact", //nolint:gosec // fixed binary; the predicate holds only our base64 tag
			"--start", since.Format("2006-01-02 15:04:05"),
			"--predicate", `eventMessage CONTAINS "`+tag+`"`).Output()
		return string(out), err == nil
	}
	text, ok := read()
	if ok && !strings.Contains(text, "deny(") {
		time.Sleep(700 * time.Millisecond) // log delivery lags the kernel slightly
		text, ok = read()
	}
	if !ok {
		return nil, false
	}
	out := ParseSandboxLog(text, tag)
	// No lines is not proof of no denial (log access can be restricted): keep the estimate.
	return out, len(out) > 0
}
