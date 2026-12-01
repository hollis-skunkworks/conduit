//go:build !darwin

package cmdrun

// caBundle is only needed for srt on macOS, where trustd is not reachable.
func caBundle() string { return "" }
