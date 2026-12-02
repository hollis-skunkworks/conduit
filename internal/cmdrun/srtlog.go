package cmdrun

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	reDeny      = regexp.MustCompile(`deny\(\d+\)\s+(\S+)`)
	reDuplicate = regexp.MustCompile(`(\d+) duplicate reports? for`)
	reLogStart  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} `)
)

// ParseSandboxLog counts the denials of one srt run in `log show --style compact`
// output. A sandbox report is one log event over two lines: the kernel's
// "Sandbox: proc(pid) deny(1) <operation> <target>" line, then srt's tag
// (CMD64_..._END__<session>_SBX). Each event with this run's tag is classified by
// its operation; "N duplicate reports for" adds N. Benign probes every sandboxed
// process makes (sysctl-read) are not violations.
func ParseSandboxLog(text, tag string) map[string]int {
	out := map[string]int{}
	var event []string
	flush := func() {
		if len(event) == 0 {
			return
		}
		e := strings.Join(event, "\n")
		event = event[:0]
		if !strings.Contains(e, tag) {
			return
		}
		m := reDeny.FindStringSubmatch(e)
		if m == nil || strings.HasPrefix(m[1], "sysctl-read") ||
			strings.Contains(e, "mDNSResponder") || strings.Contains(e, "com.apple.diagnosticd") || strings.Contains(e, "com.apple.analyticsd") {
			return
		}
		n := 1
		if d := reDuplicate.FindStringSubmatch(e); d != nil {
			if k, err := strconv.Atoi(d[1]); err == nil && k > 0 {
				n = k
			}
		}
		if strings.Contains(e, "/Library/Keychains") {
			out[ViolationKeychain] += n
			return
		}
		out[ClassifyDenyOperation(m[1])] += n
	}
	for _, line := range strings.Split(text, "\n") {
		if reLogStart.MatchString(line) {
			flush()
		}
		event = append(event, line)
	}
	flush()
	return out
}
