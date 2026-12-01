//go:build darwin

package proc

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// StartTime returns the start time of pid in microseconds since the epoch
// (kern.proc.pid's p_starttime). ok is false if the process does not exist.
func StartTime(pid int) (int64, bool) {
	if pid <= 0 {
		return 0, false
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil || int(kp.Proc.P_pid) != pid {
		return 0, false
	}
	st := kp.Proc.P_starttime
	v := int64(st.Sec)*1_000_000 + int64(st.Usec)
	return v, v != 0
}

// Alive reports whether pid exists and is the process that started at start.
func Alive(pid int, start int64) bool {
	got, ok := StartTime(pid)
	return ok && got == start && start != 0
}

// KillGroup terminates a process group: TERM, a short grace, then KILL. The
// caller has already verified the group leader's identity with Alive.
func KillGroup(pgid int, grace time.Duration) {
	if pgid <= 1 {
		return
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if syscall.Kill(-pgid, 0) != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
}
