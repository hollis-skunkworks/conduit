//go:build darwin

package cmdrun

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

var (
	caOnce sync.Mutex
	caPath string
	caAt   time.Time
)

// caBundle returns a PEM file of the trust roots the Security framework would use
// (the system roots and the admin-installed roots in the System keychain, plus
// /etc/ssl/cert.pem), so TLS clients that read a CA file verify inside the srt
// sandbox, where the trustd service is not reachable. It is rebuilt daily and
// cached under the user cache directory; "" when it cannot be built.
func caBundle() string {
	caOnce.Lock()
	defer caOnce.Unlock()
	if caPath != "" && time.Since(caAt) < time.Hour {
		return caPath
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	p := filepath.Join(dir, "conduit", "ca-roots.pem")
	if fi, err := os.Stat(p); err == nil && time.Since(fi.ModTime()) < 24*time.Hour && fi.Size() > 0 {
		caPath, caAt = p, time.Now()
		return p
	}
	var pem bytes.Buffer
	for _, kc := range []string{"/System/Library/Keychains/SystemRootCertificates.keychain", "/Library/Keychains/System.keychain"} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-certificate", "-a", "-p", kc).Output() //nolint:gosec // fixed binary and keychain paths
		cancel()
		if err == nil {
			pem.Write(out)
		}
	}
	if b, err := os.ReadFile("/etc/ssl/cert.pem"); err == nil {
		pem.Write(b)
	}
	if !bytes.Contains(pem.Bytes(), []byte("BEGIN CERTIFICATE")) {
		return ""
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return ""
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, pem.Bytes(), 0o644); err != nil { //nolint:gosec // public CA certificates
		return ""
	}
	if err := os.Rename(tmp, p); err != nil {
		return ""
	}
	caPath, caAt = p, time.Now()
	return p
}
