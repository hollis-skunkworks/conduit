package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// AgyHookName is the name Conduit's hooks carry in an Antigravity hooks.json.
const AgyHookName = "conduit-gateway"

// isConduitHook reports whether a hook handler runs `conduit hook ...`.
func isConduitHook(h any) bool {
	m, _ := h.(map[string]any)
	cmd, _ := m["command"].(string)
	return strings.Contains(cmd, "conduit") && strings.Contains(cmd, " hook ")
}

// withoutConduit drops Conduit's hook groups from one event's group list.
func withoutConduit(groups []any) []any {
	var out []any
	for _, g := range groups {
		gm, _ := g.(map[string]any)
		hs, _ := gm["hooks"].([]any)
		conduit := false
		for _, h := range hs {
			if isConduitHook(h) {
				conduit = true
			}
		}
		if !conduit {
			out = append(out, g)
		}
	}
	return out
}

// MergeHooks adds Conduit's hook configuration for a harness to a parsed settings
// document, or removes it (remove), keeping every other key and hook. Earlier Conduit
// groups are replaced, so merging twice gives the same document.
func MergeHooks(doc map[string]any, harness string, o InstallOptions, remove bool) (map[string]any, error) {
	if doc == nil {
		doc = map[string]any{}
	}
	if harness == Antigravity {
		delete(doc, AgyHookName)
		if !remove {
			cfg, err := HookConfig(harness, o)
			if err != nil {
				return nil, err
			}
			doc[AgyHookName] = cfg[AgyHookName]
		}
		return doc, nil
	}
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		if _, present := doc["hooks"]; present {
			return nil, errors.New(`"hooks" is not an object`)
		}
		hooks = map[string]any{}
	}
	for ev, v := range hooks {
		groups, ok := v.([]any)
		if !ok {
			continue
		}
		if kept := withoutConduit(groups); len(kept) != len(groups) {
			if len(kept) == 0 {
				delete(hooks, ev)
			} else {
				hooks[ev] = kept
			}
		}
	}
	if !remove {
		cfg, err := HookConfig(harness, o)
		if err != nil {
			return nil, err
		}
		ours, _ := cfg["hooks"].(map[string]any)
		for ev, v := range ours {
			add, _ := v.([]any)
			cur, _ := hooks[ev].([]any)
			hooks[ev] = append(cur, add...)
		}
	}
	if len(hooks) == 0 {
		delete(doc, "hooks")
	} else {
		doc["hooks"] = hooks
	}
	return doc, nil
}

// MergeFile applies MergeHooks to a JSON settings file. A file that exists is copied
// into backupDir first (when given) and rewritten in place with its mode kept; a
// missing file is created 0600 (merge only). It returns whether the file changed and
// where the backup went.
func MergeFile(path, harness string, o InstallOptions, remove bool, backupDir string) (bool, string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the settings file the operator names
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, "", err
	}
	if !exists && remove {
		return false, "", nil
	}
	var doc map[string]any
	if exists && len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err = dec.Decode(&doc); err != nil {
			return false, "", fmt.Errorf("%s is not a JSON object: %w", path, err)
		}
	}
	before, _ := json.Marshal(doc)
	out, err := MergeHooks(cloneDoc(doc), harness, o, remove)
	if err != nil {
		return false, "", err
	}
	after, _ := json.Marshal(out)
	var a, b any
	_ = json.Unmarshal(before, &a)
	_ = json.Unmarshal(after, &b)
	if exists && reflect.DeepEqual(a, b) {
		return false, "", nil
	}
	saved := ""
	mode := fs.FileMode(0o600)
	if exists {
		if fi, serr := os.Stat(path); serr == nil {
			mode = fi.Mode().Perm()
		}
		if backupDir != "" {
			if err = os.MkdirAll(backupDir, 0o700); err != nil {
				return false, "", err
			}
			name := strings.TrimPrefix(strings.ReplaceAll(filepath.Clean(path), string(filepath.Separator), "_"), "_")
			saved = filepath.Join(backupDir, name+"."+time.Now().UTC().Format("20060102T150405Z"))
			if err = os.WriteFile(saved, raw, 0o600); err != nil { //nolint:gosec // a backup under the operator's backup directory
				return false, "", err
			}
		}
	} else if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err = enc.Encode(out); err != nil {
		return false, "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".conduit-*")
	if err != nil {
		return false, "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return false, "", err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return false, "", err
	}
	if err := tmp.Close(); err != nil {
		return false, "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, "", err
	}
	return true, saved, nil
}

func cloneDoc(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(m)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out map[string]any
	_ = dec.Decode(&out)
	return out
}
