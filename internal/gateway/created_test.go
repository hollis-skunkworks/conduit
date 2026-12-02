package gateway

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/cmdparse"
)

func TestCreateCandidates(t *testing.T) {
	cases := map[string][]string{
		"echo hi > a.txt":                     {"/w/a.txt"},
		"echo hi >> /tmp/log":                 {"/tmp/log"},
		"make 2>&1 | tee build.log":           {"/w/build.log"},
		"touch x y":                           {"/w/x", "/w/y"},
		"mkdir -p /tmp/a/b":                   {"/tmp/a/b"},
		"cp -r src dst":                       {"/w/dst"},
		"mv a b c/":                           {"/w/c"},
		"install -d d1 d2":                    {"/w/d1", "/w/d2"},
		"install -m 0644 f /tmp/f":            {"/tmp/f"},
		"ln -s target link":                   {"/w/link"},
		"git worktree add -b feat ../wt main": {"/wt"},
		"cd /tmp/x && touch y":                {"/tmp/x/y"},
		"echo $X > $OUT":                      nil,
		"echo hi > /dev/null":                 nil,
		"rm a.txt":                            nil,
		"cat a.txt":                           nil,
	}
	for cmd, want := range cases {
		got := CreateCandidates(cmdparse.Parse(cmd).Segments, "/w")
		if !slices.Equal(got, want) {
			t.Errorf("%q: got %v, want %v", cmd, got, want)
		}
	}
}

func TestPreAbsentAndConfirm(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "old"), nil, 0o600)
	abs := PreAbsent([]string{filepath.Join(dir, "old"), filepath.Join(dir, "n1", "n2"), filepath.Join(dir, "new")})
	want := []string{filepath.Join(dir, "n1", "n2"), filepath.Join(dir, "n1"), filepath.Join(dir, "new")}
	if !slices.Equal(abs, want) {
		t.Fatalf("absent %v, want %v", abs, want)
	}
	_ = os.MkdirAll(filepath.Join(dir, "n1", "n2"), 0o700)
	if got := Confirm(abs); !slices.Equal(got, want[:2]) {
		t.Errorf("confirmed %v", got)
	}
}

func TestMktempPaths(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tmp.X")
	_ = os.WriteFile(p, nil, 0o600)
	now := time.Now()
	if got := MktempPaths(cmdparse.Parse("mktemp").Segments, p+"\n", now, 5*time.Second); !slices.Equal(got, []string{p}) {
		t.Errorf("mktemp: %v", got)
	}
	for _, cmd := range []string{"mktemp -u", "mktemp -du", "mktemp > f", "X=$(mktemp); echo $X", "echo " + p} {
		if got := MktempPaths(cmdparse.Parse(cmd).Segments, p+"\n", now, 5*time.Second); got != nil {
			t.Errorf("%q: %v", cmd, got)
		}
	}
	if got := MktempPaths(cmdparse.Parse("mktemp").Segments, p+"\n", now.Add(time.Hour), 5*time.Second); got != nil {
		t.Errorf("an old file is not what mktemp created: %v", got)
	}
}
