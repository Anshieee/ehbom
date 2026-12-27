//go:build darwin || linux || windows

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func interactiveHome(t *testing.T) []byte {
	t.Helper()
	src := read(t, "../../testdata/author.json")
	facts := read(t, "../../testdata/author-facts.json")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("APPDATA", t.TempDir())
	if runtime.GOOS == "windows" {
		temp := t.TempDir()
		t.Setenv("TMP", temp)
		t.Setenv("TEMP", temp)
	}
	t.Chdir(t.TempDir())
	writeTestFile(t, "author.json", src)
	writeTestFile(t, "facts.json", facts)
	return src
}

func writeTestFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func interaction(t *testing.T, want int, answers string, args ...string) string {
	t.Helper()
	var w, err bytes.Buffer
	got := Run(context.Background(), args, strings.NewReader(answers), &w, &err)
	if got != want || (want == 0 && err.Len() != 0) {
		t.Fatalf("%s exit %d want %d: %s %s", args[0], got, want, w.String(), err.String())
	}
	return w.String() + err.String()
}

func records(t *testing.T, n int) []record {
	t.Helper()
	j, e := openJournal(false)
	if e != nil {
		t.Fatal(e)
	}
	defer j.close()
	if n != len(j.runs) {
		t.Fatalf("got %d records, want %d", len(j.runs), n)
	}
	return j.runs
}

func TestInteractiveRoundTrip(t *testing.T) {
	raw := interactiveHome(t)
	out := interaction(t, 0, "1\nHP\ny\n", "fix", "author.json", "--interactive")
	for _, s := range []string{"CISA 1.3", "/metadata/authors", "HP", "Apply these changes? [y/N]", "RESOLVED", "Passed 7 -> 8", "Failed 6 -> 5", "Overall decision  BLOCK", "author.fixed.json"} {
		if !strings.Contains(out, s) {
			t.Fatalf("missing %q: %s", s, out)
		}
	}
	r := records(t, 1)[0]
	if r.restored || !bytes.Equal(raw, read(t, "author.json")) || !bytes.Equal(read(t, r.Revision), read(t, filepath.Join(r.bundlePath(), "revised.json"))) {
		t.Fatal("publication mismatch")
	}
	for _, path := range []string{r.dir, r.bundlePath(), r.Revision, filepath.Join(r.dir, "record.json")} {
		fi, e := os.Stat(path)
		if e != nil || runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
			t.Fatal("permissions", e)
		}
	}
	if !strings.Contains(interaction(t, 0, "", "history"), r.ID) {
		t.Fatal("history missing")
	}
	public := interaction(t, 0, "", "history", "--json")
	if !json.Valid([]byte(public)) || strings.Contains(public, "author") || !strings.Contains(public, r.ID) {
		t.Fatal(public)
	}
	call(t, 1, nil, "reassess", "author.json", "--bundle", r.bundlePath())
	call(t, 1, nil, "validate", r.Revision, "--lock", filepath.Join(r.bundlePath(), "after.lock.json"), "--details", "check")
	call(t, 0, nil, "compare", "check", filepath.Join(r.bundlePath(), "after.json"))
	out = interaction(t, 0, "", "undo", "--last")
	if !strings.Contains(out, "RESTORED") || !strings.Contains(out, "Passed 8 -> 7") || !bytes.Equal(read(t, filepath.Join(r.undoPath(), "working.json")), raw) {
		t.Fatal(out)
	}
	if !records(t, 1)[0].restored {
		t.Fatal("not marked")
	}
	call(t, 0, nil, "compare", filepath.Join(r.bundlePath(), "before.json"), filepath.Join(r.undoPath(), "after.json"))
	if call(t, 5, nil, "undo", "--id", r.ID)["code"] != "ALREADY_RESTORED" {
		t.Fatal("repeat undo")
	}
	call(t, 5, nil, "undo", "--last")
}

func TestInteractiveCancelAndReject(t *testing.T) {
	src := interactiveHome(t)
	args := []string{"fix", "author.json", "--interactive"}
	for _, answers := range []string{"\n", "1\n\n", "1\nHP\nn\n", "1\nHP\n\n", "1\nHP\nyesterday\n"} {
		interaction(t, 0, answers, args...)
	}
	interaction(t, 2, "1\nHP\ny", args...)
	interaction(t, 5, "", append(args, "--detached-signature")...)
	interaction(t, 2, "", append(args, "--out", "author.json")...)
	call(t, 2, nil, args...)
	call(t, 2, nil, "undo", "--last", "--id", "1")
	call(t, 2, nil, "undo", "author.json", "--last")
	call(t, 2, nil, "undo", "--last", "--bundle", "other")
	call(t, 5, nil, "undo", "--id", "../../author.json")
	interaction(t, 2, "", "fix", "author.json")
	writeTestFile(t, "bad.json", bytes.Replace(read(t, "facts.json"), []byte("96c82d4c"), []byte("aaaaaaa1"), 1))
	interaction(t, 5, "y\n", append(args, "--facts", "bad.json")...)
	if _, e := os.Lstat("author.fixed.json"); !os.IsNotExist(e) || !bytes.Equal(src, read(t, "author.json")) {
		t.Fatal("wrote without approval")
	}
	root, _ := historyRoot()
	if _, e := os.Stat(root); !os.IsNotExist(e) {
		t.Fatal("created history without approval")
	}
}

func TestHistoryDirectoryIsolationOrderingAndCollisions(t *testing.T) {
	interactiveHome(t)
	writeTestFile(t, "author.fixed.json", []byte("existing"))
	for i := 0; i < 2; i++ {
		interaction(t, 0, "yes\n", "fix", "author.json", "--interactive", "--facts", "facts.json")
	}
	rows := records(t, 2)
	if string(read(t, "author.fixed.json")) != "existing" || filepath.Base(rows[0].Revision) != "author.fixed-2.json" {
		t.Fatal("clobbered")
	}
	if call(t, 0, nil, "undo", "--id", rows[0].ID)["id"] != rows[0].ID {
		t.Fatal("wrong ID")
	}
	t.Run("other cwd", func(t *testing.T) {
		t.Chdir(t.TempDir())
		records(t, 0)
		call(t, 5, nil, "undo", "--last")
	})
	if call(t, 0, nil, "undo", "--last")["id"] != rows[1].ID {
		t.Fatal("wrong last")
	}
	call(t, 5, nil, "undo", "--last")
}

func TestHistoryRecheckBeforeWriting(t *testing.T) {
	for _, kind := range []string{"revision", "source", "plan", "record", "symlink", "directory", "locked"} {
		t.Run(kind, func(t *testing.T) {
			interactiveHome(t)
			interaction(t, 0, "1\nHP\ny\n", "fix", "author.json", "--interactive")
			r := records(t, 1)[0]
			switch kind {
			case "revision":
				writeTestFile(t, r.Revision, []byte("edited"))
			case "source":
				writeTestFile(t, r.Source, append(read(t, r.Source), ' '))
			case "plan":
				writeTestFile(t, filepath.Join(r.bundlePath(), "plan.json"), []byte("{}"))
			case "record":
				writeTestFile(t, filepath.Join(r.dir, "record.json"), []byte("{}"))
			case "symlink":
				if err := os.Rename(r.Revision, "moved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("moved", r.Revision); err != nil {
					if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(1314)) {
						t.Skip("symlink privilege unavailable")
					}
					t.Fatal(err)
				}
			case "directory":
				exposeDirectory(t, r.dir)
			case "locked":
				j, err := openJournal(false)
				if err != nil {
					t.Fatal(err)
				}
				defer j.close()
			}
			call(t, 5, nil, "undo", "--last")
			if _, e := os.Stat(r.undoPath()); !os.IsNotExist(e) {
				t.Fatal("invalid undo published")
			}
		})
	}
}

func TestDependentRecords(t *testing.T) {
	j := journal{runs: []record{{ID: "a", historyMeta: historyMeta{Revision: "v1"}}, {ID: "b", historyMeta: historyMeta{Source: "v1"}}}}
	if _, e := j.selectRun("a"); e == nil {
		t.Fatal("allowed out-of-order undo")
	}
	j.runs[1].restored = true
	if r, e := j.selectRun(""); e != nil || r.ID != "a" {
		t.Fatal("wrong fallback", e)
	}
}

type beforeApproval struct {
	bytes.Buffer
	callback func()
}

func (w *beforeApproval) WriteString(s string) (int, error) {
	if strings.Contains(s, "Apply these changes?") && w.callback != nil {
		w.callback()
		w.callback = nil
	}
	return w.Buffer.WriteString(s)
}

func TestFixChangedScope(t *testing.T) {
	interactiveHome(t)
	call(t, 1, nil, "validate", "author.json", "--profile", "all", "--export-lock", "full")
	call(t, 0, nil, "validate", "author.json", "--export-lock", "format")
	w := &beforeApproval{callback: func() { writeTestFile(t, "full", read(t, "format")) }}
	var err bytes.Buffer
	rc := Run(t.Context(), []string{"fix", "author.json", "--interactive", "--lock", "full"}, strings.NewReader("1\nHP\ny\n"), w, &err)
	if rc != 3 || !strings.Contains(err.String(), "LOCK_MISMATCH") {
		t.Fatal(rc, err.String())
	}
	records(t, 0)
}
