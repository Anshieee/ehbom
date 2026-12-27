//go:build darwin || linux || windows

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleBatch = "1,3-8,10\nHP\n2.4.0\n2026-01-01T00:00:00Z\nbuild\nSample Labs\nMIT\nsbom@example.invalid\ncomponent@example.invalid\n"

func TestBatchOneHistoryRecord(t *testing.T) {
	src := interactiveHome(t)
	s := interaction(t, 0, sampleBatch+"y\n", "fix", "author.json", "--interactive")
	for _, word := range []string{"Change preview", "Apply these changes?", "Reassessment  (before -> after)", "component@example.invalid", "Passed 7 -> 13", "Failed 6 -> 0", "Failed 3 -> 0", "Overall decision  BLOCK", "Batch  8 repairs verified together"} {
		if strings.Count(s, word) != 1 {
			t.Errorf("expected exactly one %q", word)
		}
	}
	r := records(t, 1)[0]
	if r.BatchSize != 8 || r.restored {
		t.Fatal("expected one active group of eight")
	}
	rev := read(t, r.Revision)
	if !bytes.Equal(src, read(t, "author.json")) || !bytes.Contains(rev, []byte(`"version":2`)) || !bytes.Contains(rev, []byte("Sample Labs")) || !bytes.Contains(rev, []byte("component@example.invalid")) {
		t.Fatal("incorrect batch")
	}
	run := call(t, 0, nil, "history")["runs"].([]any)[0].(map[string]any)
	if run["batchSize"] != float64(8) {
		t.Fatal("missing batch size")
	}
	call(t, 1, nil, "reassess", r.Source, "--bundle", r.bundlePath())
	call(t, 1, nil, "validate", r.Revision, "--profile", "all", "--details", "check")
	call(t, 0, nil, "compare", "check", filepath.Join(r.bundlePath(), "after.json"))
	if out := interaction(t, 0, "", "undo", "--id", r.ID); !strings.Contains(out, "all 8 repairs") {
		t.Fatal("partial restore")
	}
	if !bytes.Equal(read(t, filepath.Join(r.undoPath(), "working.json")), src) || !bytes.Equal(read(t, r.Revision), rev) {
		t.Fatal("not byte-exact")
	}
	call(t, 5, nil, "undo", "--last")
}

func TestBatchAtomicFailures(t *testing.T) {
	src := interactiveHome(t)
	for _, tc := range []struct {
		reply string
		exit  int
	}{
		{"1,3,4\nHP\n\n", 0}, {sampleBatch + "n\n", 0}, {sampleBatch + "y", 2},
		{"1,4\nHP\ninvalid-time\ny\n", 5},
		{"7,12\nMIT\nApache-2.0\ny\n", 5},
	} {
		got := interaction(t, tc.exit, tc.reply, "fix", "author.json", "--interactive")
		if strings.Contains(got, "Saved   ") || !bytes.Equal(read(t, "author.json"), src) {
			t.Fatal("partial publication")
		}
		records(t, 0)
		if _, e := os.Lstat("author.fixed.json"); !os.IsNotExist(e) {
			t.Fatal("unexpected revision")
		}
	}
	for _, kind := range []string{"source", "approval time collision"} {
		t.Run(kind, func(t *testing.T) {
			t.Chdir(t.TempDir())
			writeTestFile(t, "author.json", src)
			w := &beforeApproval{callback: func() {
				if kind == "source" {
					writeTestFile(t, "author.json", append(bytes.Clone(src), ' '))
				} else {
					writeTestFile(t, "author.fixed.json", []byte("existing"))
				}
			}}
			var errors bytes.Buffer
			rc := Run(t.Context(), []string{"fix", "author.json", "--interactive"}, strings.NewReader(sampleBatch+"y\n"), w, &errors)
			if rc != 5 || w.callback != nil {
				t.Fatal(rc, errors.String())
			}
			records(t, 0)
			if kind != "source" && string(read(t, "author.fixed.json")) != "existing" {
				t.Fatal("clobbered concurrent output")
			}
		})
	}
}

func TestBatchSharedContainerReverseOrder(t *testing.T) {
	interactiveHome(t)
	out := interaction(t, 0, "10,6\ncomponent@example.invalid\nSample Labs\ny\n", "fix", "author.json", "--interactive")
	if strings.Count(out, "component@example.invalid") != 1 || !strings.Contains(out, "RESOLVED") {
		t.Fatal("incomplete preview")
	}
	r := records(t, 1)[0]
	var doc struct {
		Components []struct {
			Manufacturer struct {
				Name    string
				Contact []struct{ Email string }
			}
		}
	}
	if json.Unmarshal(read(t, r.Revision), &doc) != nil || len(doc.Components) != 1 {
		t.Fatal("bad revised file")
	}
	m := doc.Components[0].Manufacturer
	if m.Name != "Sample Labs" || len(m.Contact) != 1 || m.Contact[0].Email != "component@example.invalid" {
		t.Fatal("lost sibling")
	}
	interaction(t, 0, "", "undo", "--last")
}
