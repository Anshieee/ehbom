//go:build darwin || linux || windows

package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

const productAnswers = "application\ndemo-app\n1.0.0\napp\npkg:generic/demo-app@1.0.0\nSample Labs\nproduct@example.invalid\nMIT\nMIT\nsample\ncomplete\n"

func TestAuthorAllChecksAndUndo(t *testing.T) {
	src := interactiveHome(t)
	if call(t, 1, nil, "validate", "author.json", "--profile", "all")["gate"] != "BLOCK" {
		t.Fatal("expected original to block")
	}
	selection := strings.Replace(sampleBatch, "10\n", "10,13\n", 1) + productAnswers
	for _, cancel := range []string{selection + "n\n", selection + "y\nn\n", strings.Split(selection, "sample\n")[0] + "\n"} {
		interaction(t, 0, cancel, "fix", "author.json", "--interactive")
		records(t, 0)
	}
	s := interaction(t, 0, selection+"y\ny\n", "fix", "author.json", "--interactive")
	for _, part := range []string{"Change preview", "Apply these changes?", "Batch  9 repairs verified together", "Overall decision  ALLOW", "Review required 2 -> 0", "RESOLVED  cra:CRA-003 + cra:CRA-005"} {
		if strings.Count(s, part) != 1 {
			t.Errorf("expected %q once in %s", part, s)
		}
	}
	r := records(t, 1)[0]
	if r.BatchSize != 9 || r.restored {
		t.Fatal("expected one active record")
	}
	call(t, 0, nil, "reassess", r.Source, "--bundle", r.bundlePath())
	if call(t, 0, nil, "validate", r.Revision, "--profile", "all", "--details", "check")["gate"] != "ALLOW" {
		t.Fatal("expected revised SBOM to pass")
	}
	call(t, 0, nil, "compare", "check", filepath.Join(r.bundlePath(), "after.json"))
	// Enabling a signature requirement must still block the unsigned revision.
	call(t, 1, nil, "validate", r.Revision, "--profile", "all", "--strict")
	interaction(t, 0, "", "undo", "--last")
	if !bytes.Equal(read(t, filepath.Join(r.undoPath(), "working.json")), src) {
		t.Fatal("restoration mismatch")
	}
	if call(t, 1, nil, "validate", filepath.Join(r.undoPath(), "working.json"), "--profile", "all")["gate"] != "BLOCK" {
		t.Fatal("expected restored SBOM to block")
	}
	call(t, 0, nil, "compare", filepath.Join(r.bundlePath(), "before.json"), filepath.Join(r.undoPath(), "after.json"))
}

func TestAuthorContinueFromPreviousBatch(t *testing.T) {
	src := interactiveHome(t)
	interaction(t, 0, sampleBatch+"y\n", "fix", "author.json", "--interactive")
	first := records(t, 1)[0]
	middle := read(t, first.Revision)
	two := interaction(t, 0, "4\n"+productAnswers+"y\ny\n", "fix", first.Revision, "--interactive")
	if !strings.Contains(two, "Overall decision  ALLOW") {
		t.Fatal(two)
	}
	all := records(t, 2)
	second := all[0]
	if first.ID == second.ID {
		second = all[1]
	}
	if !bytes.Contains(read(t, second.Revision), []byte(`"version":3`)) {
		t.Fatal("incorrect revision")
	}
	call(t, 0, nil, "reassess", first.Revision, "--bundle", second.bundlePath())
	for i, r := range []record{second, first} {
		interaction(t, 0, "", "undo", "--last")
		if !bytes.Equal(read(t, filepath.Join(r.undoPath(), "working.json")), [][]byte{middle, src}[i]) {
			t.Fatal("incorrect restore order")
		}
		call(t, 0, nil, "compare", filepath.Join(r.bundlePath(), "before.json"), filepath.Join(r.undoPath(), "after.json"))
	}
}
