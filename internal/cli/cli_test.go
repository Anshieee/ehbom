package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/embedharbor/ehbom/pkg/contract"
)

func read(t *testing.T, path string) []byte {
	t.Helper()
	v, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func call(t *testing.T, want int, input []byte, args ...string) map[string]any {
	t.Helper()
	var out, err bytes.Buffer
	code := Run(context.Background(), append(args, "--json"), bytes.NewReader(input), &out, &err)
	if code != want || err.Len() != 0 {
		t.Fatalf("%s: want %d got %d %s %s", args[0], want, code, out.String(), err.String())
	}
	var v map[string]any
	if json.Unmarshal(out.Bytes(), &v) != nil {
		t.Fatalf("invalid response %s", out.Bytes())
	}
	return v
}
func TestCLIWorkflow(t *testing.T) {
	for _, tc := range []struct {
		name, profile string
		want          int
	}{
		{"bom", "format", 0}, {"author", "cisa,bsi,cra", 1}, {"cra", "cra", 0}, {"bsi", "bsi", 1},
		{"cdx14", "all", 1}, {"cdx15", "all", 1}, {"cdx17", "all", 1},
		{"spdx23-missing", "all", 1}, {"spdx3-missing", "all", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := t.TempDir()
			p := func(s string) string { return filepath.Join(out, s) }
			src := "../../testdata/" + tc.name + ".json"
			facts := "../../testdata/" + tc.name + "-facts.json"
			if tc.name == "bom" {
				facts = "../../testdata/facts.json"
			}
			raw := read(t, src)
			summary := call(t, 1, raw, "validate", "-", "--profile", tc.profile, "--details", p("before"), "--export-lock", p("lock"))
			if summary["gate"] != "BLOCK" {
				t.Fatal("unexpected gate")
			}
			call(t, 1, nil, "validate", src, "--lock", p("lock"), "--details", p("duplicate"))
			call(t, 0, nil, "compare", p("before"), p("duplicate"))
			call(t, 3, append(bytes.Clone(raw), ' '), "validate", "-", "--lock", p("lock"))
			call(t, 2, nil, "validate", src, "--lock", p("lock"), "--profile", "format")
			call(t, 0, nil, "plan", src, "--facts", facts, "--lock", p("lock"), "--out", p("plan"))
			review := call(t, 0, nil, "preview", p("plan"))
			approved := review["approvalSha256"].(string)
			apply := func(plan, digest, f string, want int) {
				t.Helper()
				call(t, want, nil, "apply", src, "--plan", plan, "--facts", f, "--accept-plan", digest, "--out-dir", p("bundle"))
			}
			apply(p("plan"), strings.Repeat("0", 64), facts, 5)
			altered := bytes.Replace(read(t, p("plan")), []byte("\"path\":"), []byte("\"unexpected\":"), 1)
			if err := os.WriteFile(p("forged"), altered, 0600); err != nil {
				t.Fatal(err)
			}
			apply(p("forged"), contract.Digest(altered), facts, 5)
			if _, e := os.Stat(p("bundle")); !os.IsNotExist(e) {
				t.Fatal("published without authority")
			}
			apply(p("plan"), approved, facts, 0)
			apply(p("plan"), approved, facts, 2)
			call(t, tc.want, nil, "validate", p("bundle/revised.json"), "--lock", p("bundle/after.lock.json"), "--details", p("fresh"))
			call(t, 0, nil, "compare", p("fresh"), p("bundle/after.json"))
			call(t, tc.want, nil, "reassess", src, "--bundle", p("bundle"), "--details", p("reassessed"))
			if !bytes.Equal(read(t, p("reassessed")), read(t, p("bundle/after.json"))) {
				t.Fatal("unstable reassessment")
			}
			call(t, 3, nil, "compare", p("before"), p("fresh"))
			call(t, 0, nil, "undo", src, "--bundle", p("bundle"), "--out-dir", p("restore"))
			if !bytes.Equal(raw, read(t, src)) || !bytes.Equal(raw, read(t, p("restore/working.json"))) {
				t.Fatal("source modified")
			}
			if !bytes.Equal(read(t, p("before")), read(t, p("restore/after.json"))) {
				t.Fatal("restored verdict differs")
			}
			if e := os.WriteFile(p("bundle/receipt.json"), []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
			call(t, 5, nil, "reassess", src, "--bundle", p("bundle"))
			call(t, 5, nil, "undo", src, "--bundle", p("bundle"), "--out-dir", p("second"))
			call(t, 0, nil, "report", p("fresh"), "--out", p("review.html"))
			if strings.Contains(string(read(t, p("review.html"))), contract.Digest(raw)) {
				t.Fatal("leak")
			}
		})
	}
}

func TestExitAndRedaction(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"", 1}, {"{broken", 1}, {"{\"a\":1,\"a\":1}", 1},
		{`{"bomFormat":"CycloneDX","specVersion":"8.0","name":"internal-fact"}`, 3},
		{`{"a":"-----BEGIN PRIVATE KEY-----internal-fact"}`, 1},
		{`{"a":"-----BEGIN PR\u0049VATE KEY-----internal-fact"}`, 1},
	} {
		m := call(t, tc.want, []byte(tc.in), "validate", "-")
		if strings.Contains(fmt.Sprint(m), "internal-fact") {
			t.Fatal("private input leaked")
		}
	}
	call(t, 2, nil, "validate", "-", "--strict")
	call(t, 2, nil, "validate", "-", "--profile", "bsi,unknown")
	call(t, 2, nil, "validate", "-", "--profile", "format", "--profile", "")
	call(t, 2, nil, "apply", "-")
	call(t, 2, nil, "validate", "nonexistent.file")
	call(t, 2, nil, "compare", "-", "-")
	call(t, 4, make([]byte, contract.MaxSource+1), "validate", "-")
	cmd := call(t, 0, nil, "inspect", "../../testdata/author.json")
	if cmd["gate"] == "ALLOW" {
		t.Fatal("inspect granted release")
	}
	call(t, 0, nil, "version")
	call(t, 0, nil, "capabilities")
}

func TestProfileCombinations(t *testing.T) {
	for i := 0; i < 8; i++ {
		args := []string{"validate", "../../testdata/author.json"}
		profiles := []any{"format"}
		for j, p := range []string{"cisa", "bsi", "cra"} {
			if i&(1<<j) != 0 {
				args = append(args, "--profile", p)
				profiles = append(profiles, p)
			}
		}
		want := 1
		if !(i > 0) {
			want = 0
		}
		r := call(t, want, nil, args...)
		if !reflect.DeepEqual(r["profiles"], profiles) {
			t.Fatal("selection lost")
		}
		if i&1 != 0 {
			strict := call(t, 1, nil, append(args, "--strict")...)
			if strict["strictEmbeddedSignature"] != true {
				t.Fatal("strict lost")
			}
		}
	}
}
