package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

type pickVector struct {
	Profiles                   []string
	Raw, Facts                 []byte
	Method, Outcome, Candidate string
}

// Reproduce the answers an operator would enter for a synthetic positive case.
// Never use a facts file as a shortcut through the picker under test.
func (tc pickVector) answers(t *testing.T, report c.Report) string {
	t.Helper()
	var facts c.Object
	if err := json.Unmarshal(tc.Facts, &facts); err != nil || facts["synthetic"] != true {
		t.Fatal("expected synthetic facts")
	}
	target := obj(facts["target"])
	var args []string
	for i, it := range pickCandidates(tc.Raw, report) {
		if it.path == target["pointer"] && it.method == tc.Method && it.ref == target["componentRef"] {
			args = []string{strconv.Itoa(i + 1)}
			break
		}
	}
	if len(args) == 0 {
		t.Fatal("missing choice", tc.Method, target["pointer"])
	}
	v := facts["value"]
	m := obj(v)
	switch tc.Method {
	case "REMOVE_TRAILING_COMMA":
	case "MIGRATE_LEGACY_TOOL_MODEL":
		args = append(args, "y")
	case "ENTER_GENERATOR":
		args = append(args, text(m["name"]), text(m["version"]))
	case "RECONCILE_COMPONENT_VERSION":
		args = append(args, text(m["version"]))
	case "NORMALIZE_DIGEST", "NORMALIZE_ALGORITHM", "FIX_HASH_BINDING", "FIX_DISTRIBUTION_HASH_LABEL":
		args = append(args, text(m["artifact"]), text(m["alg"]), text(m["content"]))
	case "FIX_LICENSE_EXCEPTION":
		args = append(args, text(m["license"]), text(m["exception"]))
	case "ENTER_FILE_FACTS":
		args = append(args, text(m["filename"]), text(m["executable"]), text(m["archive"]), text(m["structured"]), text(m["url"]), text(m["sha512"]), "y")
	case "REMOVE_REDUNDANT_FIELDS":
		args = append(args, text(list(m["fields"])[0]), "y")
	case "ENTER_COVERAGE":
		args = append(args, text(m["aggregate"]), "y")
	case "DECLARE_CRA_PRODUCT":
		for _, key := range []string{"type", "name", "version", "ref", "purl", "manufacturer", "email", "declaredLicense", "license"} {
			args = append(args, text(m[key]))
		}
		var refs []string
		for _, dep := range list(m["dependsOn"]) {
			refs = append(refs, text(dep))
		}
		if len(refs) == 0 {
			refs = []string{"[]"}
		}
		args = append(args, strings.Join(refs, ","), text(m["coverage"]), "y")
	case "ENTER_DEPENDENCIES":
		ref := "[]"
		if ds := list(m["dependsOn"]); len(ds) > 0 {
			ref = text(ds[0])
		}
		scope := "no"
		if m["confirmedScope"] == true {
			scope = "yes"
		}
		args = append(args, ref, scope, "y")
	default:
		args = append(args, fmt.Sprint(v))
	}
	return strings.Join(args, "\n") + "\n"
}

func (tc pickVector) verify(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	scope, err := c.Selection(tc.Profiles, false, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := engine.Validate(ctx, tc.Raw, scope)
	if err != nil {
		t.Fatal(err)
	}
	in := bufio.NewReader(strings.NewReader(tc.answers(t, r)))
	choices, err := pickManyFacts(ctx, in, io.Discard, tc.Raw, r)
	if err != nil || len(choices) != 1 {
		t.Fatalf("facts missing: %v", err)
	}
	facts := choices[0]
	plan, err := engine.Plan(ctx, tc.Raw, facts, scope)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Output.SHA256 != tc.Candidate || plan.Proposal["origin"] != "USER_SUPPLIED_UNVERIFIED" || plan.Proposal["synthetic"] != false {
		t.Fatal("unexpected revision or provenance")
	}
	data, err := c.Encode(plan)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := engine.Apply(ctx, tc.Raw, facts, data, c.Digest(data))
	if err != nil {
		t.Fatal(err)
	}
	undo, err := engine.Undo(ctx, tc.Raw, bundle)
	if err != nil || !bytes.Equal(undo["working.json"], tc.Raw) {
		t.Fatalf("undo failed: %v", err)
	}
}

func TestPicker(t *testing.T) {
	for _, s := range []struct{ name, profile string }{
		{"bom", "format"}, {"author", "all"}, {"cra", "cra"}, {"bsi", "bsi"}, {"cdx14", "all"}, {"cdx15", "all"}, {"cdx17", "all"}, {"spdx23-missing", "all"}, {"spdx3-missing", "all"},
	} {
		t.Run(s.name, func(t *testing.T) {
			f := s.name + "-facts"
			if s.name == "bom" {
				f = "facts"
			}
			tc := pickVector{Profiles: []string{s.profile}, Raw: read(t, "../../testdata/"+s.name+".json"), Facts: read(t, "../../testdata/"+f+".json")}
			scope, _ := c.Selection(tc.Profiles, false, false)
			p, err := engine.Plan(t.Context(), tc.Raw, tc.Facts, scope)
			if err != nil {
				t.Fatal(err)
			}
			tc.Candidate = p.Output.SHA256
			tc.Method = text(obj(p.Proposal["intent"])["method"])
			tc.verify(t)
		})
	}
	// Optional full matrix: use a fresh directory produced by a single
	// EHBOM_VECTOR_DIR=<dir> go test -count=1 ./internal/repair run.
	dir := os.Getenv("EHBOM_PICKER_VECTORS")
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	methods := map[string]bool{}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "vector-") || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		var tc pickVector
		if err := json.Unmarshal(read(t, filepath.Join(dir, entry.Name())), &tc); err != nil {
			t.Fatal(err)
		}
		if tc.Outcome == "EDIT_ONLY" {
			continue
		}
		methods[tc.Method] = true
		t.Run(tc.Method, tc.verify)
	}
	if len(methods) != 38 {
		t.Fatalf("found %d guided methods, want 38", len(methods))
	}
}

func TestPickerCancellationAndScope(t *testing.T) {
	src := read(t, "../../testdata/author.json")
	for _, tc := range []struct{ profile, input, notice string }{
		{"format", "", "No guided repair"},
		{"all", "abc\n99\n0\n", "Choose a listed number"},
		{"all", "1\n\n", "Cancelled"},
	} {
		scope, _ := c.Selection([]string{tc.profile}, false, false)
		report, err := engine.Validate(t.Context(), src, scope)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		b, err := pickManyFacts(t.Context(), bufio.NewReader(strings.NewReader(tc.input)), &out, src, report)
		if b != nil || err != nil || !strings.Contains(out.String(), tc.notice) {
			t.Fatal("unexpected cancellation", err, out.String())
		}
	}
	for _, action := range []pickChoice{
		{method: "ENTER_DEPENDENCIES", data: c.Object{"ref": "app"}},
		{method: "MIGRATE_LEGACY_TOOL_MODEL", data: c.Object{}},
		{method: "ENTER_GENERATOR"},
	} {
		v, e := action.value(bufio.NewReader(strings.NewReader("\n")), io.Discard)
		if e != nil || v != nil {
			t.Fatal("blank response became an assertion", action.method)
		}
	}
}

func TestPickNumbers(t *testing.T) {
	for answer, want := range map[string][]int{
		"1": {1}, "1,3-5": {1, 3, 4, 5}, "1，3，4，5": {1, 3, 4, 5},
		" 7 2  1 ": {7, 2, 1}, "15, 1-3 12， 9": {15, 1, 2, 3, 12, 9},
	} {
		got, reason := pickNumbers(answer, 15)
		if reason != "" || !slices.Equal(got, want) {
			t.Errorf("%q gave %v %s", answer, got, reason)
		}
	}
	if got, why := pickNumbers("1-32", 50); len(got) != 32 || why != "" {
		t.Fatal("expected 32 choices", why)
	}
	for _, answer := range []string{"", "0", "-1", "+1", "1,2,", "1,,2", "1, ,3", ",1", "1,0", "01", "7-4", "1-1", "1-", "3-4-5", "1-4,3", "1 1", "1,1", "1,5-7,6", "1-33", "1-31,32,33", "51", "1-51", "1-99999999999999999999", "a,b"} {
		if got, why := pickNumbers(answer, 50); got != nil || why == "" {
			t.Errorf("accepted invalid selection %q", answer)
		}
	}
}

func TestPickerBatch(t *testing.T) {
	raw := read(t, "../../testdata/author.json")
	scope, _ := c.Selection([]string{"all"}, false, false)
	r, err := engine.Validate(t.Context(), raw, scope)
	if err != nil {
		t.Fatal(err)
	}
	run := func(input string) ([][]byte, string, error) {
		var out bytes.Buffer
		b, e := pickManyFacts(t.Context(), bufio.NewReader(strings.NewReader(input)), &out, raw, r)
		return b, out.String(), e
	}
	t.Run("original binding and prompt order", func(t *testing.T) {
		in := bufio.NewReader(strings.NewReader("3，1 4-5\n2.4.0\nHP\n2026-01-01T00:00:00Z\nbuild\ny\n"))
		var prompts bytes.Buffer
		facts, err := pickManyFacts(t.Context(), in, &prompts, raw, r)
		out := prompts.String()
		if err != nil || len(facts) != 4 || !strings.Contains(out, "Selected 4 repairs [3 1 4 5]") || strings.Contains(out, "Apply these changes?") {
			t.Fatal("expected four records without approval", err, out)
		}
		if line, e := in.ReadString('\n'); e != nil || line != "y\n" {
			t.Fatal("picker consumed final approval", e)
		}
		for i, want := range []struct {
			number            int
			rule, path, value string
		}{
			{3, "CISA 1.5", "/metadata/tools/components/0/version", "2.4.0"},
			{1, "CISA 1.3", "/metadata/authors/0/name", "HP"},
			{4, "CISA 1.7", "/metadata/timestamp", "2026-01-01T00:00:00Z"},
			{5, "CISA 1.8", "/metadata/lifecycles/0/phase", "build"},
		} {
			var f c.Object
			if c.Decode(facts[i], &f) != nil || f["sourceSha256"] != c.Digest(raw) || obj(f["target"])["pointer"] != want.path || f["value"] != want.value {
				t.Fatalf("unexpected facts %d", i)
			}
			_, rest, ok := strings.Cut(out, fmt.Sprintf("Repair %d/4  [%d] %s", i+1, want.number, want.rule))
			if !ok || !strings.Contains(rest, want.path) {
				t.Fatalf("missing step description %d", i)
			}
			out = rest
		}
	})
	t.Run("reject whole selection before prompting", func(t *testing.T) {
		facts, out, err := run("1,3,3\n1,9999\n1-2,2\nq\n")
		if facts != nil || err != nil || strings.Contains(out, "Enter SBOM author") || !strings.Contains(out, "more than once") || !strings.Contains(out, "Choose a listed number") {
			t.Fatal(err, out)
		}
	})
	t.Run("discard partial input", func(t *testing.T) {
		for _, input := range []string{"1,3\nHP\n\n", "1,3\nHP\n", "1,3\nHP\npartial"} {
			facts, out, err := run(input)
			if facts != nil || !strings.Contains(out, "Repair 2/2") || (strings.HasSuffix(input, "\n\n") != (err == nil)) {
				t.Fatal("partial answers accepted", err, out)
			}
		}
	})
}
