package cli

import (
	"bytes"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"

	"github.com/embedharbor/ehbom/internal/bundle"
	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

func obj(o any) c.Object { m, _ := o.(c.Object); return m }
func text(v any) string  { s, _ := v.(string); return s }
func list(v any) []any   { s, _ := v.([]any); return s }

func terminal(w io.Writer, r c.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "ehbom %s    %s    %s\n", engine.Version, r.Execution, r.Gate)
	for _, k := range r.Run.Scope.Profiles {
		section := obj(r.Assessment[k])
		fmt.Fprintf(&b, "%-9s %s\n", strings.ToUpper(k), text(section["status"]))
		if k == "format" {
			formatFindings(&b, section)
			for _, v := range list(section["coverageGaps"]) {
				fmt.Fprintf(&b, "  Coverage: %s\n", strconv.QuoteToASCII(text(v)))
			}
		} else {
			profileFindings(&b, k, section, obj(r.Assessment["format"]))
		}
	}
	if r.Command == "inspect" && len(r.Run.Scope.Profiles) == 1 {
		b.WriteString("Format only. Use --profile all to include CISA, BSI and CRA.\n")
	}
	if r.Gate != "ALLOW" {
		b.WriteString("Review the selected checks. Use --details PATH for evidence.\n")
	}
	if r.Gate == "BLOCK" && !r.Run.Scope.DetachedSignature {
		b.WriteString("To review possible repairs, run ehbom fix FILE --interactive with the same profiles.\n")
	}
	_, e := io.WriteString(w, b.String())
	return e
}

var page = template.Must(template.New("review").Parse(`<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>SBOM review · ehbom</title><style>
body{max-width:65rem;margin:3rem auto;padding:0 1.5rem;font:16px/1.6 system-ui;color:#153447}
header{font-weight:bold;letter-spacing:.1em;color:#07645e}h1{font-size:2rem;margin-bottom:0}
strong{font-size:1.3rem}section{padding:1rem 1.2rem;background:#f2f6fb;margin:1rem 0}
table{border-collapse:collapse;width:100%}td,th{text-align:left;border-bottom:1px solid #cadbe4;padding:.6rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere}summary{cursor:pointer}small{color:#496374}
</style></head><body><header>EHBOM / LOCAL REVIEW</header><h1>SBOM assessment</h1>
<p>Imported report · verify the original separately. No proof of origin, signature trust or compliance.</p>
<section><strong>{{.gate}}</strong> · {{.execution}} · {{.command}} · {{.version}}</section>
<table><tr><th>Selected profile</th><th>Result</th></tr>{{range $name,$state:=.statuses}}<tr><td>{{$name}}</td><td>{{$state}}</td></tr>{{end}}</table>
<h2>Checks</h2><table>{{range $k,$v:=.checks}}<tr><td>{{$k}}</td><td>{{$v}}</td></tr>{{end}}</table>
{{if .details}}<details><summary>Private evidence and coverage</summary><pre>{{.details}}</pre></details>{{else}}<p>Summary only. Evidence and coverage details are not included.</p>{{end}}
<small>Offline candidate · raw states and file gate have distinct meanings.</small></body></html>`))

func render(b []byte, path string, private bool) (any, int, error) {
	if engine.Protected(b) {
		return nil, 2, usage
	}
	var r c.Report
	var data c.Object
	if c.Decode(b, &r) == nil && r.Kind == "assessment" && r.ContractVersion == c.Version && engine.ValidScope(r.Run.Scope) {
		data = engine.Summary(r)
		if r.Run.Core != engine.Version || !engine.Consistent(r) {
			return nil, 2, usage
		}
		if private {
			data["details"] = string(b)
		}
	} else {
		if private || c.Decode(b, &data) != nil || data["kind"] != "summary" || text(data["version"]) != engine.Version {
			return nil, 2, usage
		}
		if !validSummary(data) {
			return nil, 2, usage
		}
	}
	var buf bytes.Buffer
	if e := page.Execute(&buf, data); e != nil {
		return nil, 2, usage
	}
	if e := bundle.Save(path, buf.Bytes()); e != nil {
		return nil, 2, e
	}
	return c.Object{"kind": "report", "details": private}, 0, nil
}
func validSummary(s c.Object) bool {
	for k := range s {
		switch k {
		case "kind", "contractVersion", "version", "command", "execution", "gate", "exitCode", "profiles", "strictEmbeddedSignature", "statuses", "checks":
		default:
			return false
		}
	}
	if fmt.Sprint(s["contractVersion"]) != "1" || len(obj(s["statuses"])) == 0 || obj(s["checks"]) == nil {
		return false
	}
	if s["command"] != "validate" && s["command"] != "inspect" {
		return false
	}
	if s["gate"] != "ALLOW" && s["gate"] != "BLOCK" && s["gate"] != "HOLD" && s["gate"] != "NOT_APPLICABLE" {
		return false
	}
	switch s["execution"] {
	case "COMPLETE", "INCOMPLETE", "UNSUPPORTED":
	default:
		return false
	}
	for k, val := range obj(s["statuses"]) {
		switch k {
		case "format", "cisa", "bsi", "cra":
		default:
			return false
		}
		switch val {
		case "VALID", "INVALID", "FORMAT_REJECTED", "UNSUPPORTED", "INCOMPLETE", "ENGINE_ERROR", "PARTIAL", "COMPLETE", "NOT_ASSESSED", "ERROR", "PASSED", "FAILED", "REVIEW_REQUIRED":
		default:
			return false
		}
	}
	for k, val := range obj(s["checks"]) {
		switch k {
		case "PASSED", "FAILED", "REVIEW_REQUIRED", "NOT_APPLICABLE", "NOT_ASSESSED", "NOT_EVALUATED", "WARNING", "ERROR", "UNKNOWN":
		default:
			return false
		}
		if _, e := strconv.ParseUint(fmt.Sprint(val), 10, 32); e != nil {
			return false
		}
	}
	return true
}
