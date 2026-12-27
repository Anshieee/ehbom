package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	c "github.com/embedharbor/ehbom/pkg/contract"
)

// Keep the order the operator entered. Validate the entire selection before
// requesting any values, including ranges that cross a page boundary.
func pickNumbers(answer string, count int) ([]int, string) {
	var numbers []int
	seen := make(map[int]bool)
	invalid := "Choose a listed number, a comma-separated list or ascending ranges."
	parse := func(s string) (int, bool) {
		n, err := strconv.Atoi(s)
		return n, err == nil && n >= 1 && n <= count && strconv.Itoa(n) == s
	}
	for field := range strings.SplitSeq(strings.ReplaceAll(answer, "，", ","), ",") {
		if strings.TrimSpace(field) == "" {
			return nil, invalid
		}
		for part := range strings.FieldsSeq(field) {
			left, right, span := strings.Cut(part, "-")
			first, ok := parse(left)
			if !ok {
				return nil, invalid
			}
			last := first
			if span {
				last, ok = parse(right)
				if !ok || last <= first {
					return nil, invalid
				}
			}
			if last-first+1 > c.MaxBatch-len(numbers) {
				return nil, fmt.Sprintf("Choose at most %d repairs at a time.", c.MaxBatch)
			}
			for offset := range last - first + 1 {
				i := first + offset
				if seen[i] {
					return nil, fmt.Sprintf("Repair %d was selected more than once. Choose each number only once.", i)
				}
				seen[i] = true
				numbers = append(numbers, i)
			}
		}
	}
	return numbers, ""
}

func (it pickChoice) location() string {
	if it.path == "" {
		return "(document root)"
	}
	location := strconv.Quote(it.path)
	if base := text(it.data["base"]); base != "" {
		location += " for " + strconv.Quote(base)
	}
	return location
}

func pickManyFacts(ctx context.Context, in *bufio.Reader, out io.Writer, raw []byte, r c.Report) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	items := pickCandidates(raw, r)
	var summary []string
	statuses := make(map[string]string)
	for _, k := range r.Run.Scope.Profiles {
		set := checkSnapshot(k, obj(r.Assessment[k]))
		for name, check := range set.checks {
			statuses[strings.ToUpper(k)+" "+name] = check.status
		}
		stats := set.counts
		if stats["FAILED"] != 0 || stats["REVIEW_REQUIRED"] != 0 {
			notice := fmt.Sprintf("%s %d failed", strings.ToUpper(k), stats["FAILED"])
			if stats["REVIEW_REQUIRED"] != 0 {
				notice += fmt.Sprintf(", %d need review", stats["REVIEW_REQUIRED"])
			}
			summary = append(summary, notice)
		}
	}
	if len(summary) > 0 {
		if _, err := fmt.Fprintln(out, strings.Join(summary, "   ")); err != nil {
			return nil, err
		}
	}
	if len(items) == 0 {
		if r.Gate != "ALLOW" {
			return nil, workflowError{"NO_GUIDED_REPAIR", "No guided repair is available for these checks. Review the remaining issues with validate using the same profiles. No files changed."}
		}
		_, err := fmt.Fprintln(out, "No guided repair is available for these checks. Review the report with validate.\nUnsupported or unresolved items remain unchanged.")
		return nil, err
	}
	cancel := func() ([][]byte, error) {
		_, err := fmt.Fprintln(out, "Cancelled. No files changed.")
		return nil, err
	}
	const pageSize = 16
	page := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "\nAvailable repairs (%d). Some checks have multiple options or need external evidence.\n", len(items))
		end := min(page+pageSize, len(items))
		for j := page; j < end; j++ {
			it := items[j]
			fmt.Fprintf(&b, "  [%d] %s — %s", j+1, it.rule, it.label)
			if status := statuses[it.rule]; status != "" {
				fmt.Fprintf(&b, "  (%s)", changeLabel(status))
			}
			fmt.Fprintf(&b, "\n      %s\n", it.location())
		}
		if len(items) > pageSize {
			fmt.Fprintf(&b, "Showing %d–%d. Type n for next or p for previous.\n", page+1, end)
		}
		b.WriteString("Use confirmed facts only. The planner will check your selection.\n")
		if len(items) > 1 {
			fmt.Fprintf(&b, "Select up to %d repairs using commas, spaces or ranges", min(c.MaxBatch, len(items)))
			if len(items) >= 5 {
				b.WriteString(" (e.g. 1,3-5)")
			}
			b.WriteString(".\n")
		}
		if _, err := io.WriteString(out, b.String()); err != nil {
			return nil, err
		}
		answer, err := readAnswer(in, out, "Repair numbers (Enter to cancel): ")
		if err != nil {
			return nil, err
		}
		switch strings.ToLower(answer) {
		case "", "0", "q":
			return cancel()
		case "n":
			if end < len(items) {
				page = end
				continue
			}
		case "p":
			if page > 0 {
				page -= pageSize
				continue
			}
		}
		numbers, reason := pickNumbers(answer, len(items))
		if reason != "" {
			if _, err = fmt.Fprintln(out, reason); err != nil {
				return nil, err
			}
			continue
		}
		if len(numbers) > 1 {
			if _, err = fmt.Fprintf(out, "\nSelected %d repairs %v. Review all changes together after entering the facts.\nLeave a required answer blank to cancel the entire batch.\n", len(numbers), numbers); err != nil {
				return nil, err
			}
		}
		facts := make([][]byte, 0, len(numbers))
		digest := c.Digest(raw)
		for i, n := range numbers {
			if err = ctx.Err(); err != nil {
				return nil, err
			}
			it := items[n-1]
			if _, err = fmt.Fprintf(out, "\nRepair %d/%d  [%d] %s — %s\n  %s\n", i+1, len(numbers), n, it.rule, it.label, it.location()); err != nil {
				return nil, err
			}
			value, err := it.value(in, out)
			if err != nil {
				return nil, err
			}
			if value == nil {
				return cancel()
			}
			if err = ctx.Err(); err != nil {
				return nil, err
			}
			entry, err := c.Encode(c.Object{
				"contractVersion": 2, "kind": "facts", "origin": "USER_SUPPLIED_UNVERIFIED", "synthetic": false,
				"sourceSha256": digest, "method": it.method, "value": value,
				"target": c.Object{"pointer": it.path, "componentRef": it.ref},
				"record": c.Object{"buildId": "local-input:" + digest, "reference": "interactive entry"},
			})
			if err != nil {
				return nil, err
			}
			facts = append(facts, entry)
		}
		return facts, nil
	}
}

func (it pickChoice) value(in *bufio.Reader, out io.Writer) (any, error) {
	// An empty answer cancels the whole operation. In particular an empty list
	// of dependencies has to be asserted explicitly.
	ask := func(label string) (string, error) { return readAnswer(in, out, label+": ") }
	confirmed := func(prompt string, v c.Object, key string) (any, error) {
		s, err := ask(prompt + " [y/N]")
		if err != nil || (!strings.EqualFold(s, "y") && !strings.EqualFold(s, "yes")) {
			return nil, err
		}
		v[key] = true
		return v, nil
	}
	form := func(fields ...string) (any, error) {
		v := c.Object{}
		for j := 0; j < len(fields); j += 2 {
			s, err := ask(fields[j+1])
			if err != nil || s == "" {
				return nil, err
			}
			v[fields[j]] = s
		}
		if it.method == "ENTER_FILE_FACTS" {
			return confirmed("Are these all facts for the same delivered file?", v, "delivered")
		}
		return v, nil
	}
	label := it.label
	switch it.method {
	case "ENTER_DOCUMENT_REVISION":
		for {
			s, err := ask("Enter document revision (positive integer)")
			if err != nil || s == "" {
				return nil, err
			}
			if n, err := strconv.ParseUint(s, 10, 53); err == nil && n > 0 {
				return n, nil
			}
			if _, err = fmt.Fprintln(out, "Use 1 to 9007199254740991 or press Enter to cancel."); err != nil {
				return nil, err
			}
		}
	case "REMOVE_TRAILING_COMMA":
		return it.data["offset"], nil
	case "ENTER_CREATION_TIME":
		label += " (UTC, YYYY-MM-DDTHH:MM:SSZ)"
	case "ENTER_SERIAL_NUMBER":
		label += " (lowercase urn:uuid:…)"
	case "ENTER_LIFECYCLE":
		label += " (design, pre-build, build, post-build, operations, discovery or decommission)"
	case "ENTER_CREATOR_CONTACT", "ENTER_MANUFACTURER_CONTACT":
		label += " email"
	case "ENTER_DECLARED_LICENSE", "ENTER_CONCLUDED_LICENSE":
		label += " (SPDX expression)"
	case "CORRECT_DISCLOSURE":
		label += " (UNKNOWN, WITHHELD or CONFIRM_VERSION:<version>)"
	case "RECONNECT_REFERENCE":
		label += " (replacement bom-ref)"
	case "CORRECT_FORMAT_DECLARATION":
		label += " (CycloneDX)"
	case "ENTER_GENERATOR":
		return form("name", "Tool name", "version", "Tool version")
	case "DECLARE_CRA_PRODUCT":
		v, err := pickProduct(obj(it.data["doc"]), ask, out)
		if err != nil || v == nil {
			return nil, err
		}
		return confirmed("Is this the complete list of direct dependencies for the product?", v, "confirmedComplete")
	case "RECONCILE_COMPONENT_VERSION":
		version, err := ask("Enter verified version matching this component's PURL")
		if err != nil || version == "" {
			return nil, err
		}
		return c.Object{"previousVersion": it.data["previousVersion"], "purl": it.data["purl"], "version": version}, nil
	case "NORMALIZE_DIGEST", "NORMALIZE_ALGORITHM", "FIX_HASH_BINDING", "FIX_DISTRIBUTION_HASH_LABEL":
		return form("artifact", "Artifact bom-ref or distribution URL", "alg", "Verified algorithm (SHA-256 or SHA-512)", "content", "Full hexadecimal digest")
	case "FIX_LICENSE_EXCEPTION":
		return form("license", "SPDX license ID", "exception", "SPDX exception ID")
	case "ENTER_FILE_FACTS":
		return form("filename", "Filename", "executable", "Role (executable or non-executable)", "archive", "Packaging (archive or no archive)", "structured", "Structure (structured or unstructured)", "url", "Distribution URL", "sha512", "Full SHA-512 digest")
	case "MIGRATE_LEGACY_TOOL_MODEL":
		return confirmed("Convert the existing legacy tool declaration to CycloneDX 1.6?", it.data, "confirmedMigration")
	case "REMOVE_REDUNDANT_FIELDS":
		s, err := ask("Redundant fields to remove (purl, licenses, or both separated by a comma)")
		if err != nil || s == "" {
			return nil, err
		}
		fields := strings.Split(s, ",")
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		return confirmed("Have you confirmed redundancy against the linked SBOM?", c.Object{"fields": fields}, "confirmedRedundant")
	case "ENTER_COVERAGE":
		s, err := ask("Dependency coverage (complete or incomplete)")
		if err != nil || s == "" {
			return nil, err
		}
		return confirmed("Confirm this coverage for the selected component?", c.Object{"ref": it.data["ref"], "aggregate": s}, "confirmedScope")
	case "ENTER_DEPENDENCIES":
		s, err := ask("Direct dependency bom-refs separated by commas, or [] for no dependencies")
		if err != nil || s == "" {
			return nil, err
		}
		refs := []string{}
		if s != "[]" {
			for _, ref := range strings.Split(s, ",") {
				refs = append(refs, strings.TrimSpace(ref))
			}
		}
		v := c.Object{"ref": it.data["ref"], "dependsOn": refs}
		if it.data["spec"] == "1.6" {
			scope, err := ask("Also declare complete dependency coverage? (yes or no)")
			if err != nil || scope == "" {
				return nil, err
			}
			switch strings.ToLower(scope) {
			case "yes", "y":
				v["confirmedScope"] = true
			case "no", "n":
			default:
				return nil, nil
			}
		}
		return confirmed("Is this the complete list of direct dependencies?", v, "confirmedComplete")
	}
	s, err := ask("Enter " + label)
	if err != nil || s == "" {
		return nil, err
	}
	return s, nil
}
