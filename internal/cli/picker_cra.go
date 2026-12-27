package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	c "github.com/embedharbor/ehbom/pkg/contract"
)

// Only inventory components can be selected. A duplicate declaration anywhere
// in the document (including a tool or service) makes the reference ambiguous.
func pickProductRefs(doc c.Object, out io.Writer) (map[string]bool, error) {
	counts := map[string]int{}
	var count func(any)
	count = func(v any) {
		switch x := v.(type) {
		case c.Object:
			if ref := strings.TrimSpace(text(x["bom-ref"])); ref != "" {
				counts[ref]++
			}
			for _, child := range x {
				count(child)
			}
		case []any:
			for _, child := range x {
				count(child)
			}
		}
	}
	count(doc)

	const limit = 16
	var b strings.Builder
	refs := map[string]bool{}
	var visit func(c.Object)
	visit = func(parent c.Object) {
		for _, item := range list(parent["components"]) {
			node := obj(item)
			ref := text(node["bom-ref"])
			if counts[ref] == 1 && len(ref) <= 512 && !strings.HasPrefix(ref, "urn:cdx:") && strings.IndexFunc(ref, func(r rune) bool { return !strconv.IsPrint(r) }) == -1 {
				refs[ref] = true
				if len(refs) <= limit {
					fmt.Fprintf(&b, "  %q  %s", ref, displayText(text(node["name"]), 80))
					if version := text(node["version"]); version != "" {
						fmt.Fprintf(&b, "@%s", displayText(version, 64))
					}
					b.WriteByte('\n')
				}
			}
			visit(node)
		}
	}
	visit(doc)
	if len(refs) > limit {
		fmt.Fprintf(&b, "  … %d more. See the source SBOM for the full list.\n", len(refs)-limit)
	}
	_, err := fmt.Fprintf(out, "Available local component bom-refs (%d). Select only confirmed direct dependencies.\n%s", len(refs), b.String())
	return refs, err
}

func pickDirectRefs(answer string, available map[string]bool) ([]string, bool) {
	var refs []string
	if strings.HasPrefix(answer, "[") {
		// Use a JSON array to address literal refs containing delimiters.
		if json.Unmarshal([]byte(answer), &refs) != nil {
			return nil, false
		}
	} else {
		if strings.Contains(answer, ",") && available[answer] {
			return nil, false
		}
		refs = strings.Split(answer, ",")
		for i := range refs {
			refs[i] = strings.TrimSpace(refs[i])
		}
	}
	seen := map[string]bool{}
	for _, ref := range refs {
		if !available[ref] || seen[ref] {
			return nil, false
		}
		seen[ref] = true
	}
	return refs, len(refs) <= 250
}

func pickProduct(doc c.Object, ask func(string) (string, error), out io.Writer) (c.Object, error) {
	if _, err := fmt.Fprintln(out, "The SBOM lacks a product subject. Its direct dependencies need a product bom-ref.\nEnter verified product details. Leave any answer blank to cancel if facts are unknown."); err != nil {
		return nil, err
	}
	v := c.Object{}
	for _, field := range []struct{ key, prompt string }{
		{"type", "Product type (e.g. application or library)"},
		{"name", "Product name"},
		{"version", "Product version"},
		{"ref", "New product bom-ref (unused, A-Z a-z 0-9 . + -)"},
		{"purl", "Product PURL with the same name and version"},
		{"manufacturer", "Product manufacturer"},
		{"email", "Manufacturer contact email"},
		{"declaredLicense", "Declared product license (single SPDX ID from the producer)"},
		{"license", "Concluded product license (single SPDX ID from your assessment)"},
	} {
		answer, err := ask(field.prompt)
		if err != nil || answer == "" {
			return nil, err
		}
		v[field.key] = answer
	}
	refs, err := pickProductRefs(doc, out)
	if err != nil {
		return nil, err
	}
	for {
		answer, err := ask("Direct dependency bom-refs (comma-separated or JSON array, [] only for confirmed none)")
		if err != nil || answer == "" {
			return nil, err
		}
		targets, ok := pickDirectRefs(answer, refs)
		if ok {
			v["dependsOn"] = targets
			break
		}
		if _, err = fmt.Fprintln(out, "Use up to 250 unique local component bom-refs. Use a JSON array for refs containing commas."); err != nil {
			return nil, err
		}
	}
	for {
		answer, err := ask("Overall dependency coverage for this product (complete or incomplete)")
		if err != nil || answer == "" {
			return nil, err
		}
		if scope := strings.ToLower(answer); scope == "complete" || scope == "incomplete" {
			v["coverage"] = scope
			return v, nil
		}
	}
}
