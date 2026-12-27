package cli

import (
	"fmt"
	"strings"

	c "github.com/embedharbor/ehbom/pkg/contract"
)

func formatFindings(b *strings.Builder, section c.Object) {
	rows := list(section["findings"])
	const limit = 12
	for _, item := range rows[:min(len(rows), limit)] {
		row := obj(item)
		loc := obj(row["location"])
		pointer := text(loc["jsonPointer"])
		if key := text(loc["property"]); key != "" {
			// Required keys are reported against their parent. Other diagnostic
			// locations can already include the property itself.
			suffix := "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
			if row["schemaKeyword"] == "required" || !strings.HasSuffix(pointer, suffix) {
				pointer += suffix
			}
		}
		if line := loc["line"]; line != nil {
			pointer += fmt.Sprintf(" (line %v, column %v)", line, loc["column"])
		}
		message := text(row["nativeMessage"])
		if message == "" {
			message = text(row["message"])
		}
		advice := "Review the declaration against the selected specification."
		switch row["stage"] {
		case "INPUT", "JSON_SYNTAX":
			advice = "Check the input size, UTF-8 encoding, JSON syntax and duplicate keys."
		case "VERSION_SUPPORT", "FORMAT_DETECTION":
			advice = "Check the declared format and version with ehbom capabilities."
		case "SCHEMA_VALIDATION":
			advice = "Correct the field using the schema for this SBOM version."
			if row["schemaKeyword"] == "required" {
				advice = "Supply the missing field from a verified source."
			}
		}
		if row["code"] == "ENGINE_ERROR" {
			advice = "The assessment is incomplete. Retry before making a decision."
		}
		fmt.Fprintf(b, "  %s  %s  %s\n", text(row["stage"]), text(row["code"]), displayText(pointer, 160))
		findingAdvice(b, message, advice)
	}
	if len(rows) > limit {
		fmt.Fprintf(b, "  %d more format findings. Use --details PATH for locations.\n", len(rows)-limit)
	}
	if obj(section["summary"])["findingsTruncated"] == true {
		b.WriteString("  The engine limit was reached. Some findings are unavailable.\n")
	}
}

func findingAdvice(b *strings.Builder, reason, next string) {
	if reason != "" {
		fmt.Fprintf(b, "    Why   %s\n", displayText(reason, 320))
	}
	if next != "" && next != reason {
		fmt.Fprintf(b, "    Next  %s\n", displayText(next, 320))
	}
}

func profileFindings(b *strings.Builder, profile string, section, format c.Object) {
	key, id := "rules", "id"
	if profile == "cisa" {
		key = "requirements"
	} else if profile == "bsi" {
		id = "code"
	}
	var unassessed []string
	for _, item := range list(section[key]) {
		row := obj(item)
		rule, status := text(row[id]), text(row["status"])
		title := displayText(rule+"  "+text(row["title"]), 120)
		switch status {
		case "PASSED", "NOT_APPLICABLE":
			continue
		case "NOT_ASSESSED":
			unassessed = append(unassessed, title)
			continue
		}
		fmt.Fprintf(b, "  %s  %s\n", status, title)
		reason, next := text(row["reason"]), text(row["recommendation"])
		evidence := list(row["findings"])
		switch profile {
		case "cisa":
			reason, next = text(row["explanation"]), text(row["suggestedResolution"])
			evidence = list(row["evidence"])
			if rule == "1.3" && format["format"] == "CYCLONEDX" {
				next += " Review /metadata/authors."
			}
		case "cra":
			reason = text(row["description"])
			evidence = nil
			for _, raw := range list(section["findings"]) {
				if f := obj(raw); f["ruleId"] == rule {
					evidence = append(evidence, raw)
					if next == "" {
						next = text(f["recommendation"])
					}
				}
			}
		}
		var locations []string
		for _, raw := range evidence {
			f := obj(raw)
			if state := text(f["status"]); state != "" && state != status {
				continue
			}
			pointer := text(f["jsonPointer"])
			if pointer == "" {
				continue
			}
			locations = append(locations, displayText(pointer, 140))
			if len(locations) == 4 {
				locations[3] = "…"
				break
			}
		}
		if len(locations) != 0 {
			fmt.Fprintf(b, "    At    %s\n", strings.Join(locations, ", "))
		}
		findingAdvice(b, reason, next)
	}
	if len(unassessed) > 0 {
		fmt.Fprintf(b, "  NOT_ASSESSED (%d)\n", len(unassessed))
		for _, title := range unassessed {
			fmt.Fprintf(b, "    %s\n", title)
		}
	}
}
