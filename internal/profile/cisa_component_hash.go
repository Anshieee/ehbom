package profile

import "encoding/hex"

func assessCycloneDXHashes(doc *Document, id string) standardRule {
	return scopedComponentRule(doc, id, func(component Object, path string, record func(standardEvidence)) {
		var executable []string
		for _, item := range arr(component["properties"]) {
			p := obj(item)
			if text(p, "name") == "bsi:component:executable" {
				executable = append(executable, text(p, "value"))
			}
		}
		if len(executable) == 1 && executable[0] == "non-executable" {
			record(standardEvidence{Status: "NOT_APPLICABLE", Code: "COMPONENT_NON_EXECUTABLE", JSONPointer: cisaPointer(path + "/properties")})
			return
		}
		executableKnown := len(executable) == 1 && executable[0] == "executable"
		if len(executable) == 0 {
			switch text(component, "mime-type") {
			case "application/x-executable", "application/x-pie-executable", "application/x-sharedlib", "application/vnd.microsoft.portable-executable":
				executableKnown = true
			}
		}
		found := false
		observe := func(hashes []any, prefix string) {
			for i, value := range hashes {
				found = true
				item := cisaHashDeclaration(id, obj(value), bsiIndex(prefix, i))
				if id == "2.5" && !executableKnown && item.Status == rulePassed {
					item.Status, item.Code = ruleUnassessed, "EXECUTABLE_SCOPE_UNKNOWN"
				}
				record(item)
			}
		}
		for i, reference := range arr(component["externalReferences"]) {
			ref := obj(reference)
			if text(ref, "type") == "distribution" {
				observe(arr(ref["hashes"]), bsiIndex(path+"/externalReferences", i)+"/hashes")
			}
		}
		// Original component hashes are attributable to this component. Hashes on
		// VCS, license, source distribution and other external objects are not.
		observe(arr(component["hashes"]), path+"/hashes")
		if !found {
			for _, fields := range executableChecksumProperties(component, path) {
				if item, ok := fields.observation(id); ok {
					found = true
					record(item)
				}
			}
		}
		if !found {
			if id == "2.5" {
				if item, ok := digestDisclosure(component, path); ok {
					record(item)
					return
				}
			}
			if disclosure, ok := localAlternative(doc, component, path, id); ok {
				record(disclosure)
				return
			}
			item := standardEvidence{Status: ruleUnassessed, Code: "EXECUTABLE_SCOPE_UNKNOWN", JSONPointer: cisaPointer(path)}
			if executableKnown {
				item.Status, item.Code = ruleFailed, "DECLARATION_MISSING_OR_INVALID"
			}
			record(item)
		}
	})
}

func cisaHashDeclaration(id string, hash Object, path string) standardEvidence {
	algorithm := text(hash, "alg")
	size := cisaHashSize(algorithm)
	item := standardEvidence{Status: rulePassed, JSONPointer: cisaPointer(path)}
	if id == "2.6" {
		item.Actual, item.Code = cisaBounded(algorithm), "HASH_ALGORITHM_DECLARED"
		switch {
		case algorithm == "" || cisaWeakHash.MatchString(algorithm):
			item.Status, item.Code = ruleFailed, "HASH_ALGORITHM_MISSING_OR_WEAK"
			item.JSONPointer = cisaPointer(path + "/alg")
		case size == 0:
			item.Status, item.Code = ruleUnassessed, "HASH_ALGORITHM_NOT_VERIFIED"
		case text(hash, "content") != "" && len(text(hash, "content")) != size:
			item.Status, item.Code = ruleFailed, "HASH_LENGTH_MISMATCH"
			item.JSONPointer = cisaPointer(path + "/alg")
		}
		return item
	}
	digest := text(hash, "content")
	item.Code = "HASH_DECLARED"
	if digest == "" {
		item.Status, item.Code = ruleFailed, "DECLARATION_MISSING_OR_INVALID"
	} else if size > 0 && len(digest) != size {
		item.Status, item.Code = ruleFailed, "HASH_LENGTH_MISMATCH"
	} else if _, err := hex.DecodeString(digest); err != nil {
		item.Status, item.Code = ruleFailed, "HASH_NOT_HEXADECIMAL"
	}
	if item.Status == ruleFailed {
		item.JSONPointer = cisaPointer(path + "/content")
	}
	return item
}
