package repair

import (
	"regexp"
	"strings"
)

var digestField = regexp.MustCompile("^/(?:externalReferences/[0-9]+/)?hashes/[0-9]+/(?:alg|content)$")

func executableComponent(component object) bool {
	count := 0
	for _, raw := range arr(component["properties"]) {
		if obj(raw)["name"] == "bsi:component:executable" {
			if obj(raw)["value"] != "executable" {
				return false
			}
			count++
		}
	}
	return count == 1
}

func normalizeAlg(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "SHA256", "SHA-256", "SHA_256":
		return "SHA-256"
	case "SHA512", "SHA-512", "SHA_512":
		return "SHA-512"
	}
	return ""
}

// Only normalize complete digest bytes. The algorithm and complete bytes
// have to be supplied independently. A missing algorithm is never inferred
// from length. Delivery artifacts additionally bind to the actual locator.
func (e *editor) correctHash(v object) error {
	path, field := parent(e.path)
	list, _ := parent(path)
	base, _ := parent(list)
	row, _ := get(e.doc, path)
	h := obj(row)
	if !keys(v, "alg", "content", "artifact") {
		return errFacts
	}
	alg, content := str(v["alg"]), str(v["content"])
	size := map[string]int{"SHA-256": 32, "SHA-512": 64}[alg]
	if size == 0 || !validDigest(content, size) {
		return errFacts
	}
	distribution := base != e.base
	if distribution {
		raw, _ := get(e.doc, base)
		ref := obj(raw)
		if ref["type"] != "distribution" || alg != "SHA-512" || !webURL(str(v["artifact"])) || ref["url"] != v["artifact"] {
			return errTarget
		}
		if occurrences(e.owner, str(ref["url"])) != 1 {
			return errTarget
		}
	} else if !executableComponent(e.owner) || !validText(v["artifact"], 512) || v["artifact"] != e.owner["bom-ref"] {
		return errTarget
	}
	siblings, _ := get(e.doc, list)
	if len(arr(siblings)) != 1 {
		return errTarget
	}
	e.aliases = []string{list, path}
	old := str(h["content"])
	if field == "content" {
		if distribution || h["alg"] != alg {
			return errTarget
		}
		value := strings.TrimSpace(old)
		if strings.Contains(value, ":") {
			for _, pair := range strings.Split(value, ":") {
				if !validDigest(pair, 1) {
					return errTarget
				}
			}
			value = strings.ReplaceAll(value, ":", "")
		}
		if !strings.EqualFold(value, content) {
			return errTarget
		}
		return e.scalar("NORMALIZE_DIGEST", content, "cisa:2.5")
	}
	if old != content {
		return errTarget
	}
	if _, exists := h["alg"]; !exists && !distribution {
		return e.scalar("FIX_HASH_BINDING", alg, "cisa:2.6")
	}
	if normalizeAlg(str(h["alg"])) != alg {
		return errTarget
	}
	if distribution {
		return e.scalar("FIX_DISTRIBUTION_HASH_LABEL", alg, "bsi:deployable-hash")
	}
	return e.scalar("NORMALIZE_ALGORITHM", alg, "cisa:2.6")
}

func occurrences(owner object, url string) int {
	count := 0
	for _, raw := range arr(owner["externalReferences"]) {
		if obj(raw)["url"] == url {
			count++
		}
	}
	return count
}
