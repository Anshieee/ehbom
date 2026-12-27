package profile

import (
	"regexp"
	"strings"

	purl "github.com/package-url/packageurl-go"
)

const versionConflict = "VERSION_CONFLICT"
const versionUncertain = "VERSION_UNCERTAIN"

var gitHash = regexp.MustCompile("(?i)^[0-9a-f]{7,64}$")
var releaseVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func versionPairObservation(component, version string, coordinate purl.PackageURL) (code, basis string) {
	other := coordinate.Version
	if strings.TrimSpace(version) == "" || other == "" || version == other || cisaUnknown(version) || cisaUnknown(other) {
		return "", ""
	}
	switch coordinate.Type {
	case "github", "gitlab", "bitbucket":
		left, right := strings.ToLower(version), strings.ToLower(other)
		if gitHash.MatchString(left) && gitHash.MatchString(right) {
			// Full object IDs are case-insensitive. Abbreviations require resolution
			// in the source repository, even if one is a prefix of the other.
			if (len(left) == 40 || len(left) == 64) && len(left) == len(right) {
				if left == right {
					return "", ""
				}
				return versionConflict, "DIFFERENT_GIT_OBJECT_IDS"
			}
			return versionUncertain, "GIT_REF_MAPPING"
		}
		if coordinate.Type == "github" && strings.EqualFold(coordinate.Namespace, "davegamble") &&
			strings.EqualFold(coordinate.Name, "cjson") && strings.EqualFold(component, "cjson") {
			release, tag := cjsonProducerVersion(version), cjsonReleaseTag(other)
			if release != "" && tag != "" {
				if release == tag {
					return "", ""
				}
				return versionConflict, "DIFFERENT_CJSON_RELEASES"
			}
		}
		return versionUncertain, "GIT_REF_MAPPING"
	case "deb", "rpm", "apk", "alpm":
		return versionUncertain, "DISTRIBUTION_MAPPING"
	case "npm", "cargo":
		// Plain published release versions are comparable. Build metadata,
		// prereleases and prefixes can require additional scope or provenance.
		if releaseVersion.MatchString(version) && releaseVersion.MatchString(other) && len(coordinate.Qualifiers) == 0 {
			return versionConflict, "DIFFERENT_REGISTRY_RELEASES"
		}
	}
	return versionUncertain, "VERSION_SCHEME_MAPPING"
}

// Producer version constants from cJSON.h at these upstream release tags.
func cjsonReleaseTag(value string) string {
	switch value {
	case "v1.7.18", "v1.7.19":
		return value[1:]
	default:
		return ""
	}
}

func cjsonProducerVersion(value string) string {
	switch value {
	case "1.7.18", "1.7.19":
		return value
	default:
		return cjsonReleaseTag(value)
	}
}
