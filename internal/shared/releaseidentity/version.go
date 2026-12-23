package releaseidentity

import "strings"

const MaximumTagLength = 65

// ValidCandidateVersion accepts SemVer 2.0.0 with an optional release-tag v
// prefix while enforcing the canonical v-prefixed release-tag size bound.
func ValidCandidateVersion(value string) bool {
	if value == "" {
		return false
	}
	if value[0] == 'v' {
		return len(value) <= MaximumTagLength && validSemVer(value[1:])
	}
	return len(value)+1 <= MaximumTagLength && validSemVer(value)
}

func ValidBareVersion(value string) bool {
	return value != "" && value[0] != 'v' && ValidCandidateVersion(value)
}

func ValidTag(value string) bool {
	return value != "" && value[0] == 'v' && ValidCandidateVersion(value)
}

func validSemVer(value string) bool {
	if value == "" || strings.Count(value, "+") > 1 {
		return false
	}
	versionAndPreRelease, build, hasBuild := strings.Cut(value, "+")
	if hasBuild && !validIdentifiers(build, false) {
		return false
	}
	core, preRelease, hasPreRelease := strings.Cut(versionAndPreRelease, "-")
	if hasPreRelease && !validIdentifiers(preRelease, true) {
		return false
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if !validNumber(part) {
			return false
		}
	}
	return true
}

func validNumber(value string) bool {
	if value == "" || len(value) > 1 && value[0] == '0' {
		return false
	}
	for _, character := range []byte(value) {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func validIdentifiers(value string, rejectNumericLeadingZero bool) bool {
	if value == "" {
		return false
	}
	for _, identifier := range strings.Split(value, ".") {
		if identifier == "" {
			return false
		}
		numeric := true
		for _, character := range []byte(identifier) {
			if character < '0' || character > '9' {
				numeric = false
			}
			if character != '-' && (character < '0' || character > '9') &&
				(character < 'A' || character > 'Z') && (character < 'a' || character > 'z') {
				return false
			}
		}
		if rejectNumericLeadingZero && numeric && len(identifier) > 1 && identifier[0] == '0' {
			return false
		}
	}
	return true
}
