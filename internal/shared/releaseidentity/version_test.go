package releaseidentity

import (
	"strings"
	"testing"
)

func TestStrictSemanticVersions(t *testing.T) {
	t.Parallel()
	valid := []string{
		"0.0.0", "v1.2.3", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7",
		"1.0.0-x.7.z.92", "1.0.0-x-y-z.--", "1.0.0+20130313144700", "v1.0.0-beta+exp.sha.5114f85",
	}
	invalid := []string{
		"", "v", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.x",
		"1.2.3-", "1.2.3+", "1.2.3-01", "1.2.3-alpha..1", "1.2.3+build..1",
		"1.2.3-alpha_beta", "1.2.3++build", "vv1.2.3", " 1.2.3", "1.2.3 ",
	}
	for _, value := range valid {
		if !ValidCandidateVersion(value) {
			t.Errorf("valid SemVer %q rejected", value)
		}
	}
	for _, value := range invalid {
		if ValidCandidateVersion(value) {
			t.Errorf("invalid SemVer %q accepted", value)
		}
	}

	maximumBare := "1.2.3+" + strings.Repeat("a", MaximumTagLength-len("v1.2.3+"))
	if !ValidBareVersion(maximumBare) || !ValidTag("v"+maximumBare) {
		t.Fatal("maximum canonical release tag length was rejected")
	}
	if ValidCandidateVersion(maximumBare+"a") || ValidCandidateVersion("v"+maximumBare+"a") {
		t.Fatal("overlong canonical release tag was accepted")
	}
}

func TestPrefixSpecificValidators(t *testing.T) {
	t.Parallel()
	if !ValidBareVersion("1.2.3") || ValidBareVersion("v1.2.3") {
		t.Fatal("bare release version prefix handling is invalid")
	}
	if !ValidTag("v1.2.3") || ValidTag("1.2.3") {
		t.Fatal("release tag prefix handling is invalid")
	}
}
