// Command productionplan prepares private input manifests. It never creates
// results, approvals or timestamps on behalf of an operator.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/owndock/owndock/internal/shared/evidencefile"
	contract "github.com/owndock/owndock/internal/shared/productionevidence"
)

type review struct {
	Kind     string `json:"kind"`
	Report   string `json:"report_path"`
	Reviewer string `json:"reviewer_identity_file"`
	Approval string `json:"approval_reference_file"`
	At       string `json:"reviewed_at"`
}

func main() {
	dir := flag.String("dir", "", "private evidence directory")
	profile := flag.String("profile", "", "baseline or adjacent")
	version := flag.String("candidate-version", "", "version for phase manifest")
	commit := flag.String("candidate-commit", "", "Git commit for phase manifest")
	flag.Parse()
	var err error
	switch flag.Arg(0) {
	case "init":
		err = initPlan(*dir, *profile)
	case "phases":
		err = phases(*dir, *version, *commit)
	default:
		err = errors.New("expected init or phases")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func initPlan(dir, profile string) error {
	if profile != "baseline" && profile != "adjacent" {
		return errors.New("select baseline or adjacent")
	}
	if err := evidencefile.ValidateNewOutput(dir); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	var reviews []review
	for _, kind := range contract.RequiredAttachments() {
		mode := "default"
		if kind == "release_upgrade_rollback" {
			mode = profile
		}
		names, ok := contract.RequiredReportChecks(kind, mode)
		if !ok {
			return fmt.Errorf("missing contract for %s", kind)
		}
		dst := filepath.Join(dir, kind)
		if err := os.Mkdir(dst, 0700); err != nil {
			return err
		}
		checks := make([]map[string]string, 0, len(names))
		for _, name := range names {
			checks = append(checks, map[string]string{"name": name, "path": name + ".json"})
		}
		if err := evidencefile.WriteJSON(filepath.Join(dst, "checks.json"), map[string]any{"schema_version": "1.0.0", "checks": checks}); err != nil {
			return err
		}
		reviews = append(reviews, review{Kind: kind, Report: kind + "/report.json", Reviewer: kind + "/reviewer.txt", Approval: kind + "/approval.txt"})
	}
	if err := evidencefile.WriteJSON(filepath.Join(dir, "reviews.template.json"), map[string]any{"schema_version": "1.0.0", "reports": reviews}); err != nil {
		return err
	}
	return evidencefile.WriteJSON(filepath.Join(dir, "plan.json"), map[string]any{"release_upgrade_profile": profile, "required_phases": contract.RequiredPhases(), "required_evidence": contract.RequiredEvidence()})
}

func phases(dir, version, commit string) error {
	if !contract.ValidCandidateVersion(version) || !regexp.MustCompile("^[a-f0-9]{40}([a-f0-9]{24})?$").MatchString(commit) {
		return errors.New("invalid candidate identity")
	}
	var files []map[string]string
	for _, key := range contract.RequiredPhases() {
		system, phase, _ := strings.Cut(key, ".")
		name := key + ".json"
		digest, err := evidencefile.DigestRegular(filepath.Join(dir, name), key, false, 4<<20)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		files = append(files, map[string]string{"system": system, "phase": phase, "path": name, "sha256": fmt.Sprintf("sha256:%x", digest)})
	}
	return evidencefile.WriteJSON(filepath.Join(dir, "phases.json"), map[string]any{"schema_version": "1.0.0", "candidate_version": version, "candidate_commit": commit, "files": files})
}
