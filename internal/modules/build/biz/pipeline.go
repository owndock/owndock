package biz

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Only public application parameters are accepted. BuildKit control options
// and network proxy arguments remain owned by the worker.
type CheckRule struct {
	Include  string
	Exclude  string
	Sources  string
	Parallel bool
	When     string
	Retries  int
}

type Pipeline struct {
	Limit    int
	Approval bool
	Rules    map[string]CheckRule
	Checks   []string
	Target   string
	Args     map[string]string
}

var stageName = regexp.MustCompile("^[a-z][a-z0-9_-]{0,62}$")
var argName = regexp.MustCompile("^APP_[A-Z][A-Z0-9_]{0,58}$")
var argValue = regexp.MustCompile("^[A-Za-z0-9_./:@+ -]{1,128}$")

func (p Pipeline) Valid() bool {
	if p.Limit < 0 || p.Limit > 8 || len(p.Checks) > 8 || len(p.Args) > 16 {
		return false
	}
	seen := map[string]bool{}
	for i, name := range p.Checks {
		rule := p.Rules[name]
		if !rule.validFilters() || rule.Parallel && i == 0 || rule.Retries < 0 || rule.Retries > 2 || (rule.When != "" && rule.When != "branch" && rule.When != "tag") {
			return false
		}
		if !stageName.MatchString(name) || seen[name] || name == p.Target || name == "scratch" || name == "context" {
			return false
		}
		seen[name] = true
	}
	for key := range p.Rules {
		if !seen[key] {
			return false
		}
	}
	for name, value := range p.Args {
		if !argName.MatchString(name) || !argValue.MatchString(value) || strings.TrimSpace(value) == "" {
			return false
		}
	}
	return p.Target == "" || stageName.MatchString(p.Target) && p.Target != "scratch" && p.Target != "context"
}
func (p Pipeline) Clone() Pipeline {
	p.Checks = slices.Clone(p.Checks)
	p.Rules = maps.Clone(p.Rules)
	p.Args = maps.Clone(p.Args)
	if p.Checks == nil {
		p.Checks = []string{}
	}
	if p.Args == nil {
		p.Args = map[string]string{}
	}
	return p
}

// Patterns match the entire short ref, including slashes. Only * is special.
var globChars = regexp.MustCompile(`^[a-zA-Z0-9_./*+@-]{1,128}$`)

func (r CheckRule) validFilters() bool {
	for _, list := range []string{r.Include, r.Exclude, r.Sources} {
		if list == "" {
			continue
		}
		if len(list) > 512 || strings.Count(list, ",") >= 8 {
			return false
		}
		for _, v := range strings.Split(list, ",") {
			if !globChars.MatchString(v) {
				return false
			}
		}
	}
	if r.Sources != "" {
		for _, source := range strings.Split(r.Sources, ",") {
			if !BuildTriggerSource(source).Valid() {
				return false
			}
		}
	}
	return true
}

func (r CheckRule) Matches(ref string, source BuildTriggerSource) bool {
	if r.When == "branch" && !strings.HasPrefix(ref, "refs/heads/") || r.When == "tag" && !strings.HasPrefix(ref, "refs/tags/") {
		return false
	}
	if r.Sources != "" && !slices.Contains(strings.Split(r.Sources, ","), string(source)) {
		return false
	}
	short := strings.TrimPrefix(strings.TrimPrefix(ref, "refs/heads/"), "refs/tags/")
	matches := func(list string) bool {
		if list == "" {
			return false
		}
		for _, v := range strings.Split(list, ",") {
			pattern := "^" + strings.ReplaceAll(regexp.QuoteMeta(v), `\*`, ".*") + "$"
			if ok, _ := regexp.MatchString(pattern, short); ok {
				return true
			}
		}
		return false
	}
	return (r.Include == "" || matches(r.Include)) && !matches(r.Exclude)
}
