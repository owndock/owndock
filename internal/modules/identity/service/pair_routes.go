package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

type pairRule struct {
	Key     string `json:"key"`
	Listen  int    `json:"listen"`
	Port    int    `json:"port"`
	Health  string `json:"health"`
	Spare   bool   `json:"spare"`
	Enabled bool   `json:"enabled"`
	Version int    `json:"version"`
}
type pairCandidate struct {
	Key         string    `json:"key"`
	Project     string    `json:"project"`
	Application string    `json:"application"`
	Environment string    `json:"environment"`
	Safe        bool      `json:"safe"`
	Local       bool      `json:"local"`
	Peer        bool      `json:"peer"`
	Temporary   bool      `json:"temporary"`
	Applied     int       `json:"applied"`
	Rule        *pairRule `json:"rule,omitempty"`
}
type pairCatalog struct {
	Organization string          `json:"organization"`
	Updated      int64           `json:"updated"`
	Items        []pairCandidate `json:"items"`
}

func readPairs(dir, org string) *pairCatalog {
	var c pairCatalog
	b, e := os.ReadFile(filepath.Join(dir, "pair-catalog.json"))
	if e != nil || json.Unmarshal(b, &c) != nil || c.Organization != org {
		return nil
	}
	return &c
}
func savePair(dir, org string, r pairRule) int {
	c := readPairs(dir, org)
	if c == nil || time.Now().Unix()-c.Updated > 45 {
		return 503
	}
	if !regexp.MustCompile("^[a-f0-9]{32}$").MatchString(r.Key) || r.Port < 1 || r.Port > 65535 || !validPairPort(r.Listen) || !regexp.MustCompile("^/[a-zA-Z0-9_/.-]{0,120}$").MatchString(r.Health) {
		return 422
	}
	found := false
	for _, v := range c.Items {
		if v.Key == r.Key {
			found = true
			if r.Enabled && r.Spare && !v.Safe {
				return 422
			}
		}
	}
	if !found {
		return 422
	}
	path := filepath.Join(dir, "pair-rules.json")
	rules := map[string]pairRule{}
	b, err := os.ReadFile(path)
	if err == nil {
		if json.Unmarshal(b, &rules) != nil || rules == nil {
			return 503
		}
	} else if !os.IsNotExist(err) {
		return 503
	}
	old := rules[r.Key]
	if old.Version != r.Version {
		return 409
	}
	if old.Enabled && r.Listen != old.Listen {
		return 409
	}
	for k, v := range rules {
		if k != r.Key && v.Enabled && v.Listen == r.Listen && r.Enabled {
			return 409
		}
	}
	r.Version++
	rules[r.Key] = r
	f, e := os.CreateTemp(dir, ".pairs-*")
	if e != nil {
		return 503
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(rules)
	if f.Close() != nil || e != nil || os.Rename(f.Name(), path) != nil {
		return 503
	}
	return 202
}

func validPairPort(port int) bool {
	return port >= 20800 && port <= 20809 && (port-20800)%3 == 0 || port >= 21000 && port <= 21063
}
