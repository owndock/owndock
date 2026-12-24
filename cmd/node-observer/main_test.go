package main

import (
	"strings"
	"testing"
)

func TestRequiresCompleteTenantScope(t *testing.T) {
	id := strings.Repeat("a", 32)
	c := container{ID: id + id, Labels: map[string]string{}}
	for _, key := range []string{"organization", "application", "environment", "project", "managed_host", "release", "deployment", "runtime_target"} {
		c.Labels["net.owndock."+key+"_id"] = id
	}
	if labels(c, id) == nil || labels(c, strings.Repeat("b", 32)) != nil {
		t.Fatal("tenant mismatch")
	}
	delete(c.Labels, "net.owndock.project_id")
	if labels(c, id) != nil {
		t.Fatal("unscoped container")
	}
}
