package service

import (
	"reflect"
	"testing"

	"github.com/owndock/owndock/internal/modules/controlplane/biz"
)

func TestParseSearchTypes(t *testing.T) {
	requested, projectTypes, hosts, ok := parseSearchTypes("application,managed_host,application")
	if !ok || !hosts ||
		!reflect.DeepEqual(requested, []string{"application", "managed_host"}) ||
		!reflect.DeepEqual(projectTypes, []biz.SearchResourceType{biz.SearchResourceApplication}) {
		t.Fatalf("parsed search types = %#v / %#v / %t / %t", requested, projectTypes, hosts, ok)
	}
	if _, _, _, ok := parseSearchTypes("application,credential"); ok {
		t.Fatal("unsupported search type was accepted")
	}
	requested, projectTypes, hosts, ok = parseSearchTypes("")
	if !ok || !hosts || len(requested) != 5 || len(projectTypes) != 4 {
		t.Fatalf("default search types = %#v / %#v / %t / %t", requested, projectTypes, hosts, ok)
	}
}
