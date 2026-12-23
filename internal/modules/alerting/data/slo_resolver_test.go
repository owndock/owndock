package data

import (
	"context"
	"errors"
	"testing"
	"time"

	alertbiz "github.com/owndock/owndock/internal/modules/alerting/biz"
	slobiz "github.com/owndock/owndock/internal/modules/slo/biz"
)

type sloSourceStub struct {
	objective slobiz.Objective
	err       error
}

func (s sloSourceStub) Get(context.Context, string, string, string) (slobiz.Objective, error) {
	return s.objective, s.err
}

func TestSLOResolverMapsDefinitionAndNotFound(t *testing.T) {
	resolver := NewSLOResolver(sloSourceStub{objective: slobiz.Objective{
		ApplicationID: "app-1", EnvironmentID: "env-1", Window: slobiz.WindowSevenDays,
	}})
	definition, err := resolver.ResolveSLO(t.Context(), "org-1", "project-1", "slo-1")
	if err != nil || definition.ApplicationID != "app-1" || definition.Window != 7*24*time.Hour {
		t.Fatalf("definition=%#v err=%v", definition, err)
	}

	resolver = NewSLOResolver(sloSourceStub{err: slobiz.ErrNotFound})
	if _, err := resolver.ResolveSLO(t.Context(), "org-1", "project-1", "missing"); !errors.Is(err, alertbiz.ErrNotFound) {
		t.Fatalf("not found error = %v", err)
	}
}
