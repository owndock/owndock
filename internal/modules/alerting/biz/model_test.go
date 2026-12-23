package biz

import (
	"errors"
	"testing"
	"time"
)

func TestSLOBurnRateRuleValidation(t *testing.T) {
	valid := RuleInput{Name: "Fast budget burn", Severity: SeverityCritical, Metric: MetricSLOBurnRate,
		Comparator: ComparatorGreaterThanOrEqual, Threshold: 14.4, ForDuration: time.Minute,
		SLOBurnRate: &SLOBurnRateCondition{SLOID: "slo-1", ShortWindow: 5 * time.Minute, LongWindow: time.Hour}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	tests := []RuleInput{
		func() RuleInput { item := valid; item.Comparator = ComparatorGreaterThan; return item }(),
		func() RuleInput { item := valid; item.Threshold = 0.5; return item }(),
		func() RuleInput {
			item := valid
			condition := *item.SLOBurnRate
			condition.LongWindow = 6 * time.Hour
			item.SLOBurnRate = &condition
			return item
		}(),
		func() RuleInput { item := valid; item.ForDuration = 5 * time.Minute; return item }(),
	}
	for index, input := range tests {
		if err := input.Validate(); !errors.Is(err, ErrInvalidRule) {
			t.Fatalf("invalid rule %d returned %v", index, err)
		}
	}
}

func TestNoDataStateValidationAndCompatibilityDefault(t *testing.T) {
	input := RuleInput{Name: "CPU visibility", Severity: SeverityWarning, Metric: MetricCPUUsage,
		Comparator: ComparatorGreaterThan, Threshold: 80, ForDuration: time.Minute}
	if err := input.Validate(); err != nil || NormalizeNoDataState(input.NoDataState) != NoDataKeepState {
		t.Fatalf("legacy default rejected or changed: state=%q err=%v", NormalizeNoDataState(input.NoDataState), err)
	}
	input.NoDataState = NoDataAlerting
	if err := input.Validate(); err != nil {
		t.Fatalf("alerting policy rejected: %v", err)
	}
	input.NoDataState = "healthy"
	if err := input.Validate(); !errors.Is(err, ErrInvalidRule) {
		t.Fatalf("unsafe no-data policy returned %v", err)
	}
}

func TestMaintenanceWindowValidationAndScopeMatching(t *testing.T) {
	now := time.Date(2026, 10, 5, 8, 0, 0, 0, time.UTC)
	input := MaintenanceWindowInput{
		Name: "Checkout release", Reason: "Planned rollout", Enabled: true,
		Scope:    Scope{ApplicationID: "app-1", EnvironmentID: "env-1"},
		StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour),
	}
	if err := input.Validate(now); err != nil {
		t.Fatalf("valid maintenance window rejected: %v", err)
	}
	window := MaintenanceWindow{OrganizationID: "org-1", ProjectID: "project-1", Enabled: true,
		Scope: input.Scope, StartsAt: input.StartsAt, EndsAt: input.EndsAt}
	if !window.Matches("org-1", "project-1", Scope{ApplicationID: "app-1", EnvironmentID: "env-1", RuntimeTargetID: "target-1"}, now) {
		t.Fatal("matching application and environment scope was not suppressed")
	}
	if window.Matches("org-1", "project-1", Scope{ApplicationID: "app-2", EnvironmentID: "env-1"}, now) {
		t.Fatal("different application scope was suppressed")
	}

	invalid := []MaintenanceWindowInput{
		func() MaintenanceWindowInput { item := input; item.Reason = ""; return item }(),
		func() MaintenanceWindowInput {
			item := input
			item.EndsAt = item.StartsAt.Add(time.Minute)
			return item
		}(),
		func() MaintenanceWindowInput {
			item := input
			item.EndsAt = item.StartsAt.Add(31 * 24 * time.Hour)
			return item
		}(),
		func() MaintenanceWindowInput { item := input; item.Scope.ApplicationID = ""; return item }(),
	}
	for index, item := range invalid {
		if err := item.Validate(now); !errors.Is(err, ErrInvalidMaintenanceWindow) {
			t.Fatalf("invalid maintenance window %d returned %v", index, err)
		}
	}
}
