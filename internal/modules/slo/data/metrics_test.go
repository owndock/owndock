package data

import (
	"context"
	"testing"
	"time"

	monitoringbiz "github.com/owndock/owndock/internal/modules/monitoring/biz"
	"github.com/owndock/owndock/internal/modules/slo/biz"
)

type exactMetricsStub struct {
	chartCalled        bool
	availabilityCalled bool
	result             monitoringbiz.AvailabilityResult
	latencyCalled      bool
	latencyResult      monitoringbiz.LatencyResult
	latencyThreshold   uint64
}

func (s *exactMetricsStub) Query(context.Context, string, []string, monitoringbiz.Query) (monitoringbiz.Result, error) {
	s.chartCalled = true
	return monitoringbiz.Result{}, nil
}

func (s *exactMetricsStub) QueryAvailability(context.Context, string, []string, monitoringbiz.Query) (monitoringbiz.AvailabilityResult, error) {
	s.availabilityCalled = true
	return s.result, nil
}

func (s *exactMetricsStub) QueryLatency(_ context.Context, _ string, _ []string, _ monitoringbiz.Query, threshold uint64) (monitoringbiz.LatencyResult, error) {
	s.latencyCalled = true
	s.latencyThreshold = threshold
	return s.latencyResult, nil
}

func TestMetricsReaderPrefersExactAvailabilityCounts(t *testing.T) {
	delegate := &exactMetricsStub{result: monitoringbiz.AvailabilityResult{
		Status: monitoringbiz.StatusAvailable, RequestCount: 1000, ErrorCount: 2,
	}}
	reader := NewMetricsReader(delegate, 30*24*time.Hour)
	to := time.Now().UTC()
	result, err := reader.Query(t.Context(), "org-1", []string{"project-1"}, biz.MetricQuery{
		From: to.Add(-24 * time.Hour), To: to, Step: 5 * time.Minute,
		ProjectID: "project-1", ApplicationID: "app-1",
	})
	if err != nil || result.Status != biz.MetricStatusAvailable || result.Summary == nil ||
		result.Summary.RequestCount != 1000 || result.Summary.BadEventCount != 2 || result.Summary.BadEventRate != 0.002 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if delegate.chartCalled {
		t.Fatal("sampled chart query was used for an availability objective")
	}
}

func TestMetricsReaderPreservesExactProviderAvailability(t *testing.T) {
	delegate := &exactMetricsStub{result: monitoringbiz.AvailabilityResult{
		Status: monitoringbiz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable",
	}}
	result, err := NewMetricsReader(delegate, 30*24*time.Hour).Query(t.Context(), "org-1", []string{"project-1"}, biz.MetricQuery{})
	if err != nil || result.Status != biz.MetricStatusUnavailable ||
		result.AvailabilityReason != "telemetry_provider_unavailable" || result.Summary != nil {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestMetricsReaderUsesExactLatencyBucketCounts(t *testing.T) {
	delegate := &exactMetricsStub{latencyResult: monitoringbiz.LatencyResult{
		Status: monitoringbiz.StatusAvailable, RequestCount: 1000, BadEventCount: 25,
	}}
	reader := NewMetricsReader(delegate, 30*24*time.Hour)
	to := time.Now().UTC()
	result, err := reader.Query(t.Context(), "org-1", []string{"project-1"}, biz.MetricQuery{
		From: to.Add(-24 * time.Hour), To: to, Step: 5 * time.Minute,
		ProjectID: "project-1", ApplicationID: "app-1", Indicator: biz.IndicatorLatency, LatencyThresholdMS: 500,
	})
	if err != nil || result.Status != biz.MetricStatusAvailable || result.Summary == nil ||
		result.Summary.RequestCount != 1000 || result.Summary.BadEventCount != 25 || result.Summary.BadEventRate != 0.025 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if !delegate.latencyCalled || delegate.latencyThreshold != 500 || delegate.chartCalled {
		t.Fatalf("delegate=%+v", delegate)
	}
}

func TestMetricsReaderRejectsObjectiveOutsideConfiguredRetention(t *testing.T) {
	delegate := &exactMetricsStub{}
	to := time.Now().UTC()
	result, err := NewMetricsReader(delegate, time.Hour).Query(t.Context(), "org-1", []string{"project-1"}, biz.MetricQuery{
		From: to.Add(-24 * time.Hour), To: to, Step: 5 * time.Minute,
		ProjectID: "project-1", ApplicationID: "app-1", Indicator: biz.IndicatorAvailability,
	})
	if err != nil || result.Status != biz.MetricStatusUnavailable ||
		result.AvailabilityReason != "telemetry_retention_insufficient" || delegate.availabilityCalled || delegate.chartCalled {
		t.Fatalf("result=%+v delegate=%+v err=%v", result, delegate, err)
	}
}
