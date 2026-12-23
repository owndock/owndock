package data

import (
	"context"
	"time"

	monitoringbiz "github.com/owndock/owndock/internal/modules/monitoring/biz"
	"github.com/owndock/owndock/internal/modules/slo/biz"
)

type MetricsReader struct {
	delegate  monitoringbiz.Reader
	retention time.Duration
}

func NewMetricsReader(delegate monitoringbiz.Reader, retention time.Duration) *MetricsReader {
	return &MetricsReader{delegate: delegate, retention: retention}
}

func (r *MetricsReader) Query(ctx context.Context, organizationID string, projectIDs []string, query biz.MetricQuery) (biz.MetricResult, error) {
	if r == nil || r.delegate == nil || r.retention <= 0 || query.To.Sub(query.From) > r.retention {
		return biz.MetricResult{Status: biz.MetricStatusUnavailable, AvailabilityReason: "telemetry_retention_insufficient"}, nil
	}
	monitoringQuery := monitoringbiz.Query{
		From: query.From, To: query.To, Step: query.Step, ProjectID: query.ProjectID,
		ApplicationID: query.ApplicationID, EnvironmentID: query.EnvironmentID,
	}
	if query.Indicator == biz.IndicatorLatency {
		exact, ok := r.delegate.(monitoringbiz.LatencyReader)
		if !ok {
			return biz.MetricResult{Status: biz.MetricStatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
		}
		result, err := exact.QueryLatency(ctx, organizationID, projectIDs, monitoringQuery, query.LatencyThresholdMS)
		if err != nil {
			return biz.MetricResult{}, err
		}
		output := biz.MetricResult{Status: biz.MetricStatus(result.Status), AvailabilityReason: result.AvailabilityReason}
		if result.Status == monitoringbiz.StatusAvailable && result.RequestCount > 0 {
			output.Summary = &biz.MetricSummary{RequestCount: result.RequestCount, BadEventCount: result.BadEventCount,
				BadEventRate: float64(result.BadEventCount) / float64(result.RequestCount)}
		}
		return output, nil
	}
	if exact, ok := r.delegate.(monitoringbiz.AvailabilityReader); ok {
		result, err := exact.QueryAvailability(ctx, organizationID, projectIDs, monitoringQuery)
		if err != nil {
			return biz.MetricResult{}, err
		}
		output := biz.MetricResult{Status: biz.MetricStatus(result.Status), AvailabilityReason: result.AvailabilityReason}
		if result.Status == monitoringbiz.StatusAvailable && result.RequestCount > 0 {
			output.Summary = &biz.MetricSummary{
				RequestCount:  result.RequestCount,
				BadEventCount: result.ErrorCount,
				BadEventRate:  float64(result.ErrorCount) / float64(result.RequestCount),
			}
		}
		return output, nil
	}
	result, err := r.delegate.Query(ctx, organizationID, projectIDs, monitoringbiz.Query{
		From: monitoringQuery.From, To: monitoringQuery.To, Step: monitoringQuery.Step, ProjectID: monitoringQuery.ProjectID,
		ApplicationID: monitoringQuery.ApplicationID, EnvironmentID: monitoringQuery.EnvironmentID,
	})
	if err != nil {
		return biz.MetricResult{}, err
	}
	output := biz.MetricResult{Status: biz.MetricStatus(result.Status), AvailabilityReason: result.AvailabilityReason}
	if result.Summary != nil {
		output.Summary = &biz.MetricSummary{RequestCount: result.Summary.RequestCount, BadEventCount: result.Summary.ErrorCount, BadEventRate: result.Summary.ErrorRate}
	}
	return output, nil
}
