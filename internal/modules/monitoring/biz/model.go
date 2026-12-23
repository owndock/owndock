package biz

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

var (
	ErrInvalidQuery  = errors.New("monitoring query is invalid")
	ErrInvalidResult = errors.New("monitoring provider returned an invalid result")
)

const (
	MaximumRange        = 30 * 24 * time.Hour
	DefaultRetention    = 30 * 24 * time.Hour
	MaximumPoints       = 2000
	MaximumSeries       = 200
	MaximumProjectScope = 50
)

type Status string

const (
	StatusAvailable   Status = "available"
	StatusNoData      Status = "no_data"
	StatusUnavailable Status = "unavailable"
)

type Query struct {
	From            time.Time
	To              time.Time
	Step            time.Duration
	ProjectID       string
	ApplicationID   string
	EnvironmentID   string
	ReleaseID       string
	RuntimeTargetID string
	ManagedHostID   string
	InstanceID      string
}

type Point struct {
	Timestamp time.Time
	Value     float64
}

type Series struct {
	Metric          string
	Unit            string
	ProjectID       string
	ApplicationID   string
	EnvironmentID   string
	ReleaseID       string
	RuntimeTargetID string
	ManagedHostID   string
	InstanceID      string
	Points          []Point
}

type ServiceSummary struct {
	ProjectID       string
	ApplicationID   string
	ApplicationName string
	RequestCount    uint64
	ErrorCount      uint64
	ErrorRate       float64
	P95LatencyMS    float64
	IngressBytes    uint64
	EgressBytes     uint64
}

type Summary struct {
	RequestCount uint64
	ErrorCount   uint64
	ErrorRate    float64
	P50LatencyMS float64
	P95LatencyMS float64
	P99LatencyMS float64
	IngressBytes uint64
	EgressBytes  uint64
}

type Result struct {
	Status             Status
	AvailabilityReason string
	Summary            *Summary
	Services           []ServiceSummary
	Series             []Series
	Truncated          bool
}

type Reader interface {
	Query(context.Context, string, []string, Query) (Result, error)
}

// AvailabilityReader exposes exact event counts for availability SLOs. It is
// deliberately separate from the chart-oriented Reader: integrating sampled
// request-rate series would only approximate an error budget and can hide
// traffic between samples.
type AvailabilityReader interface {
	QueryAvailability(context.Context, string, []string, Query) (AvailabilityResult, error)
}

type AvailabilityResult struct {
	Status             Status
	AvailabilityReason string
	RequestCount       uint64
	ErrorCount         uint64
}

// LatencyReader exposes exact event counts for latency SLOs. Thresholds are
// restricted to exported histogram boundaries so the result is an exact
// count, not an interpolation of a chart percentile.
type LatencyReader interface {
	QueryLatency(context.Context, string, []string, Query, uint64) (LatencyResult, error)
}

type LatencyResult struct {
	Status             Status
	AvailabilityReason string
	RequestCount       uint64
	BadEventCount      uint64
}

func (q Query) Validate(now time.Time, retention time.Duration) error {
	if q.From.IsZero() || q.To.IsZero() || !q.From.Before(q.To) ||
		retention <= 0 || q.To.Sub(q.From) > MaximumRange || q.Step < 10*time.Second ||
		q.Step > 24*time.Hour || q.To.After(now.Add(time.Minute)) ||
		q.From.Before(now.Add(-retention-time.Minute)) ||
		q.To.Sub(q.From)/q.Step > MaximumPoints {
		return ErrInvalidQuery
	}
	for _, value := range []string{
		q.ProjectID, q.ApplicationID, q.EnvironmentID, q.ReleaseID,
		q.RuntimeTargetID, q.ManagedHostID, q.InstanceID,
	} {
		if len(strings.TrimSpace(value)) > 200 {
			return ErrInvalidQuery
		}
	}
	if q.ProjectID == "" && (q.ApplicationID != "" || q.EnvironmentID != "" ||
		q.ReleaseID != "" || q.RuntimeTargetID != "" || q.InstanceID != "") {
		return ErrInvalidQuery
	}
	return nil
}

func (r Result) Valid() bool {
	switch r.Status {
	case StatusAvailable:
		return (r.Summary != nil || len(r.Series) > 0 || len(r.Services) > 0) &&
			r.AvailabilityReason == ""
	case StatusNoData:
		return r.Summary == nil && len(r.Series) == 0 && len(r.Services) == 0
	case StatusUnavailable:
		return r.Summary == nil && len(r.Series) == 0 && len(r.Services) == 0 &&
			r.AvailabilityReason != ""
	default:
		return false
	}
}

func RequireRead(principal security.Principal) error {
	return principal.Require(security.PermissionMonitoringRead)
}
