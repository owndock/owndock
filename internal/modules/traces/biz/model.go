package biz

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

var (
	ErrInvalidQuery  = errors.New("trace query is invalid")
	ErrInvalidResult = errors.New("trace provider returned an invalid result")
	ErrNotFound      = errors.New("trace was not found")
	ErrUnavailable   = errors.New("trace provider is unavailable")
)

const (
	MaximumRange        = 24 * time.Hour
	MaximumLimit        = 100
	MaximumSpans        = 1000
	MaximumDuration     = time.Hour
	MaximumAttributeLen = 1024
)

var traceIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{16,32}$`)

type Status string

const (
	StatusAvailable   Status = "available"
	StatusNoData      Status = "no_data"
	StatusUnavailable Status = "unavailable"
)

type Query struct {
	From          time.Time
	To            time.Time
	Limit         int
	ProjectID     string
	ApplicationID string
	EnvironmentID string
	DeploymentID  string
	MinDuration   time.Duration
	MaxDuration   time.Duration
}

type DetailQuery struct {
	From      time.Time
	To        time.Time
	ProjectID string
	TraceID   string
}

type Summary struct {
	TraceID         string
	ProjectID       string
	RootServiceName string
	RootSpanName    string
	StartTime       time.Time
	Duration        time.Duration
	SpanCount       int
}

type Span struct {
	SpanID          string
	ParentSpanID    string
	Name            string
	ServiceName     string
	Kind            string
	Status          string
	StartTime       time.Time
	Duration        time.Duration
	ApplicationID   string
	EnvironmentID   string
	ManagedHostID   string
	RuntimeTargetID string
	InstanceID      string
	ReleaseID       string
	DeploymentID    string
	Attributes      map[string]string
}

type Detail struct {
	Summary   Summary
	Spans     []Span
	Truncated bool
}

type SearchResult struct {
	Status             Status
	AvailabilityReason string
	Traces             []Summary
	Truncated          bool
}

type Reader interface {
	Search(context.Context, string, Query) (SearchResult, error)
	Get(context.Context, string, DetailQuery) (Detail, error)
}

func (q Query) Validate(now time.Time, retention time.Duration) error {
	if !validWindow(q.From, q.To, now, retention) || q.Limit < 1 || q.Limit > MaximumLimit ||
		strings.TrimSpace(q.ProjectID) == "" || q.MinDuration < 0 || q.MaxDuration < 0 ||
		q.MinDuration > MaximumDuration || q.MaxDuration > MaximumDuration ||
		(q.MaxDuration > 0 && q.MinDuration > q.MaxDuration) {
		return ErrInvalidQuery
	}
	for _, value := range []string{q.ProjectID, q.ApplicationID, q.EnvironmentID, q.DeploymentID} {
		if len(strings.TrimSpace(value)) > 200 {
			return ErrInvalidQuery
		}
	}
	return nil
}

func (q DetailQuery) Validate(now time.Time, retention time.Duration) error {
	if !validWindow(q.From, q.To, now, retention) || strings.TrimSpace(q.ProjectID) == "" ||
		len(q.ProjectID) > 200 || !traceIDPattern.MatchString(q.TraceID) {
		return ErrInvalidQuery
	}
	return nil
}

func validWindow(from, to, now time.Time, retention time.Duration) bool {
	return retention > 0 && !from.IsZero() && !to.IsZero() && from.Before(to) &&
		to.Sub(from) <= MaximumRange && !to.After(now.Add(time.Minute)) &&
		!from.Before(now.Add(-retention-time.Minute))
}

func RequireRead(principal security.Principal) error {
	return principal.Require(security.PermissionTraceRead)
}
