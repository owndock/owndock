package biz

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/security"
)

var (
	ErrInvalidQuery  = errors.New("log query is invalid")
	ErrInvalidResult = errors.New("log provider returned an invalid result")
)

const (
	MaximumRange        = 7 * 24 * time.Hour
	MaximumLimit        = 200
	MaximumProjectScope = 50
	MaximumMessageBytes = 64 * 1024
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
	Limit           int
	Before          time.Time
	BeforeEventID   string
	ProjectID       string
	ApplicationID   string
	EnvironmentID   string
	ManagedHostID   string
	RuntimeTargetID string
	InstanceID      string
	DeploymentID    string
	TraceID         string
	Level           string
	Text            string
}

type Event struct {
	ID              string
	Timestamp       time.Time
	Level           string
	Message         string
	Stream          string
	ProjectID       string
	ApplicationID   string
	EnvironmentID   string
	ManagedHostID   string
	RuntimeTargetID string
	InstanceID      string
	ReleaseID       string
	DeploymentID    string
	TraceID         string
	SpanID          string
	Fields          map[string]string
}

type Result struct {
	Status             Status
	AvailabilityReason string
	Events             []Event
	Truncated          bool
}

type Reader interface {
	Query(context.Context, string, []string, Query) (Result, error)
}

func (q Query) Validate(now time.Time, retention time.Duration) error {
	if q.From.IsZero() || q.To.IsZero() || !q.From.Before(q.To) ||
		q.To.Sub(q.From) > MaximumRange || q.To.After(now.Add(time.Minute)) ||
		q.From.Before(now.Add(-retention-time.Minute)) || q.Limit < 1 || q.Limit > MaximumLimit {
		return ErrInvalidQuery
	}
	if !q.Before.IsZero() && (q.Before.Before(q.From) || q.Before.After(q.To) || q.BeforeEventID == "") {
		return ErrInvalidQuery
	}
	for _, value := range []string{q.ProjectID, q.ApplicationID, q.EnvironmentID,
		q.ManagedHostID, q.RuntimeTargetID, q.InstanceID, q.DeploymentID, q.TraceID} {
		if len(strings.TrimSpace(value)) > 200 {
			return ErrInvalidQuery
		}
	}
	if q.ProjectID == "" && (q.ApplicationID != "" || q.EnvironmentID != "" ||
		q.RuntimeTargetID != "" || q.InstanceID != "" || q.DeploymentID != "") {
		return ErrInvalidQuery
	}
	if len(q.Text) > 512 || len(q.Level) > 32 || len(q.BeforeEventID) > 128 {
		return ErrInvalidQuery
	}
	return nil
}

func RequireRead(principal security.Principal) error {
	return principal.Require(security.PermissionLogRead)
}
