package biz

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
)

var (
	ErrInvalid        = errors.New("diagnostic request is invalid")
	ErrNotFound       = errors.New("diagnostic job was not found")
	ErrTargetNotFound = errors.New("diagnostic target was not found")
	ErrUnavailable    = errors.New("diagnostic execution is unavailable")
)

const MaximumListLimit = 100
const JobRetention = 30 * 24 * time.Hour

type Status string

const (
	StatusRunning   Status = "running"
	StatusSucceeded Status = "succeeded"
	StatusFailed    Status = "failed"
)

type Target struct {
	OrganizationID  string
	ProjectID       string
	RouteID         string
	ApplicationID   string
	EnvironmentID   string
	RuntimeTargetID string
	ManagedHostID   string
	Hostname        string
	Port            uint16
	UseTLS          bool
}

func (t Target) Valid() bool {
	for _, value := range []string{t.OrganizationID, t.ProjectID, t.RouteID, t.ApplicationID,
		t.EnvironmentID, t.RuntimeTargetID, t.ManagedHostID, t.Hostname} {
		if strings.TrimSpace(value) == "" {
			return false
		}
	}
	return t.Port != 0
}

type Job struct {
	ID                string
	OrganizationID    string
	ProjectID         string
	RouteID           string
	ApplicationID     string
	EnvironmentID     string
	RuntimeTargetID   string
	ManagedHostID     string
	Hostname          string
	Port              uint16
	UseTLS            bool
	Status            Status
	FailureCode       string
	ResolvedAddresses []string
	Steps             []agentprotocol.DiagnosticStep
	CreatedBy         string
	CreatedAt         time.Time
	CompletedAt       *time.Time
	ExpiresAt         time.Time
}

type Repository interface {
	Create(context.Context, Job, sharedaudit.Event) (Job, error)
	Complete(context.Context, Job, sharedaudit.Event) (Job, error)
	Get(context.Context, string, string, string) (Job, error)
	List(context.Context, string, string, string, int) ([]Job, error)
}

type TargetResolver interface {
	ResolveDiagnosticTarget(context.Context, string, string, string) (Target, error)
}

type Executor interface {
	ExecuteRouteDiagnostic(context.Context, string, time.Time, Target) (agentprotocol.RouteDiagnosticResult, error)
}
