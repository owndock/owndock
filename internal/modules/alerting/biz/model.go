package biz

import (
	"context"
	"errors"
	"math"
	"net/url"
	"strings"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
)

var (
	ErrInvalidRule              = errors.New("alert rule is invalid")
	ErrInvalidAction            = errors.New("alert action is invalid")
	ErrInvalidMaintenanceWindow = errors.New("alert maintenance window is invalid")
	ErrNotFound                 = errors.New("alert resource was not found")
	ErrConflict                 = errors.New("alert resource changed")
)

const (
	MaximumRulesPerProject              = 100
	MaximumIncidentPage                 = 100
	MaximumEvidencePoints               = 60
	MaximumTimelineEntries              = 100
	MaximumEvaluationRules              = 1000
	MaximumMaintenanceWindowsPerProject = 100
	MaximumEvaluationMaintenanceWindows = 1000
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityWarning  Severity = "warning"
)

func (s Severity) Valid() bool { return s == SeverityCritical || s == SeverityWarning }

type Comparator string

const (
	ComparatorGreaterThan        Comparator = "gt"
	ComparatorGreaterThanOrEqual Comparator = "gte"
	ComparatorLessThan           Comparator = "lt"
	ComparatorLessThanOrEqual    Comparator = "lte"
)

func (c Comparator) Valid() bool {
	return c == ComparatorGreaterThan || c == ComparatorGreaterThanOrEqual ||
		c == ComparatorLessThan || c == ComparatorLessThanOrEqual
}

type NoDataState string

const (
	NoDataKeepState NoDataState = "keep_state"
	NoDataAlerting  NoDataState = "alerting"
)

func (s NoDataState) Valid() bool { return s == NoDataKeepState || s == NoDataAlerting }

func NormalizeNoDataState(value NoDataState) NoDataState {
	if value == "" {
		return NoDataKeepState
	}
	return value
}

type Metric string

const (
	MetricRequestRate     Metric = "request_rate"
	MetricErrorRate       Metric = "error_rate"
	MetricLatencyP95      Metric = "latency_p95"
	MetricCPUUsage        Metric = "cpu_usage"
	MetricMemoryUsage     Metric = "memory_usage"
	MetricNetworkReceive  Metric = "network_receive_bytes"
	MetricNetworkTransmit Metric = "network_transmit_bytes"
	MetricDiskRead        Metric = "disk_read_bytes"
	MetricDiskWrite       Metric = "disk_write_bytes"
	MetricSLOBurnRate     Metric = "slo_burn_rate"
)

func (m Metric) Valid() bool {
	switch m {
	case MetricRequestRate, MetricErrorRate, MetricLatencyP95, MetricCPUUsage,
		MetricMemoryUsage, MetricNetworkReceive, MetricNetworkTransmit,
		MetricDiskRead, MetricDiskWrite, MetricSLOBurnRate:
		return true
	default:
		return false
	}
}

type SLOBurnRateCondition struct {
	SLOID       string
	ShortWindow time.Duration
	LongWindow  time.Duration
}

func (c SLOBurnRateCondition) Valid() bool {
	if strings.TrimSpace(c.SLOID) == "" || len(strings.TrimSpace(c.SLOID)) > 200 {
		return false
	}
	switch {
	case c.ShortWindow == 5*time.Minute && c.LongWindow == time.Hour:
		return true
	case c.ShortWindow == 30*time.Minute && c.LongWindow == 6*time.Hour:
		return true
	case c.ShortWindow == 2*time.Hour && c.LongWindow == 24*time.Hour:
		return true
	default:
		return false
	}
}

func FormatSLOBurnWindow(value time.Duration) string {
	switch value {
	case 5 * time.Minute:
		return "5m"
	case 30 * time.Minute:
		return "30m"
	case time.Hour:
		return "1h"
	case 2 * time.Hour:
		return "2h"
	case 6 * time.Hour:
		return "6h"
	case 24 * time.Hour:
		return "24h"
	default:
		return value.String()
	}
}

type Scope struct {
	ApplicationID   string
	EnvironmentID   string
	ReleaseID       string
	RuntimeTargetID string
	InstanceID      string
}

// ScopePresentation contains authorized, read-only labels for an alert scope.
// IDs remain the immutable correlation keys; these values are derived at read
// time and are never persisted in rules or incident evidence.
type ScopePresentation struct {
	ApplicationName    string
	EnvironmentName    string
	ReleaseImageDigest string
	RuntimeTargetName  string
}

type Rule struct {
	ID             string
	OrganizationID string
	ProjectID      string
	Name           string
	Description    string
	Enabled        bool
	Severity       Severity
	Metric         Metric
	Comparator     Comparator
	Threshold      float64
	ForDuration    time.Duration
	NoDataState    NoDataState
	Scope          Scope
	Presentation   ScopePresentation
	SLOBurnRate    *SLOBurnRateCondition
	RunbookURL     string
	Version        uint64
	CreatedBy      string
	UpdatedBy      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type RuleInput struct {
	Name        string
	Description string
	Enabled     bool
	Severity    Severity
	Metric      Metric
	Comparator  Comparator
	Threshold   float64
	ForDuration time.Duration
	NoDataState NoDataState
	Scope       Scope
	SLOBurnRate *SLOBurnRateCondition
	RunbookURL  string
}

func (i RuleInput) Validate() error {
	if value := strings.TrimSpace(i.Name); value == "" || len(value) > 120 ||
		len(strings.TrimSpace(i.Description)) > 1000 || !i.Severity.Valid() ||
		!i.Metric.Valid() || !i.Comparator.Valid() || math.IsNaN(i.Threshold) ||
		math.IsInf(i.Threshold, 0) || i.Threshold < 0 ||
		i.ForDuration < time.Minute || i.ForDuration > 24*time.Hour ||
		!NormalizeNoDataState(i.NoDataState).Valid() {
		return ErrInvalidRule
	}
	for _, value := range []string{i.Scope.ApplicationID, i.Scope.EnvironmentID, i.Scope.ReleaseID, i.Scope.RuntimeTargetID, i.Scope.InstanceID} {
		if len(strings.TrimSpace(value)) > 200 {
			return ErrInvalidRule
		}
	}
	if i.Scope.ApplicationID == "" && (i.Scope.EnvironmentID != "" || i.Scope.ReleaseID != "" || i.Scope.InstanceID != "") {
		return ErrInvalidRule
	}
	if i.Metric == MetricSLOBurnRate {
		if i.SLOBurnRate == nil || !i.SLOBurnRate.Valid() || i.Comparator != ComparatorGreaterThanOrEqual ||
			i.ForDuration != time.Minute || i.Threshold < 1 {
			return ErrInvalidRule
		}
	} else if i.SLOBurnRate != nil {
		return ErrInvalidRule
	}
	if i.RunbookURL != "" {
		parsed, err := url.Parse(i.RunbookURL)
		if err != nil || parsed.User != nil || parsed.Host == "" ||
			(parsed.Scheme != "https" && parsed.Scheme != "http") || len(i.RunbookURL) > 1000 {
			return ErrInvalidRule
		}
	}
	return nil
}

type IncidentStatus string

const (
	IncidentOpen         IncidentStatus = "open"
	IncidentAcknowledged IncidentStatus = "acknowledged"
	IncidentSilenced     IncidentStatus = "silenced"
	IncidentResolved     IncidentStatus = "resolved"
)

func (s IncidentStatus) Valid() bool {
	return s == IncidentOpen || s == IncidentAcknowledged || s == IncidentSilenced || s == IncidentResolved
}

type EvidencePoint struct {
	Timestamp time.Time
	Value     float64
}

type Evidence struct {
	CapturedAt  time.Time
	WindowFrom  time.Time
	WindowTo    time.Time
	Metric      Metric
	Observed    float64
	Threshold   float64
	DataStatus  EvidenceDataStatus
	Points      []EvidencePoint
	SLOBurnRate *SLOBurnRateEvidence
}

type EvidenceDataStatus string

const (
	EvidenceNoData      EvidenceDataStatus = "no_data"
	EvidenceUnavailable EvidenceDataStatus = "unavailable"
)

func (s EvidenceDataStatus) Valid() bool { return s == EvidenceNoData || s == EvidenceUnavailable }

type SLOBurnRateEvidence struct {
	SLOID         string
	ShortWindow   time.Duration
	LongWindow    time.Duration
	ShortBurnRate float64
	LongBurnRate  float64
}

type TimelineEntry struct {
	ID        string
	Action    string
	ActorID   string
	Note      string
	CreatedAt time.Time
}

type Incident struct {
	ID             string
	OrganizationID string
	ProjectID      string
	RuleID         string
	RuleName       string
	Severity       Severity
	Status         IncidentStatus
	Scope          Scope
	Presentation   ScopePresentation
	Evidence       Evidence
	AssigneeID     string
	SilencedUntil  *time.Time
	SilenceReason  string
	Version        uint64
	OpenedAt       time.Time
	UpdatedAt      time.Time
	ResolvedAt     *time.Time
	Timeline       []TimelineEntry
}

type IncidentFilter struct {
	ProjectIDs []string
	Status     IncidentStatus
	Severity   Severity
	Limit      int
	BeforeAt   time.Time
	BeforeID   string
}

type MaintenanceWindow struct {
	ID             string
	OrganizationID string
	ProjectID      string
	Name           string
	Reason         string
	Enabled        bool
	Scope          Scope
	StartsAt       time.Time
	EndsAt         time.Time
	Version        uint64
	CreatedBy      string
	UpdatedBy      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type MaintenanceWindowInput struct {
	Name     string
	Reason   string
	Enabled  bool
	Scope    Scope
	StartsAt time.Time
	EndsAt   time.Time
}

func (i MaintenanceWindowInput) Validate(now time.Time) error {
	name, reason := strings.TrimSpace(i.Name), strings.TrimSpace(i.Reason)
	startsAt, endsAt, now := i.StartsAt.UTC(), i.EndsAt.UTC(), now.UTC()
	if name == "" || len(name) > 120 || reason == "" || len(reason) > 500 ||
		startsAt.IsZero() || endsAt.IsZero() || !endsAt.After(startsAt) ||
		endsAt.Sub(startsAt) < 5*time.Minute || endsAt.Sub(startsAt) > 30*24*time.Hour ||
		!endsAt.After(now) || startsAt.After(now.Add(365*24*time.Hour)) {
		return ErrInvalidMaintenanceWindow
	}
	for _, value := range []string{i.Scope.ApplicationID, i.Scope.EnvironmentID, i.Scope.RuntimeTargetID} {
		if len(strings.TrimSpace(value)) > 200 {
			return ErrInvalidMaintenanceWindow
		}
	}
	if i.Scope.EnvironmentID != "" && i.Scope.ApplicationID == "" {
		return ErrInvalidMaintenanceWindow
	}
	if i.Scope.ReleaseID != "" || i.Scope.InstanceID != "" {
		return ErrInvalidMaintenanceWindow
	}
	return nil
}

func (w MaintenanceWindow) ActiveAt(now time.Time) bool {
	now = now.UTC()
	return w.Enabled && !w.StartsAt.After(now) && w.EndsAt.After(now)
}

func (w MaintenanceWindow) Matches(organizationID, projectID string, scope Scope, now time.Time) bool {
	if w.OrganizationID != organizationID || w.ProjectID != projectID || !w.ActiveAt(now) {
		return false
	}
	return (w.Scope.ApplicationID == "" || w.Scope.ApplicationID == scope.ApplicationID) &&
		(w.Scope.EnvironmentID == "" || w.Scope.EnvironmentID == scope.EnvironmentID) &&
		(w.Scope.RuntimeTargetID == "" || w.Scope.RuntimeTargetID == scope.RuntimeTargetID)
}

type MaintenanceRepository interface {
	CreateMaintenanceWindow(context.Context, MaintenanceWindow, sharedaudit.Event) (MaintenanceWindow, error)
	SaveMaintenanceWindow(context.Context, MaintenanceWindow, uint64, sharedaudit.Event) (MaintenanceWindow, error)
	ListMaintenanceWindows(context.Context, string, string) ([]MaintenanceWindow, error)
	GetMaintenanceWindow(context.Context, string, string, string) (MaintenanceWindow, error)
	ListActiveMaintenanceWindows(context.Context, time.Time, int) ([]MaintenanceWindow, error)
}

type Repository interface {
	CreateRule(context.Context, Rule, sharedaudit.Event) (Rule, error)
	SaveRule(context.Context, Rule, uint64, sharedaudit.Event) (Rule, error)
	ListRules(context.Context, string, string) ([]Rule, error)
	GetRule(context.Context, string, string, string) (Rule, error)
	ListIncidents(context.Context, string, IncidentFilter) ([]Incident, error)
	GetIncident(context.Context, string, string) (Incident, error)
	SaveIncident(context.Context, Incident, uint64, sharedaudit.Event) (Incident, error)
	ListEnabledRules(context.Context, int) ([]Rule, error)
	GetActiveIncident(context.Context, string, string) (Incident, error)
	CreateIncident(context.Context, Incident, sharedaudit.Event) (Incident, error)
	TransitionIncident(context.Context, Incident, uint64, sharedaudit.Event, Incident, sharedaudit.Event) (Incident, error)
}
