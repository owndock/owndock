package biz

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
)

var (
	ErrInvalidSLO = errors.New("service level objective is invalid")
	ErrNotFound   = errors.New("service level objective was not found")
	ErrConflict   = errors.New("service level objective changed")
)

const MaximumSLOsPerProject = 50

type Indicator string

const (
	IndicatorAvailability Indicator = "availability"
	IndicatorLatency      Indicator = "latency"
)

func (i Indicator) normalized() Indicator {
	if i == "" {
		return IndicatorAvailability
	}
	return i
}

func validLatencyThreshold(value uint64) bool {
	switch value {
	case 100, 250, 500, 1000, 2500, 5000:
		return true
	default:
		return false
	}
}

type Window string

const (
	WindowOneDay     Window = "1d"
	WindowSevenDays  Window = "7d"
	WindowThirtyDays Window = "30d"
)

func (w Window) Duration() time.Duration {
	switch w {
	case WindowOneDay:
		return 24 * time.Hour
	case WindowSevenDays:
		return 7 * 24 * time.Hour
	case WindowThirtyDays:
		return 30 * 24 * time.Hour
	default:
		return 0
	}
}

func (w Window) Step() time.Duration {
	switch w {
	case WindowOneDay:
		return 5 * time.Minute
	case WindowSevenDays:
		return 30 * time.Minute
	case WindowThirtyDays:
		return 2 * time.Hour
	default:
		return 0
	}
}

type Objective struct {
	ID                 string
	OrganizationID     string
	ProjectID          string
	Name               string
	Description        string
	Enabled            bool
	Indicator          Indicator
	LatencyThresholdMS uint64
	ObjectivePercent   float64
	Window             Window
	ApplicationID      string
	EnvironmentID      string
	Version            uint64
	CreatedBy          string
	UpdatedBy          string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

type Input struct {
	Name               string
	Description        string
	Enabled            bool
	Indicator          Indicator
	LatencyThresholdMS uint64
	ObjectivePercent   float64
	Window             Window
	ApplicationID      string
	EnvironmentID      string
}

func (i Input) Validate() error {
	name := strings.TrimSpace(i.Name)
	applicationID := strings.TrimSpace(i.ApplicationID)
	if name == "" || len(name) > 120 || len(strings.TrimSpace(i.Description)) > 1000 ||
		applicationID == "" || len(applicationID) > 200 || len(strings.TrimSpace(i.EnvironmentID)) > 200 ||
		i.Window.Duration() == 0 || math.IsNaN(i.ObjectivePercent) || math.IsInf(i.ObjectivePercent, 0) ||
		i.ObjectivePercent < 90 || i.ObjectivePercent >= 100 {
		return ErrInvalidSLO
	}
	switch i.Indicator.normalized() {
	case IndicatorAvailability:
		if i.LatencyThresholdMS != 0 {
			return ErrInvalidSLO
		}
	case IndicatorLatency:
		if !validLatencyThreshold(i.LatencyThresholdMS) {
			return ErrInvalidSLO
		}
	default:
		return ErrInvalidSLO
	}
	return nil
}

type Status struct {
	Status                      MetricStatus
	Indicator                   Indicator
	AvailabilityReason          string
	GeneratedAt                 time.Time
	From                        time.Time
	To                          time.Time
	RequestCount                uint64
	BadEventCount               uint64
	LatencyThresholdMS          uint64
	ObservedCompliancePercent   *float64
	ObservedAvailabilityPercent *float64
	AllowedBadEventPercent      float64
	ErrorBudgetConsumedPercent  *float64
	ErrorBudgetRemainingPercent *float64
	BurnRate                    *float64
	BudgetExhausted             *bool
}

type MetricStatus string

const (
	MetricStatusAvailable   MetricStatus = "available"
	MetricStatusNoData      MetricStatus = "no_data"
	MetricStatusUnavailable MetricStatus = "unavailable"
)

type MetricQuery struct {
	From               time.Time
	To                 time.Time
	Step               time.Duration
	ProjectID          string
	ApplicationID      string
	EnvironmentID      string
	Indicator          Indicator
	LatencyThresholdMS uint64
}

type MetricSummary struct {
	RequestCount  uint64
	BadEventCount uint64
	BadEventRate  float64
}

type MetricResult struct {
	Status             MetricStatus
	AvailabilityReason string
	Summary            *MetricSummary
}

type Repository interface {
	Create(context.Context, Objective, sharedaudit.Event) (Objective, error)
	Save(context.Context, Objective, uint64, sharedaudit.Event) (Objective, error)
	List(context.Context, string, string) ([]Objective, error)
	Get(context.Context, string, string, string) (Objective, error)
}

type MetricsReader interface {
	Query(context.Context, string, []string, MetricQuery) (MetricResult, error)
}
