package data

import (
	"context"
	"errors"

	alertbiz "github.com/owndock/owndock/internal/modules/alerting/biz"
	slobiz "github.com/owndock/owndock/internal/modules/slo/biz"
)

type SLOSource interface {
	Get(context.Context, string, string, string) (slobiz.Objective, error)
}

type SLOResolver struct {
	source SLOSource
}

func NewSLOResolver(source SLOSource) *SLOResolver {
	return &SLOResolver{source: source}
}

func (r *SLOResolver) ResolveSLO(ctx context.Context, organizationID, projectID, objectiveID string) (alertbiz.SLODefinition, error) {
	objective, err := r.source.Get(ctx, organizationID, projectID, objectiveID)
	if errors.Is(err, slobiz.ErrNotFound) {
		return alertbiz.SLODefinition{}, alertbiz.ErrNotFound
	}
	if err != nil {
		return alertbiz.SLODefinition{}, err
	}
	return alertbiz.SLODefinition{ApplicationID: objective.ApplicationID, EnvironmentID: objective.EnvironmentID,
		Window: objective.Window.Duration()}, nil
}
