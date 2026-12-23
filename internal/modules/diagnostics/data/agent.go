package data

import (
	"context"
	"errors"
	"time"

	applicationroutebiz "github.com/owndock/owndock/internal/modules/applicationroute/biz"
	controlplanebiz "github.com/owndock/owndock/internal/modules/controlplane/biz"
	"github.com/owndock/owndock/internal/modules/diagnostics/biz"
	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

type TargetResolver struct {
	routes  applicationroutebiz.Repository
	targets controlplanebiz.RuntimeTargetProbeRepository
}

func NewTargetResolver(routes applicationroutebiz.Repository, targets controlplanebiz.RuntimeTargetProbeRepository) *TargetResolver {
	return &TargetResolver{routes: routes, targets: targets}
}

func (r *TargetResolver) ResolveDiagnosticTarget(ctx context.Context, organizationID, projectID, routeID string) (biz.Target, error) {
	if r == nil || r.routes == nil || r.targets == nil {
		return biz.Target{}, biz.ErrUnavailable
	}
	route, err := r.routes.Get(ctx, organizationID, projectID, routeID)
	if errors.Is(err, applicationroutebiz.ErrNotFound) {
		return biz.Target{}, biz.ErrTargetNotFound
	}
	if err != nil {
		return biz.Target{}, err
	}
	target, err := r.targets.GetRuntimeTarget(ctx, projectID, route.RuntimeTargetID)
	if errors.Is(err, controlplanebiz.ErrNotFound) || target.ManagedHostID == "" {
		return biz.Target{}, biz.ErrTargetNotFound
	}
	if err != nil {
		return biz.Target{}, err
	}
	port := uint16(80)
	useTLS := route.TLSMode == applicationroutebiz.TLSModeAutomatic
	if useTLS {
		port = 443
	}
	return biz.Target{OrganizationID: organizationID, ProjectID: projectID, RouteID: route.ID,
		ApplicationID: route.ApplicationID, EnvironmentID: route.EnvironmentID,
		RuntimeTargetID: route.RuntimeTargetID, ManagedHostID: target.ManagedHostID,
		Hostname: route.Hostname, Port: port, UseTLS: useTLS}, nil
}

type AgentExecutor struct {
	dispatcher managedhostbiz.AgentCommandDispatcher
}

func NewAgentExecutor(dispatcher managedhostbiz.AgentCommandDispatcher) *AgentExecutor {
	return &AgentExecutor{dispatcher: dispatcher}
}

func (e *AgentExecutor) ExecuteRouteDiagnostic(ctx context.Context, commandID string, deadline time.Time, target biz.Target) (agentprotocol.RouteDiagnosticResult, error) {
	if e == nil || e.dispatcher == nil {
		return agentprotocol.RouteDiagnosticResult{}, biz.ErrUnavailable
	}
	result, err := e.dispatcher.Dispatch(ctx, target.ManagedHostID, managedhostbiz.AgentCommand{
		ID: commandID, Kind: managedhostbiz.AgentCommandDiagnosticRoute, Deadline: deadline,
		Diagnostic: &managedhostbiz.RouteDiagnosticCommand{RouteID: target.RouteID,
			Hostname: target.Hostname, Port: target.Port, UseTLS: target.UseTLS},
	})
	if err != nil || result.Status != managedhostbiz.AgentCommandSucceeded || result.Diagnostic == nil {
		if err != nil {
			return agentprotocol.RouteDiagnosticResult{}, err
		}
		return agentprotocol.RouteDiagnosticResult{}, biz.ErrUnavailable
	}
	return *result.Diagnostic, nil
}
