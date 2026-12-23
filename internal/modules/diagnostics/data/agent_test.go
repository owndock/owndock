package data

import (
	"context"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/diagnostics/biz"
	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

type dispatcherStub struct {
	host    string
	command managedhostbiz.AgentCommand
}

func (d *dispatcherStub) Dispatch(_ context.Context, host string, command managedhostbiz.AgentCommand) (managedhostbiz.AgentCommandResult, error) {
	d.host, d.command = host, command
	return managedhostbiz.AgentCommandResult{CommandID: command.ID, Status: managedhostbiz.AgentCommandSucceeded,
		Diagnostic: &agentprotocol.RouteDiagnosticResult{ResolvedAddresses: []string{}, Steps: []agentprotocol.DiagnosticStep{
			{Name: "dns", Status: agentprotocol.DiagnosticStepFailed, ErrorCode: "dns_failed"},
			{Name: "tcp", Status: agentprotocol.DiagnosticStepSkipped},
			{Name: "tls", Status: agentprotocol.DiagnosticStepSkipped},
			{Name: "http", Status: agentprotocol.DiagnosticStepSkipped},
		}}}, nil
}

func TestAgentExecutorBindsCommandToResolvedTarget(t *testing.T) {
	dispatcher := &dispatcherStub{}
	target := biz.Target{ManagedHostID: "host-1", RouteID: "route-1", Hostname: "app.example.com", Port: 443, UseTLS: true}
	_, err := NewAgentExecutor(dispatcher).ExecuteRouteDiagnostic(t.Context(), "job-1", time.Now().Add(time.Second), target)
	if err != nil || dispatcher.host != "host-1" || dispatcher.command.Diagnostic == nil ||
		dispatcher.command.Diagnostic.Hostname != "app.example.com" || dispatcher.command.Diagnostic.Port != 443 {
		t.Fatalf("dispatch = %q %+v, err=%v", dispatcher.host, dispatcher.command, err)
	}
}
