package service

import (
	"testing"

	runtimeinventorybiz "github.com/owndock/owndock/internal/modules/runtimeinventory/biz"
)

func TestOrganizationOverviewResponseIncludesCurrentContainerHealth(t *testing.T) {
	response := organizationOverviewResponseFromDomain(organizationOverview{
		ContainersAvailable: true,
		ContainerSummary: runtimeinventorybiz.ContainerHealthSummary{
			Total: 14, Present: 12, Absent: 2, Running: 8, Restarting: 1, Exited: 3,
			Healthy: 6, Unhealthy: 2, Starting: 1, NoHealthcheck: 3,
		},
	})
	if !response.Totals.ContainersAvailable || response.Totals.Containers != 12 ||
		response.Totals.RunningContainers != 8 || response.Totals.RestartingContainers != 1 ||
		response.Totals.ExitedContainers != 3 || response.Totals.HealthyContainers != 6 ||
		response.Totals.UnhealthyContainers != 2 || response.Totals.StartingContainers != 1 ||
		response.Totals.NoHealthcheckContainers != 3 {
		t.Fatalf("container totals = %+v", response.Totals)
	}
}
