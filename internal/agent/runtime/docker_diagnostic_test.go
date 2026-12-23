package agentruntime

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

func TestRouteDiagnosticRunsBoundedPlainHTTPStages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, rawPort, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	result := runRouteDiagnostic(t.Context(), agentprotocol.RouteDiagnosticCommand{RouteID: "route-1", Hostname: host, Port: uint16(port)})
	if len(result.ResolvedAddresses) == 0 || len(result.Steps) != 4 ||
		result.Steps[0].Status != agentprotocol.DiagnosticStepSucceeded ||
		result.Steps[1].Status != agentprotocol.DiagnosticStepSucceeded ||
		result.Steps[2].Status != agentprotocol.DiagnosticStepSkipped ||
		result.Steps[3].Status != agentprotocol.DiagnosticStepSucceeded || result.Steps[3].HTTPStatus != http.StatusNoContent {
		t.Fatalf("diagnostic result = %+v", result)
	}
}
