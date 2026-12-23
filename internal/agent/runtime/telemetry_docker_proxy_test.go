package agentruntime

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	managedTelemetryContainer = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	foreignTelemetryContainer = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type recordedDockerRequest struct {
	Method string
	Path   string
	Query  url.Values
}

func TestTelemetryDockerProxyForcesScopeAndDeniesMutation(t *testing.T) {
	proxy, requests := newTestTelemetryDockerProxy(t)

	response := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodGet,
		"http://proxy/v1.44/containers/json?all=1&filters=%7B%22label%22%3A%5B%22other%3Dvalue%22%5D%7D",
		nil,
	)
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("container list status = %d: %s", response.Code, response.Body.String())
	}
	observed := (*requests)[0]
	if observed.Path != "/v1.44/containers/json" || observed.Query.Get("all") != "1" {
		t.Fatalf("proxied request = %+v", observed)
	}
	var filters map[string][]string
	if err := json.Unmarshal([]byte(observed.Query.Get("filters")), &filters); err != nil {
		t.Fatal(err)
	}
	wantLabels := []string{
		organizationLabel + "=organization-1",
		managedHostLabel + "=host-1",
	}
	if strings.Join(filters["label"], ",") != strings.Join(wantLabels, ",") {
		t.Fatalf("forced filters = %#v", filters)
	}

	for _, target := range []string{
		"/v1.44/containers/create",
		"/v1.44/images/json",
		"/v1.44/containers/" + managedTelemetryContainer + "/logs",
	} {
		response = httptest.NewRecorder()
		request = httptest.NewRequest(http.MethodPost, "http://proxy"+target, strings.NewReader("{}"))
		proxy.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", target, response.Code)
		}
	}
}

func TestTelemetryDockerProxyChecksContainerIdentityAndBoundsStats(t *testing.T) {
	proxy, requests := newTestTelemetryDockerProxy(t)

	response := httptest.NewRecorder()
	request := httptest.NewRequest(
		http.MethodGet,
		"http://proxy/v1.44/containers/"+managedTelemetryContainer+"/stats?stream=true",
		nil,
	)
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("managed stats status = %d: %s", response.Code, response.Body.String())
	}
	observed := (*requests)[len(*requests)-1]
	if observed.Path != "/v1.44/containers/"+managedTelemetryContainer+"/stats" ||
		observed.Query.Get("stream") != "false" || observed.Query.Get("one-shot") != "true" {
		t.Fatalf("bounded stats request = %+v", observed)
	}

	before := len(*requests)
	response = httptest.NewRecorder()
	request = httptest.NewRequest(
		http.MethodGet,
		"http://proxy/v1.44/containers/"+foreignTelemetryContainer+"/stats",
		nil,
	)
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("foreign stats status = %d, want 403", response.Code)
	}
	if len(*requests) != before+1 || (*requests)[len(*requests)-1].Path !=
		"/v1.44/containers/"+foreignTelemetryContainer+"/json" {
		t.Fatalf("foreign container request escaped identity check: %#v", *requests)
	}
}

func TestTelemetryDockerProxyRunCreatesProtectedSocketAndStops(t *testing.T) {
	directory := shortTelemetryTempDir(t)
	dockerSocket := filepath.Join(directory, "docker.sock")
	server, _ := serveTestDockerSocket(t, dockerSocket)
	defer server.Close()
	listenSocket := filepath.Join(directory, "telemetry.sock")
	proxy, err := NewTelemetryDockerProxy(TelemetryDockerProxyConfig{
		DockerSocket: dockerSocket, ListenSocket: listenSocket,
		OrganizationID: "organization-1", ManagedHostID: "host-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- proxy.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		info, statErr := os.Stat(listenSocket)
		if statErr == nil && info.Mode()&os.ModeSocket != 0 {
			if info.Mode().Perm() != 0o660 {
				t.Fatalf("proxy socket mode = %o", info.Mode().Perm())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy socket not created: %v", statErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	client := unixHTTPClient(listenSocket)
	response, err := client.Get("http://proxy/_ping")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("ping status = %d", response.StatusCode)
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not stop")
	}
	if _, err := os.Lstat(listenSocket); !os.IsNotExist(err) {
		t.Fatalf("proxy socket remained after shutdown: %v", err)
	}
}

func newTestTelemetryDockerProxy(
	t *testing.T,
) (*TelemetryDockerProxy, *[]recordedDockerRequest) {
	t.Helper()
	directory := shortTelemetryTempDir(t)
	socket := filepath.Join(directory, "docker.sock")
	server, requests := serveTestDockerSocket(t, socket)
	t.Cleanup(func() { _ = server.Close() })
	proxy, err := NewTelemetryDockerProxy(TelemetryDockerProxyConfig{
		DockerSocket: socket, ListenSocket: filepath.Join(directory, "proxy.sock"),
		OrganizationID: "organization-1", ManagedHostID: "host-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	return proxy, requests
}

func shortTelemetryTempDir(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "odp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}

func serveTestDockerSocket(
	t *testing.T,
	socket string,
) (*http.Server, *[]recordedDockerRequest) {
	t.Helper()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	requests := make([]recordedDockerRequest, 0, 8)
	var mutex sync.Mutex
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		mutex.Lock()
		requests = append(requests, recordedDockerRequest{
			Method: request.Method, Path: request.URL.Path, Query: request.URL.Query(),
		})
		mutex.Unlock()
		if strings.HasSuffix(request.URL.Path, "/json") &&
			strings.Contains(request.URL.Path, "/containers/") {
			managed := strings.Contains(request.URL.Path, managedTelemetryContainer)
			organization, host := "foreign", "foreign"
			if managed {
				organization, host = "organization-1", "host-1"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Config": map[string]any{
				"Labels": map[string]string{
					organizationLabel: organization,
					managedHostLabel:  host,
				},
			}})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = os.Remove(socket) })
	return server, &requests
}

func unixHTTPClient(socket string) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "unix", socket)
	}
	return &http.Client{Transport: transport, Timeout: 2 * time.Second}
}
