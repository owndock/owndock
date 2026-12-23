package agentruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	telemetryDockerAPIVersion = "v1.44"
	maximumDockerInspectBytes = 1024 * 1024
)

var telemetryContainerPath = regexp.MustCompile(
	`^/` + telemetryDockerAPIVersion + `/containers/([a-f0-9]{12,64})/(json|stats)$`,
)

type TelemetryDockerProxyConfig struct {
	DockerSocket   string
	ListenSocket   string
	OrganizationID string
	ManagedHostID  string
}

// TelemetryDockerProxy exposes only the read-only Docker API calls required by
// the host Collector. It forces authoritative Organization/Managed Host label
// filters and never exposes container logs, archives, exec, image or mutation
// endpoints. The Agent retains the privileged Docker socket; the Collector
// receives only this narrow Unix socket.
type TelemetryDockerProxy struct {
	config    TelemetryDockerProxyConfig
	client    *http.Client
	reverse   *httputil.ReverseProxy
	transport *http.Transport
}

func NewTelemetryDockerProxy(config TelemetryDockerProxyConfig) (*TelemetryDockerProxy, error) {
	if !cleanTelemetrySocketPath(config.DockerSocket) ||
		!cleanTelemetrySocketPath(config.ListenSocket) ||
		config.DockerSocket == config.ListenSocket ||
		!telemetryIdentity.MatchString(config.OrganizationID) ||
		!telemetryIdentity.MatchString(config.ManagedHostID) {
		return nil, errors.New("invalid telemetry Docker proxy configuration")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "unix", config.DockerSocket)
	}
	target, _ := url.Parse("http://docker")
	reverse := httputil.NewSingleHostReverseProxy(target)
	reverse.Transport = transport
	reverse.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "Docker telemetry source unavailable", http.StatusBadGateway)
	}
	reverse.ModifyResponse = func(response *http.Response) error {
		response.Header.Del("Server")
		response.Header.Set("X-Content-Type-Options", "nosniff")
		return nil
	}
	return &TelemetryDockerProxy{
		config: config, transport: transport,
		client: &http.Client{Transport: transport, Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		reverse: reverse,
	}, nil
}

var telemetryIdentity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)

func cleanTelemetrySocketPath(value string) bool {
	return filepath.IsAbs(value) && filepath.Clean(value) == value &&
		!strings.ContainsRune(value, '\x00')
}

func (p *TelemetryDockerProxy) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead ||
		request.ContentLength > 0 || request.Body != nil && request.Body != http.NoBody ||
		request.Header.Get("Upgrade") != "" ||
		strings.Contains(strings.ToLower(request.Header.Get("Connection")), "upgrade") {
		http.Error(w, "Docker telemetry request denied", http.StatusForbidden)
		return
	}
	path := request.URL.EscapedPath()
	switch path {
	case "/_ping", "/" + telemetryDockerAPIVersion + "/_ping",
		"/" + telemetryDockerAPIVersion + "/version":
		if request.URL.RawQuery != "" {
			http.Error(w, "Docker telemetry request denied", http.StatusForbidden)
			return
		}
	case "/" + telemetryDockerAPIVersion + "/containers/json":
		if !allowedQuery(request.URL.Query(), "all", "limit", "size", "since", "before", "filters") {
			http.Error(w, "Docker telemetry request denied", http.StatusForbidden)
			return
		}
		p.forceManagedLabels(request.URL)
	case "/" + telemetryDockerAPIVersion + "/events":
		if request.Method != http.MethodGet ||
			!allowedQuery(request.URL.Query(), "since", "until", "filters") {
			http.Error(w, "Docker telemetry request denied", http.StatusForbidden)
			return
		}
		p.forceManagedLabels(request.URL)
	default:
		matches := telemetryContainerPath.FindStringSubmatch(path)
		if len(matches) != 3 || request.Method != http.MethodGet ||
			!p.containerIsManaged(request.Context(), matches[1]) {
			http.Error(w, "Docker telemetry request denied", http.StatusForbidden)
			return
		}
		switch matches[2] {
		case "json":
			if !allowedQuery(request.URL.Query(), "size") {
				http.Error(w, "Docker telemetry request denied", http.StatusForbidden)
				return
			}
		case "stats":
			if !allowedQuery(request.URL.Query(), "stream", "one-shot") {
				http.Error(w, "Docker telemetry request denied", http.StatusForbidden)
				return
			}
			query := request.URL.Query()
			query.Set("stream", "false")
			query.Set("one-shot", "true")
			request.URL.RawQuery = query.Encode()
		}
	}
	request.Header.Del("Authorization")
	request.Header.Del("Cookie")
	p.reverse.ServeHTTP(w, request)
}

func allowedQuery(query url.Values, keys ...string) bool {
	allowed := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		allowed[key] = struct{}{}
	}
	for key := range query {
		if _, ok := allowed[key]; !ok {
			return false
		}
	}
	return true
}

func (p *TelemetryDockerProxy) forceManagedLabels(target *url.URL) {
	filters, _ := json.Marshal(map[string][]string{"label": {
		organizationLabel + "=" + p.config.OrganizationID,
		managedHostLabel + "=" + p.config.ManagedHostID,
	}})
	query := target.Query()
	query.Set("filters", string(filters))
	target.RawQuery = query.Encode()
}

func (p *TelemetryDockerProxy) containerIsManaged(ctx context.Context, containerID string) bool {
	request, err := http.NewRequestWithContext(
		ctx, http.MethodGet,
		"http://docker/"+telemetryDockerAPIVersion+"/containers/"+containerID+"/json",
		nil,
	)
	if err != nil {
		return false
	}
	response, err := p.client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > maximumDockerInspectBytes {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return false
	}
	var inspected struct {
		Config *struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, maximumDockerInspectBytes+1))
	if decoder.Decode(&inspected) != nil || inspected.Config == nil {
		return false
	}
	return inspected.Config.Labels[organizationLabel] == p.config.OrganizationID &&
		inspected.Config.Labels[managedHostLabel] == p.config.ManagedHostID
}

func (p *TelemetryDockerProxy) Run(ctx context.Context) (result error) {
	if err := prepareTelemetrySocket(p.config.ListenSocket); err != nil {
		return err
	}
	listener, err := net.Listen("unix", p.config.ListenSocket)
	if err != nil {
		return fmt.Errorf("listen on telemetry Docker proxy socket: %w", err)
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(p.config.ListenSocket)
	}()
	if err := os.Chmod(p.config.ListenSocket, 0o660); err != nil {
		return fmt.Errorf("protect telemetry Docker proxy socket: %w", err)
	}
	server := &http.Server{
		Handler: p, ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 * 1024,
	}
	stopped := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = server.Shutdown(shutdown)
			cancel()
		case <-stopped:
		}
	}()
	err = server.Serve(listener)
	close(stopped)
	p.transport.CloseIdleConnections()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func prepareTelemetrySocket(path string) error {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return errors.New("telemetry Docker proxy socket directory is unavailable or unsafe")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("telemetry Docker proxy socket path is unsafe")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale telemetry Docker proxy socket: %w", err)
	}
	return nil
}
