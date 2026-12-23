package agentruntime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

func runRouteDiagnostic(ctx context.Context, command agentprotocol.RouteDiagnosticCommand) agentprotocol.RouteDiagnosticResult {
	result := agentprotocol.RouteDiagnosticResult{
		ResolvedAddresses: []string{},
		Steps: []agentprotocol.DiagnosticStep{
			{Name: "dns"}, {Name: "tcp"}, {Name: "tls"}, {Name: "http"},
		},
	}

	started := time.Now()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, command.Hostname)
	result.Steps[0] = diagnosticStep("dns", started, err, "dns")
	if err != nil {
		markDiagnosticSkipped(result.Steps[1:])
		return result
	}
	for _, address := range addresses {
		value := address.IP.String()
		if value != "" && !slices.Contains(result.ResolvedAddresses, value) {
			result.ResolvedAddresses = append(result.ResolvedAddresses, value)
			if len(result.ResolvedAddresses) == 8 {
				break
			}
		}
	}
	slices.Sort(result.ResolvedAddresses)
	if len(result.ResolvedAddresses) == 0 {
		result.Steps[0].Status = agentprotocol.DiagnosticStepFailed
		result.Steps[0].ErrorCode = "dns_no_addresses"
		markDiagnosticSkipped(result.Steps[1:])
		return result
	}

	address := net.JoinHostPort(command.Hostname, strconv.Itoa(int(command.Port)))
	dialer := &net.Dialer{}
	started = time.Now()
	connection, err := dialer.DialContext(ctx, "tcp", address)
	result.Steps[1] = diagnosticStep("tcp", started, err, "tcp")
	if connection != nil {
		_ = connection.Close()
	}
	if err != nil {
		markDiagnosticSkipped(result.Steps[2:])
		return result
	}

	if command.UseTLS {
		started = time.Now()
		tlsConnection, tlsErr := (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{
			MinVersion: tls.VersionTLS12, ServerName: command.Hostname,
		}}).DialContext(ctx, "tcp", address)
		result.Steps[2] = diagnosticStep("tls", started, tlsErr, "tls")
		if tlsConnection != nil {
			state := tlsConnection.(*tls.Conn).ConnectionState()
			result.Steps[2].TLSVersion = tlsVersionName(state.Version)
			if len(state.PeerCertificates) > 0 {
				result.Steps[2].CertificateNotAfter = state.PeerCertificates[0].NotAfter.UTC()
			}
			_ = tlsConnection.Close()
		}
		if tlsErr != nil {
			result.Steps[3].Name = "http"
			result.Steps[3].Status = agentprotocol.DiagnosticStepSkipped
			return result
		}
	} else {
		result.Steps[2] = agentprotocol.DiagnosticStep{Name: "tls", Status: agentprotocol.DiagnosticStepSkipped}
	}

	scheme := "http"
	if command.UseTLS {
		scheme = "https"
	}
	endpoint := (&url.URL{Scheme: scheme, Host: address, Path: "/"}).String()
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true,
		DialContext:     dialer.DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: command.Hostname},
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	request.Header.Set("User-Agent", "owndock-agent-route-diagnostic/1")
	started = time.Now()
	response, httpErr := client.Do(request)
	result.Steps[3] = diagnosticStep("http", started, httpErr, "http")
	if response != nil {
		result.Steps[3].HTTPStatus = response.StatusCode
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
	}
	transport.CloseIdleConnections()
	return result
}

func markDiagnosticSkipped(steps []agentprotocol.DiagnosticStep) {
	for index := range steps {
		steps[index].Status = agentprotocol.DiagnosticStepSkipped
	}
}

func diagnosticStep(name string, started time.Time, err error, prefix string) agentprotocol.DiagnosticStep {
	step := agentprotocol.DiagnosticStep{
		Name: name, Status: agentprotocol.DiagnosticStepSucceeded,
		DurationMilliseconds: time.Since(started).Milliseconds(),
	}
	if step.DurationMilliseconds > 30000 {
		step.DurationMilliseconds = 30000
	}
	if err != nil {
		step.Status = agentprotocol.DiagnosticStepFailed
		step.ErrorCode = diagnosticErrorCode(err, prefix)
	}
	return step
}

func diagnosticErrorCode(err error, prefix string) string {
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return prefix + "_timeout"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return prefix + "_refused"
	}
	var hostnameError x509.HostnameError
	var authorityError x509.UnknownAuthorityError
	var certificateError x509.CertificateInvalidError
	if errors.As(err, &hostnameError) || errors.As(err, &authorityError) || errors.As(err, &certificateError) {
		return prefix + "_certificate_invalid"
	}
	return prefix + "_failed"
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return ""
	}
}
