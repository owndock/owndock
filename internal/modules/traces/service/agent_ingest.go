package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	managedhostservice "github.com/owndock/owndock/internal/modules/managedhost/service"
	"github.com/owndock/owndock/internal/platform/httpx"
	collectortracev1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

const (
	agentTracesPath       = "/api/v1/agent/traces"
	otlpTraceProtobufType = "application/x-protobuf"
	maximumTraceBody      = 8 * 1024 * 1024
	maximumTraceSpans     = 5000
	maximumTraceResources = 64
)

var (
	errInvalidOTLPTraces     = errors.New("invalid OTLP traces")
	ErrTraceIdentityMismatch = errors.New("trace resource identity does not match current deployment state")
	traceIdentityValue       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
)

type AgentTraceAuthenticator interface {
	AuthenticateAgentCertificate(context.Context, managedhostbiz.AgentCertificateIdentity) (managedhostbiz.AgentIdentity, error)
}

type OTLPTraceExporter interface {
	Export(context.Context, string, []byte) error
}

type TraceResourceIdentity struct {
	OrganizationID, ProjectID, ApplicationID, EnvironmentID, ReleaseID, DeploymentID, RuntimeTargetID, ManagedHostID string
	TelemetryProof                                                                                                   string
}

type TraceResourceResolver interface {
	ValidateTraceResource(context.Context, TraceResourceIdentity) error
}

type AgentIngestHTTP struct {
	authenticator AgentTraceAuthenticator
	resources     TraceResourceResolver
	exporter      OTLPTraceExporter
	retention     time.Duration
	now           func() time.Time
}

func NewAgentIngestHTTP(authenticator AgentTraceAuthenticator, resources TraceResourceResolver, exporter OTLPTraceExporter, retention time.Duration) (*AgentIngestHTTP, error) {
	if authenticator == nil || resources == nil || exporter == nil || retention < time.Hour || retention > 90*24*time.Hour {
		return nil, errors.New("Agent trace ingestion is unavailable")
	}
	return &AgentIngestHTTP{authenticator: authenticator, resources: resources, exporter: exporter, retention: retention, now: time.Now}, nil
}

func (h *AgentIngestHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != agentTracesPath {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != otlpTraceProtobufType ||
		(r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity") ||
		r.ContentLength > maximumTraceBody {
		httpx.ErrorRequest(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	certificate, err := managedhostservice.AgentCertificateIdentityFromRequest(r)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "invalid_agent_identity")
		return
	}
	identity, err := h.authenticator.AuthenticateAgentCertificate(r.Context(), certificate)
	if err != nil {
		httpx.ErrorRequest(w, r, http.StatusUnauthorized, "invalid_agent_identity")
		return
	}
	payload, err := io.ReadAll(io.LimitReader(r.Body, maximumTraceBody+1))
	if err != nil || len(payload) == 0 || len(payload) > maximumTraceBody {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_trace_batch")
		return
	}
	var request collectortracev1.ExportTraceServiceRequest
	if proto.Unmarshal(payload, &request) != nil || sanitizeOTLPTraces(&request, identity, h.now().UTC(), h.retention) != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_trace_batch")
		return
	}
	if err := validateTraceResources(r.Context(), h.resources, &request); err != nil {
		if errors.Is(err, ErrTraceIdentityMismatch) {
			httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_trace_batch")
		} else {
			httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "traces_unavailable")
		}
		return
	}
	sanitized, err := proto.Marshal(&request)
	if err != nil || len(sanitized) > maximumTraceBody {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_trace_batch")
		return
	}
	if err := h.exporter.Export(r.Context(), identity.OrganizationID, sanitized); err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadGateway, "trace_provider_unavailable")
		return
	}
	response, _ := proto.Marshal(&collectortracev1.ExportTraceServiceResponse{})
	w.Header().Set("Content-Type", otlpTraceProtobufType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

func validateTraceResources(ctx context.Context, resolver TraceResourceResolver, request *collectortracev1.ExportTraceServiceRequest) error {
	for _, item := range request.ResourceSpans {
		values := make(map[string]string, len(item.Resource.Attributes))
		for _, attribute := range item.Resource.Attributes {
			values[attribute.Key] = attribute.Value.GetStringValue()
		}
		if err := resolver.ValidateTraceResource(ctx, TraceResourceIdentity{
			OrganizationID: values["owndock.organization.id"], ProjectID: values["owndock.project.id"], ApplicationID: values["service.name"],
			EnvironmentID: values["deployment.environment.name"], ReleaseID: values["owndock.release.id"],
			DeploymentID: values["owndock.deployment.id"], RuntimeTargetID: values["owndock.runtime_target.id"],
			ManagedHostID: values["owndock.managed_host.id"], TelemetryProof: values["owndock.telemetry.proof"],
		}); err != nil {
			return err
		}
		filtered := item.Resource.Attributes[:0]
		for _, attribute := range item.Resource.Attributes {
			if attribute.Key != "owndock.telemetry.proof" {
				filtered = append(filtered, attribute)
			}
		}
		item.Resource.Attributes = filtered
	}
	return nil
}

var traceResourceAttributes = map[string]struct{}{
	"owndock.organization.id": {}, "owndock.project.id": {}, "service.name": {},
	"deployment.environment.name": {}, "owndock.release.id": {}, "owndock.deployment.id": {},
	"owndock.runtime_target.id": {}, "owndock.managed_host.id": {}, "service.instance.id": {}, "container.id": {},
	"owndock.telemetry.proof": {},
}

var requiredTraceResourceAttributes = []string{
	"owndock.organization.id", "owndock.project.id", "service.name", "deployment.environment.name",
	"owndock.release.id", "owndock.deployment.id", "owndock.runtime_target.id", "owndock.managed_host.id",
	"owndock.telemetry.proof",
}

var traceSpanAttributes = map[string]struct{}{
	"http.request.method": {}, "http.method": {}, "http.route": {}, "http.response.status_code": {},
	"http.status_code": {}, "rpc.system": {}, "rpc.service": {}, "rpc.method": {}, "db.system": {},
	"server.address": {}, "server.port": {}, "network.protocol.name": {}, "error.type": {},
}

func sanitizeOTLPTraces(request *collectortracev1.ExportTraceServiceRequest, identity managedhostbiz.AgentIdentity, now time.Time, retention time.Duration) error {
	spans := 0
	if len(request.ResourceSpans) == 0 || len(request.ResourceSpans) > maximumTraceResources {
		return errInvalidOTLPTraces
	}
	for _, resourceSpans := range request.ResourceSpans {
		if resourceSpans == nil || resourceSpans.Resource == nil {
			return errInvalidOTLPTraces
		}
		resources, err := sanitizeTraceResource(resourceSpans.Resource.Attributes, identity)
		if err != nil {
			return err
		}
		resourceSpans.Resource.Attributes = resources
		resourceSpans.SchemaUrl = ""
		for _, scopeSpans := range resourceSpans.ScopeSpans {
			if scopeSpans == nil {
				return errInvalidOTLPTraces
			}
			scopeSpans.SchemaUrl = ""
			if scopeSpans.Scope != nil {
				scopeSpans.Scope.Attributes = nil
			}
			for _, span := range scopeSpans.Spans {
				spans++
				if spans > maximumTraceSpans || sanitizeTraceSpan(span, now, retention) != nil {
					return errInvalidOTLPTraces
				}
			}
		}
	}
	if spans == 0 {
		return errInvalidOTLPTraces
	}
	return nil
}

func sanitizeTraceResource(input []*commonv1.KeyValue, identity managedhostbiz.AgentIdentity) ([]*commonv1.KeyValue, error) {
	values := make(map[string]string, len(input))
	output := make([]*commonv1.KeyValue, 0, len(traceResourceAttributes))
	for _, attribute := range input {
		if attribute == nil || attribute.Value == nil {
			return nil, errInvalidOTLPTraces
		}
		if _, allowed := traceResourceAttributes[attribute.Key]; !allowed {
			continue
		}
		value, ok := attribute.Value.Value.(*commonv1.AnyValue_StringValue)
		if !ok || !traceIdentityValue.MatchString(value.StringValue) {
			return nil, errInvalidOTLPTraces
		}
		if _, duplicate := values[attribute.Key]; duplicate {
			return nil, errInvalidOTLPTraces
		}
		values[attribute.Key] = value.StringValue
		output = append(output, attribute)
	}
	for _, key := range requiredTraceResourceAttributes {
		if values[key] == "" {
			return nil, errInvalidOTLPTraces
		}
	}
	if values["owndock.organization.id"] != identity.OrganizationID || values["owndock.managed_host.id"] != identity.ManagedHostID ||
		(values["container.id"] != "" && values["service.instance.id"] != "" && values["container.id"] != values["service.instance.id"]) {
		return nil, errInvalidOTLPTraces
	}
	return output, nil
}

func sanitizeTraceSpan(span *tracev1.Span, now time.Time, retention time.Duration) error {
	if span == nil || len(span.TraceId) != 16 || len(span.SpanId) != 8 ||
		(len(span.ParentSpanId) != 0 && len(span.ParentSpanId) != 8) || strings.TrimSpace(span.Name) == "" ||
		len(span.Name) > 500 || span.StartTimeUnixNano == 0 || span.EndTimeUnixNano < span.StartTimeUnixNano ||
		span.EndTimeUnixNano-span.StartTimeUnixNano > uint64(time.Hour) ||
		span.Kind < tracev1.Span_SPAN_KIND_UNSPECIFIED || span.Kind > tracev1.Span_SPAN_KIND_CONSUMER {
		return errInvalidOTLPTraces
	}
	observed := time.Unix(0, int64(span.StartTimeUnixNano)).UTC()
	if span.StartTimeUnixNano > uint64(^uint64(0)>>1) || observed.Before(now.Add(-retention-time.Minute)) || observed.After(now.Add(time.Minute)) {
		return errInvalidOTLPTraces
	}
	attributes := make([]*commonv1.KeyValue, 0, len(span.Attributes))
	seen := make(map[string]struct{}, len(span.Attributes))
	for _, attribute := range span.Attributes {
		if attribute == nil || attribute.Value == nil {
			return errInvalidOTLPTraces
		}
		if _, allowed := traceSpanAttributes[attribute.Key]; !allowed {
			continue
		}
		if _, duplicate := seen[attribute.Key]; duplicate {
			return errInvalidOTLPTraces
		}
		value, ok := traceAttributeValue(attribute.Value)
		if !ok || len(value) > 1024 {
			continue
		}
		seen[attribute.Key] = struct{}{}
		attributes = append(attributes, attribute)
	}
	span.Attributes = attributes
	span.Events = nil
	span.Links = nil
	span.TraceState = ""
	return nil
}

func traceAttributeValue(value *commonv1.AnyValue) (string, bool) {
	switch typed := value.Value.(type) {
	case *commonv1.AnyValue_StringValue:
		return typed.StringValue, true
	case *commonv1.AnyValue_IntValue:
		return fmt.Sprint(typed.IntValue), true
	case *commonv1.AnyValue_DoubleValue:
		return fmt.Sprint(typed.DoubleValue), true
	case *commonv1.AnyValue_BoolValue:
		return fmt.Sprint(typed.BoolValue), true
	default:
		return "", false
	}
}

type TempoOTLPExporter struct {
	endpoint string
	client   *http.Client
}

func NewTempoOTLPExporter(endpoint string, timeout time.Duration) (*TempoOTLPExporter, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(endpoint), "/"))
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" ||
		timeout <= 0 || timeout > 30*time.Second {
		return nil, errors.New("invalid Tempo OTLP endpoint")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &TempoOTLPExporter{endpoint: parsed.String() + "/v1/traces", client: &http.Client{
		Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (e *TempoOTLPExporter) Export(ctx context.Context, organizationID string, payload []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", otlpTraceProtobufType)
	request.Header.Set("X-Scope-OrgID", organizationID)
	response, err := e.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Tempo OTLP export returned status %d", response.StatusCode)
	}
	return nil
}
