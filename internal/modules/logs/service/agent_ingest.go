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
	"github.com/owndock/owndock/internal/shared/logredaction"
	collectorlogsv1 "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	logsv1 "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

const (
	agentLogsPath       = "/api/v1/agent/logs"
	otlpProtobufType    = "application/x-protobuf"
	maximumOTLPBody     = 4 * 1024 * 1024
	maximumOTLPRecords  = 5000
	maximumOTLPResource = 64
)

var (
	errInvalidOTLPLogs = errors.New("invalid OTLP logs")
	logIdentityValue   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
	ingestRedactor     = logredaction.New("", nil)
)

type AgentLogAuthenticator interface {
	AuthenticateAgentCertificate(context.Context, managedhostbiz.AgentCertificateIdentity) (managedhostbiz.AgentIdentity, error)
}

type OTLPLogExporter interface {
	Export(context.Context, string, []byte) error
}

type AgentIngestHTTP struct {
	authenticator AgentLogAuthenticator
	exporter      OTLPLogExporter
	retention     time.Duration
	now           func() time.Time
}

func NewAgentIngestHTTP(
	authenticator AgentLogAuthenticator,
	exporter OTLPLogExporter,
	retention time.Duration,
) (*AgentIngestHTTP, error) {
	if authenticator == nil || exporter == nil || retention < time.Hour || retention > 90*24*time.Hour {
		return nil, errors.New("Agent log ingestion is unavailable")
	}
	return &AgentIngestHTTP{authenticator: authenticator, exporter: exporter, retention: retention, now: time.Now}, nil
}

func (h *AgentIngestHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != agentLogsPath {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != otlpProtobufType ||
		(r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity") ||
		r.ContentLength > maximumOTLPBody {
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
	payload, err := io.ReadAll(io.LimitReader(r.Body, maximumOTLPBody+1))
	if err != nil || len(payload) == 0 || len(payload) > maximumOTLPBody {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_batch")
		return
	}
	var request collectorlogsv1.ExportLogsServiceRequest
	if proto.Unmarshal(payload, &request) != nil ||
		sanitizeOTLPLogs(&request, identity, h.now().UTC(), h.retention) != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_batch")
		return
	}
	sanitized, err := proto.Marshal(&request)
	if err != nil || len(sanitized) > maximumOTLPBody {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_log_batch")
		return
	}
	if err := h.exporter.Export(r.Context(), identity.OrganizationID, sanitized); err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadGateway, "log_provider_unavailable")
		return
	}
	response, _ := proto.Marshal(&collectorlogsv1.ExportLogsServiceResponse{})
	w.Header().Set("Content-Type", otlpProtobufType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

func sanitizeOTLPLogs(
	request *collectorlogsv1.ExportLogsServiceRequest,
	identity managedhostbiz.AgentIdentity,
	now time.Time,
	retention time.Duration,
) error {
	records := 0
	for _, resourceLogs := range request.ResourceLogs {
		if resourceLogs == nil || resourceLogs.Resource == nil ||
			len(resourceLogs.Resource.Attributes) == 0 || len(resourceLogs.Resource.Attributes) > maximumOTLPResource {
			return errInvalidOTLPLogs
		}
		resources, err := sanitizeResourceAttributes(resourceLogs.Resource.Attributes, identity)
		if err != nil {
			return err
		}
		resourceLogs.Resource.Attributes = resources
		resourceLogs.SchemaUrl = ""
		for _, scopeLogs := range resourceLogs.ScopeLogs {
			if scopeLogs == nil {
				return errInvalidOTLPLogs
			}
			scopeLogs.SchemaUrl = ""
			if scopeLogs.Scope != nil {
				scopeLogs.Scope.Attributes = nil
			}
			for _, record := range scopeLogs.LogRecords {
				records++
				if records > maximumOTLPRecords || sanitizeLogRecord(record, now, retention) != nil {
					return errInvalidOTLPLogs
				}
			}
		}
	}
	if records == 0 {
		return errInvalidOTLPLogs
	}
	return nil
}

var allowedResourceAttributes = map[string]struct{}{
	"owndock.organization.id": {}, "owndock.project.id": {}, "service.name": {},
	"deployment.environment.name": {}, "owndock.release.id": {}, "owndock.deployment.id": {},
	"owndock.runtime_target.id": {}, "owndock.managed_host.id": {},
	"service.instance.id": {}, "container.id": {},
}

func sanitizeResourceAttributes(
	input []*commonv1.KeyValue,
	identity managedhostbiz.AgentIdentity,
) ([]*commonv1.KeyValue, error) {
	values := make(map[string]string, len(input))
	output := make([]*commonv1.KeyValue, 0, len(allowedResourceAttributes))
	for _, attribute := range input {
		if attribute == nil || attribute.Value == nil {
			return nil, errInvalidOTLPLogs
		}
		if _, allowed := allowedResourceAttributes[attribute.Key]; !allowed {
			continue
		}
		value, ok := attribute.Value.Value.(*commonv1.AnyValue_StringValue)
		if !ok || !logIdentityValue.MatchString(value.StringValue) {
			return nil, errInvalidOTLPLogs
		}
		if _, duplicate := values[attribute.Key]; duplicate {
			return nil, errInvalidOTLPLogs
		}
		values[attribute.Key] = value.StringValue
		output = append(output, attribute)
	}
	for key := range allowedResourceAttributes {
		if values[key] == "" {
			return nil, errInvalidOTLPLogs
		}
	}
	if values["owndock.organization.id"] != identity.OrganizationID ||
		values["owndock.managed_host.id"] != identity.ManagedHostID ||
		values["container.id"] != values["service.instance.id"] {
		return nil, errInvalidOTLPLogs
	}
	return output, nil
}

var allowedLogAttributes = map[string]struct{}{
	"log.iostream": {}, "event.name": {}, "logger.name": {}, "thread.name": {},
	"http.request.method": {}, "http.route": {}, "http.response.status_code": {},
	"error.type": {}, "exception.type": {},
}

func sanitizeLogRecord(record *logsv1.LogRecord, now time.Time, retention time.Duration) error {
	if record == nil || record.Body == nil {
		return errInvalidOTLPLogs
	}
	body, ok := record.Body.Value.(*commonv1.AnyValue_StringValue)
	if !ok || len(body.StringValue) > 64*1024 {
		return errInvalidOTLPLogs
	}
	timestamp := record.TimeUnixNano
	if timestamp == 0 {
		timestamp = record.ObservedTimeUnixNano
	}
	if timestamp == 0 || timestamp > uint64(^uint64(0)>>1) {
		return errInvalidOTLPLogs
	}
	observed := time.Unix(0, int64(timestamp)).UTC()
	if observed.Before(now.Add(-retention-time.Minute)) || observed.After(now.Add(time.Minute)) {
		return errInvalidOTLPLogs
	}
	body.StringValue = ingestRedactor.Redact(body.StringValue)
	attributes := make([]*commonv1.KeyValue, 0, len(record.Attributes))
	seen := make(map[string]struct{}, len(record.Attributes))
	for _, attribute := range record.Attributes {
		if attribute == nil || attribute.Value == nil {
			return errInvalidOTLPLogs
		}
		if _, allowed := allowedLogAttributes[attribute.Key]; !allowed {
			continue
		}
		if _, duplicate := seen[attribute.Key]; duplicate {
			return errInvalidOTLPLogs
		}
		value, stringValue := attribute.Value.Value.(*commonv1.AnyValue_StringValue)
		if !stringValue || len(value.StringValue) > 1024 {
			continue
		}
		value.StringValue = ingestRedactor.Redact(value.StringValue)
		seen[attribute.Key] = struct{}{}
		attributes = append(attributes, attribute)
	}
	record.Attributes = attributes
	return nil
}

type LokiOTLPExporter struct {
	endpoint string
	client   *http.Client
}

func NewLokiOTLPExporter(endpoint string, timeout time.Duration) (*LokiOTLPExporter, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(endpoint), "/"))
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" ||
		timeout <= 0 || timeout > 30*time.Second {
		return nil, errors.New("invalid Loki OTLP endpoint")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &LokiOTLPExporter{
		endpoint: parsed.String() + "/otlp/v1/logs",
		client: &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

func (e *LokiOTLPExporter) Export(ctx context.Context, organizationID string, payload []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", otlpProtobufType)
	request.Header.Set("X-Scope-OrgID", organizationID)
	response, err := e.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Loki OTLP export returned status %d", response.StatusCode)
	}
	return nil
}
