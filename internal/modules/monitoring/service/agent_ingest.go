package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	managedhostservice "github.com/owndock/owndock/internal/modules/managedhost/service"
	"github.com/owndock/owndock/internal/platform/httpx"
	collectormetricsv1 "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

const (
	agentMetricsPath        = "/api/v1/agent/metrics"
	otlpMetricsProtobufType = "application/x-protobuf"
	maximumMetricsBody      = 4 * 1024 * 1024
	maximumMetricPoints     = 20_000
	maximumMetricResources  = 64
)

var (
	errInvalidOTLPMetrics     = errors.New("invalid OTLP metrics")
	ErrMetricIdentityMismatch = errors.New("metric resource identity does not match current deployment state")
	metricIdentityValue       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
)

type AgentMetricAuthenticator interface {
	AuthenticateAgentCertificate(context.Context, managedhostbiz.AgentCertificateIdentity) (managedhostbiz.AgentIdentity, error)
}

type OTLPMetricExporter interface {
	Export(context.Context, []byte) error
}

type MetricResourceIdentity struct {
	OrganizationID, ProjectID, ApplicationID, EnvironmentID, ReleaseID, DeploymentID, RuntimeTargetID, ManagedHostID string
	TelemetryProof                                                                                                   string
}

type MetricResourceResolver interface {
	ValidateMetricResource(context.Context, MetricResourceIdentity) error
}

type MetricResourceResolverFunc func(context.Context, MetricResourceIdentity) error

func (f MetricResourceResolverFunc) ValidateMetricResource(ctx context.Context, identity MetricResourceIdentity) error {
	return f(ctx, identity)
}

type AgentMetricIngestHTTP struct {
	authenticator AgentMetricAuthenticator
	resources     MetricResourceResolver
	exporter      OTLPMetricExporter
	retention     time.Duration
	now           func() time.Time
}

func (h *AgentMetricIngestHTTP) WithResourceResolver(resources MetricResourceResolver) *AgentMetricIngestHTTP {
	if h != nil {
		h.resources = resources
	}
	return h
}

func NewAgentMetricIngestHTTP(authenticator AgentMetricAuthenticator, exporter OTLPMetricExporter, retention time.Duration) (*AgentMetricIngestHTTP, error) {
	if authenticator == nil || exporter == nil || retention < time.Hour || retention > 90*24*time.Hour {
		return nil, errors.New("Agent metric ingestion is unavailable")
	}
	return &AgentMetricIngestHTTP{authenticator: authenticator, exporter: exporter, retention: retention, now: time.Now}, nil
}

func (h *AgentMetricIngestHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != agentMetricsPath {
		httpx.ErrorRequest(w, r, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		httpx.ErrorRequest(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != otlpMetricsProtobufType ||
		(r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity") {
		httpx.ErrorRequest(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	if r.ContentLength > maximumMetricsBody {
		httpx.ErrorRequest(w, r, http.StatusRequestEntityTooLarge, "metric_batch_too_large")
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
	payload, err := io.ReadAll(io.LimitReader(r.Body, maximumMetricsBody+1))
	if err != nil || len(payload) == 0 || len(payload) > maximumMetricsBody {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_metric_batch")
		return
	}
	var request collectormetricsv1.ExportMetricsServiceRequest
	if proto.Unmarshal(payload, &request) != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_metric_batch")
		return
	}
	resourceIdentities, sanitizeErr := sanitizeOTLPMetrics(&request, identity, h.now().UTC(), h.retention)
	if sanitizeErr != nil {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_metric_batch")
		return
	}
	for _, resourceIdentity := range resourceIdentities {
		if h.resources == nil {
			httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "metrics_unavailable")
			return
		}
		if err := h.resources.ValidateMetricResource(r.Context(), resourceIdentity); err != nil {
			if errors.Is(err, ErrMetricIdentityMismatch) {
				httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_metric_batch")
			} else {
				httpx.ErrorRequest(w, r, http.StatusServiceUnavailable, "metrics_unavailable")
			}
			return
		}
	}
	sanitized, err := proto.Marshal(&request)
	if err != nil || len(sanitized) > maximumMetricsBody {
		httpx.ErrorRequest(w, r, http.StatusBadRequest, "invalid_metric_batch")
		return
	}
	if err := h.exporter.Export(r.Context(), sanitized); err != nil {
		httpx.ErrorRequest(w, r, http.StatusBadGateway, "metric_provider_unavailable")
		return
	}
	response, _ := proto.Marshal(&collectormetricsv1.ExportMetricsServiceResponse{})
	w.Header().Set("Content-Type", otlpMetricsProtobufType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

var metricIdentityAttributes = []string{
	"owndock.organization.id", "owndock.project.id", "service.name",
	"deployment.environment.name", "owndock.release.id", "owndock.deployment.id",
	"owndock.runtime_target.id", "owndock.managed_host.id", "service.instance.id", "container.id",
}

var applicationMetricIdentityAttributes = []string{
	"owndock.organization.id", "owndock.project.id", "service.name",
	"deployment.environment.name", "owndock.release.id", "owndock.deployment.id",
	"owndock.runtime_target.id", "owndock.managed_host.id",
}

var allowedMetricNames = map[string]struct{}{
	"container.cpu.utilization":                    {},
	"container.memory.usage.total":                 {},
	"container.network.io.usage.rx_bytes":          {},
	"container.network.io.usage.tx_bytes":          {},
	"container.blockio.io_service_bytes_recursive": {},
}

var allowedIngressMetricNames = map[string]struct{}{
	"caddy_http_request_duration_seconds": {},
	"caddy_http_request_size_bytes":       {},
	"caddy_http_response_size_bytes":      {},
}

var allowedApplicationMetricNames = map[string]struct{}{
	"http.server.request.duration": {},
}

var allowedMetricDimensions = map[string]struct{}{
	"interface": {}, "operation": {}, "device_major": {}, "device_minor": {},
}

var allowedIngressMetricDimensions = map[string]struct{}{
	"host": {}, "code": {}, "method": {}, "handler": {}, "server": {},
}

var allowedApplicationMetricDimensions = map[string]struct{}{
	"http.request.method": {}, "http.response.status_code": {},
}

var requiredApplicationHistogramBounds = []float64{0.1, 0.25, 0.5, 1, 2.5, 5}

func sanitizeOTLPMetrics(request *collectormetricsv1.ExportMetricsServiceRequest, identity managedhostbiz.AgentIdentity, now time.Time, retention time.Duration) ([]MetricResourceIdentity, error) {
	points := 0
	applicationResources := make([]MetricResourceIdentity, 0)
	for _, resourceMetrics := range request.ResourceMetrics {
		resourceStart := points
		if resourceMetrics == nil || resourceMetrics.Resource == nil ||
			len(resourceMetrics.Resource.Attributes) > maximumMetricResources {
			return nil, errInvalidOTLPMetrics
		}
		values, err := collectMetricIdentity(resourceMetrics.Resource.Attributes, nil)
		if err != nil {
			return nil, err
		}
		profile := ""
		resourceMetrics.SchemaUrl = ""
		for _, scopeMetrics := range resourceMetrics.ScopeMetrics {
			if scopeMetrics == nil {
				return nil, errInvalidOTLPMetrics
			}
			scopeMetrics.SchemaUrl = ""
			if scopeMetrics.Scope != nil {
				scopeMetrics.Scope.Attributes = nil
			}
			for _, metric := range scopeMetrics.Metrics {
				metricProfile := metricProfile(metric)
				if metricProfile == "" || (profile != "" && profile != metricProfile) {
					return nil, errInvalidOTLPMetrics
				}
				profile = metricProfile
				if sanitizeMetric(metric, values, profile, now, retention, &points) != nil || points > maximumMetricPoints {
					return nil, errInvalidOTLPMetrics
				}
			}
		}
		if points == resourceStart || validateMetricIdentity(values, identity, profile) != nil {
			return nil, errInvalidOTLPMetrics
		}
		if profile == "application" {
			applicationResources = append(applicationResources, MetricResourceIdentity{
				OrganizationID: values["owndock.organization.id"], ProjectID: values["owndock.project.id"],
				ApplicationID: values["service.name"], EnvironmentID: values["deployment.environment.name"],
				ReleaseID: values["owndock.release.id"], DeploymentID: values["owndock.deployment.id"],
				RuntimeTargetID: values["owndock.runtime_target.id"], ManagedHostID: values["owndock.managed_host.id"],
				TelemetryProof: values["owndock.telemetry.proof"],
			})
		}
		resourceMetrics.Resource = canonicalMetricResource(values, profile)
	}
	if points == 0 {
		return nil, errInvalidOTLPMetrics
	}
	return applicationResources, nil
}

func metricProfile(metric *metricsv1.Metric) string {
	if metric == nil {
		return ""
	}
	if _, ok := allowedMetricNames[metric.Name]; ok {
		return "container"
	}
	if _, ok := allowedIngressMetricNames[metric.Name]; ok {
		return "ingress"
	}
	if _, ok := allowedApplicationMetricNames[metric.Name]; ok {
		return "application"
	}
	return ""
}

func sanitizeMetric(metric *metricsv1.Metric, identity map[string]string, profile string, now time.Time, retention time.Duration, total *int) error {
	if metric == nil {
		return errInvalidOTLPMetrics
	}
	metric.Description = ""
	if profile == "ingress" || profile == "application" {
		data, ok := metric.Data.(*metricsv1.Metric_Histogram)
		if !ok || data.Histogram == nil ||
			data.Histogram.AggregationTemporality != metricsv1.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE ||
			len(data.Histogram.DataPoints) == 0 {
			return errInvalidOTLPMetrics
		}
		for _, point := range data.Histogram.DataPoints {
			*total++
			var err error
			if profile == "ingress" {
				err = sanitizeIngressHistogramPoint(point, identity, now, retention)
			} else {
				err = sanitizeApplicationHistogramPoint(metric, point, identity, now, retention)
			}
			if err != nil {
				return errInvalidOTLPMetrics
			}
		}
		return nil
	}
	var points []*metricsv1.NumberDataPoint
	switch data := metric.Data.(type) {
	case *metricsv1.Metric_Gauge:
		if metric.Name != "container.cpu.utilization" || data.Gauge == nil {
			return errInvalidOTLPMetrics
		}
		points = data.Gauge.DataPoints
	case *metricsv1.Metric_Sum:
		if data.Sum == nil || metric.Name == "container.cpu.utilization" ||
			(metric.Name != "container.memory.usage.total" && !data.Sum.IsMonotonic) {
			return errInvalidOTLPMetrics
		}
		points = data.Sum.DataPoints
	default:
		return errInvalidOTLPMetrics
	}
	if len(points) == 0 {
		return errInvalidOTLPMetrics
	}
	for _, point := range points {
		*total++
		if sanitizeMetricPoint(point, identity, now, retention) != nil {
			return errInvalidOTLPMetrics
		}
	}
	return nil
}

func sanitizeApplicationHistogramPoint(metric *metricsv1.Metric, point *metricsv1.HistogramDataPoint, identity map[string]string, now time.Time, retention time.Duration) error {
	if metric.Unit != "s" || point == nil || point.TimeUnixNano == 0 || point.TimeUnixNano > uint64(^uint64(0)>>1) ||
		len(point.BucketCounts) != len(point.ExplicitBounds)+1 || len(point.BucketCounts) > 64 {
		return errInvalidOTLPMetrics
	}
	observed := time.Unix(0, int64(point.TimeUnixNano)).UTC()
	if observed.Before(now.Add(-retention-time.Minute)) || observed.After(now.Add(time.Minute)) {
		return errInvalidOTLPMetrics
	}
	previous := -1.0
	for _, bound := range point.ExplicitBounds {
		if math.IsNaN(bound) || math.IsInf(bound, 0) || bound < 0 || bound <= previous {
			return errInvalidOTLPMetrics
		}
		previous = bound
	}
	for _, required := range requiredApplicationHistogramBounds {
		found := false
		for _, bound := range point.ExplicitBounds {
			if bound == required {
				found = true
				break
			}
		}
		if !found {
			return errInvalidOTLPMetrics
		}
	}
	var bucketTotal uint64
	for _, count := range point.BucketCounts {
		if ^uint64(0)-bucketTotal < count {
			return errInvalidOTLPMetrics
		}
		bucketTotal += count
	}
	if bucketTotal != point.Count || point.Sum == nil || math.IsNaN(*point.Sum) || math.IsInf(*point.Sum, 0) || *point.Sum < 0 {
		return errInvalidOTLPMetrics
	}
	if _, err := collectMetricIdentity(point.Attributes, identity); err != nil {
		return err
	}
	attributes := make([]*commonv1.KeyValue, 0, len(point.Attributes))
	seen := make(map[string]struct{}, len(point.Attributes))
	for _, attribute := range point.Attributes {
		if attribute == nil || attribute.Value == nil {
			return errInvalidOTLPMetrics
		}
		if _, allowed := allowedApplicationMetricDimensions[attribute.Key]; !allowed {
			continue
		}
		if _, duplicate := seen[attribute.Key]; duplicate || !validApplicationMetricAttribute(attribute) {
			return errInvalidOTLPMetrics
		}
		seen[attribute.Key] = struct{}{}
		attributes = append(attributes, attribute)
	}
	if _, ok := seen["http.response.status_code"]; !ok {
		return errInvalidOTLPMetrics
	}
	point.Attributes = attributes
	point.Exemplars = nil
	return nil
}

func validApplicationMetricAttribute(attribute *commonv1.KeyValue) bool {
	switch value := attribute.Value.Value.(type) {
	case *commonv1.AnyValue_StringValue:
		if attribute.Key != "http.request.method" {
			return false
		}
		switch value.StringValue {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE":
			return true
		default:
			return false
		}
	case *commonv1.AnyValue_IntValue:
		return attribute.Key == "http.response.status_code" && value.IntValue >= 100 && value.IntValue <= 599
	default:
		return false
	}
}

func sanitizeMetricPoint(point *metricsv1.NumberDataPoint, identity map[string]string, now time.Time, retention time.Duration) error {
	if point == nil || point.TimeUnixNano == 0 || point.TimeUnixNano > uint64(^uint64(0)>>1) {
		return errInvalidOTLPMetrics
	}
	observed := time.Unix(0, int64(point.TimeUnixNano)).UTC()
	if observed.Before(now.Add(-retention-time.Minute)) || observed.After(now.Add(time.Minute)) {
		return errInvalidOTLPMetrics
	}
	if value, ok := point.Value.(*metricsv1.NumberDataPoint_AsDouble); ok &&
		(math.IsNaN(value.AsDouble) || math.IsInf(value.AsDouble, 0) || value.AsDouble < 0) {
		return errInvalidOTLPMetrics
	}
	if value, ok := point.Value.(*metricsv1.NumberDataPoint_AsInt); ok && value.AsInt < 0 {
		return errInvalidOTLPMetrics
	}
	if _, err := collectMetricIdentity(point.Attributes, identity); err != nil {
		return err
	}
	dimensions := make([]*commonv1.KeyValue, 0, len(point.Attributes))
	seen := make(map[string]struct{}, len(point.Attributes))
	for _, attribute := range point.Attributes {
		if attribute == nil || attribute.Value == nil {
			return errInvalidOTLPMetrics
		}
		if _, allowed := allowedMetricDimensions[attribute.Key]; !allowed {
			continue
		}
		value, ok := attribute.Value.Value.(*commonv1.AnyValue_StringValue)
		if !ok || !metricIdentityValue.MatchString(value.StringValue) {
			return errInvalidOTLPMetrics
		}
		if _, duplicate := seen[attribute.Key]; duplicate {
			return errInvalidOTLPMetrics
		}
		seen[attribute.Key] = struct{}{}
		dimensions = append(dimensions, attribute)
	}
	point.Attributes = dimensions
	point.Exemplars = nil
	return nil
}

func sanitizeIngressHistogramPoint(point *metricsv1.HistogramDataPoint, identity map[string]string, now time.Time, retention time.Duration) error {
	if point == nil || point.TimeUnixNano == 0 || point.TimeUnixNano > uint64(^uint64(0)>>1) ||
		len(point.BucketCounts) != len(point.ExplicitBounds)+1 || len(point.BucketCounts) > 64 {
		return errInvalidOTLPMetrics
	}
	observed := time.Unix(0, int64(point.TimeUnixNano)).UTC()
	if observed.Before(now.Add(-retention-time.Minute)) || observed.After(now.Add(time.Minute)) {
		return errInvalidOTLPMetrics
	}
	previous := -1.0
	for _, bound := range point.ExplicitBounds {
		if math.IsNaN(bound) || math.IsInf(bound, 0) || bound < 0 || bound <= previous {
			return errInvalidOTLPMetrics
		}
		previous = bound
	}
	var bucketTotal uint64
	for _, count := range point.BucketCounts {
		if ^uint64(0)-bucketTotal < count {
			return errInvalidOTLPMetrics
		}
		bucketTotal += count
	}
	if bucketTotal != point.Count || (point.Sum != nil && (math.IsNaN(*point.Sum) || math.IsInf(*point.Sum, 0) || *point.Sum < 0)) {
		return errInvalidOTLPMetrics
	}
	if _, err := collectMetricIdentity(point.Attributes, identity); err != nil {
		return err
	}
	dimensions := make([]*commonv1.KeyValue, 0, len(point.Attributes))
	seen := make(map[string]string, len(point.Attributes))
	for _, attribute := range point.Attributes {
		if attribute == nil || attribute.Value == nil {
			return errInvalidOTLPMetrics
		}
		if _, allowed := allowedIngressMetricDimensions[attribute.Key]; !allowed {
			continue
		}
		value, ok := attribute.Value.Value.(*commonv1.AnyValue_StringValue)
		if !ok || !metricIdentityValue.MatchString(value.StringValue) {
			return errInvalidOTLPMetrics
		}
		if _, duplicate := seen[attribute.Key]; duplicate {
			return errInvalidOTLPMetrics
		}
		seen[attribute.Key] = value.StringValue
		dimensions = append(dimensions, attribute)
	}
	if seen["host"] == "" || seen["handler"] != "reverse_proxy" || (seen["server"] != "managed" && !deploymentServer.MatchString(seen["server"])) ||
		len(seen["host"]) > 253 || strings.HasSuffix(seen["host"], ".") {
		return errInvalidOTLPMetrics
	}
	point.Attributes = dimensions
	point.Exemplars = nil
	return nil
}

var deploymentServer = regexp.MustCompile(`^deployment-[0-9a-f]{24}$`)

func collectMetricIdentity(attributes []*commonv1.KeyValue, existing map[string]string) (map[string]string, error) {
	if existing == nil {
		existing = make(map[string]string, len(metricIdentityAttributes))
	}
	allowed := make(map[string]struct{}, len(metricIdentityAttributes)+1)
	for _, key := range metricIdentityAttributes {
		allowed[key] = struct{}{}
	}
	allowed["owndock.telemetry.proof"] = struct{}{}
	for _, attribute := range attributes {
		if attribute == nil || attribute.Value == nil {
			return nil, errInvalidOTLPMetrics
		}
		if _, ok := allowed[attribute.Key]; !ok {
			continue
		}
		value, ok := attribute.Value.Value.(*commonv1.AnyValue_StringValue)
		if !ok || !metricIdentityValue.MatchString(value.StringValue) {
			return nil, errInvalidOTLPMetrics
		}
		if current := existing[attribute.Key]; current != "" && current != value.StringValue {
			return nil, errInvalidOTLPMetrics
		}
		existing[attribute.Key] = value.StringValue
	}
	return existing, nil
}

func validateMetricIdentity(values map[string]string, identity managedhostbiz.AgentIdentity, profile string) error {
	if profile == "ingress" {
		if values["owndock.organization.id"] != identity.OrganizationID ||
			values["owndock.managed_host.id"] != identity.ManagedHostID {
			return errInvalidOTLPMetrics
		}
		return nil
	}
	if profile == "application" {
		for _, key := range applicationMetricIdentityAttributes {
			if values[key] == "" {
				return errInvalidOTLPMetrics
			}
		}
		if values["owndock.telemetry.proof"] == "" || values["owndock.organization.id"] != identity.OrganizationID ||
			values["owndock.managed_host.id"] != identity.ManagedHostID {
			return errInvalidOTLPMetrics
		}
		return nil
	}
	for _, key := range metricIdentityAttributes {
		if values[key] == "" {
			return errInvalidOTLPMetrics
		}
	}
	if values["owndock.organization.id"] != identity.OrganizationID ||
		values["owndock.managed_host.id"] != identity.ManagedHostID ||
		values["container.id"] != values["service.instance.id"] {
		return errInvalidOTLPMetrics
	}
	return nil
}

func canonicalMetricResource(values map[string]string, profile string) *resourcev1.Resource {
	keys := metricIdentityAttributes
	if profile == "ingress" {
		keys = []string{"owndock.organization.id", "owndock.managed_host.id"}
	} else if profile == "application" {
		keys = append([]string(nil), applicationMetricIdentityAttributes...)
	}
	attributes := make([]*commonv1.KeyValue, 0, len(keys))
	for _, key := range keys {
		attributes = append(attributes, &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{
			Value: &commonv1.AnyValue_StringValue{StringValue: values[key]},
		}})
	}
	return &resourcev1.Resource{Attributes: attributes}
}

type PrometheusOTLPExporter struct {
	endpoint string
	client   *http.Client
}

func NewPrometheusOTLPExporter(endpoint string, timeout time.Duration) (*PrometheusOTLPExporter, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(endpoint), "/"))
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" ||
		timeout <= 0 || timeout > 30*time.Second {
		return nil, errors.New("invalid Prometheus OTLP endpoint")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &PrometheusOTLPExporter{
		endpoint: parsed.String() + "/api/v1/otlp/v1/metrics",
		client: &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

func (e *PrometheusOTLPExporter) Export(ctx context.Context, payload []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", otlpMetricsProtobufType)
	response, err := e.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Prometheus OTLP export returned status %d", response.StatusCode)
	}
	return nil
}
