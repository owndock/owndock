package data

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/traces/biz"
)

const maximumTempoResponseBytes = 16 * 1024 * 1024

type TempoReader struct {
	endpoint string
	client   *http.Client
}

func NewTempoReader(endpoint string, timeout time.Duration) (*TempoReader, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(endpoint), "/"))
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		return nil, fmt.Errorf("invalid Tempo endpoint")
	}
	if timeout <= 0 || timeout > 30*time.Second {
		return nil, fmt.Errorf("invalid Tempo timeout")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &TempoReader{endpoint: parsed.String(), client: &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

type tempoSearchResponse struct {
	Traces []struct {
		TraceID           string      `json:"traceID"`
		RootServiceName   string      `json:"rootServiceName"`
		RootTraceName     string      `json:"rootTraceName"`
		StartTimeUnixNano json.Number `json:"startTimeUnixNano"`
		DurationMs        json.Number `json:"durationMs"`
		SpanCount         int         `json:"spanCount"`
	} `json:"traces"`
}

func (r *TempoReader) Search(ctx context.Context, organizationID string, query biz.Query) (biz.SearchResult, error) {
	requestURL, _ := url.Parse(r.endpoint + "/api/search")
	values := requestURL.Query()
	values.Set("q", traceQL(query))
	values.Set("start", strconv.FormatInt(query.From.Unix(), 10))
	values.Set("end", strconv.FormatInt(query.To.Unix(), 10))
	values.Set("limit", strconv.Itoa(query.Limit))
	if query.MinDuration > 0 {
		values.Set("minDuration", query.MinDuration.String())
	}
	if query.MaxDuration > 0 {
		values.Set("maxDuration", query.MaxDuration.String())
	}
	requestURL.RawQuery = values.Encode()

	var response tempoSearchResponse
	if err := r.getJSON(ctx, organizationID, requestURL.String(), &response); err != nil {
		return biz.SearchResult{}, err
	}
	traces := make([]biz.Summary, 0, min(len(response.Traces), query.Limit))
	for _, item := range response.Traces {
		if len(traces) == query.Limit {
			break
		}
		startNanos, startErr := strconv.ParseInt(string(item.StartTimeUnixNano), 10, 64)
		durationMS, durationErr := strconv.ParseFloat(string(item.DurationMs), 64)
		traceID := strings.ToLower(strings.TrimSpace(item.TraceID))
		if startErr != nil || durationErr != nil || durationMS < 0 {
			return biz.SearchResult{}, biz.ErrInvalidResult
		}
		traces = append(traces, biz.Summary{
			TraceID: traceID, ProjectID: query.ProjectID,
			RootServiceName: strings.TrimSpace(item.RootServiceName), RootSpanName: strings.TrimSpace(item.RootTraceName),
			StartTime: time.Unix(0, startNanos).UTC(), Duration: time.Duration(durationMS * float64(time.Millisecond)),
			SpanCount: item.SpanCount,
		})
	}
	sort.Slice(traces, func(left, right int) bool { return traces[left].StartTime.After(traces[right].StartTime) })
	if len(traces) == 0 {
		return biz.SearchResult{Status: biz.StatusNoData}, nil
	}
	return biz.SearchResult{Status: biz.StatusAvailable, Traces: traces, Truncated: len(response.Traces) >= query.Limit}, nil
}

func traceQL(query biz.Query) string {
	conditions := []string{`resource."owndock.project.id" = ` + traceQLString(query.ProjectID)}
	for _, filter := range []struct{ attribute, value string }{
		{`resource.service.name`, query.ApplicationID},
		{`resource.deployment.environment.name`, query.EnvironmentID},
		{`resource."owndock.deployment.id"`, query.DeploymentID},
	} {
		if filter.value != "" {
			conditions = append(conditions, filter.attribute+" = "+traceQLString(filter.value))
		}
	}
	return "{ " + strings.Join(conditions, " && ") + " }"
}

func traceQLString(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`
}

type tempoTraceResponse struct {
	Batches       []tempoResourceSpans `json:"batches"`
	ResourceSpans []tempoResourceSpans `json:"resourceSpans"`
}

type tempoResourceSpans struct {
	Resource struct {
		Attributes []tempoAttribute `json:"attributes"`
	} `json:"resource"`
	ScopeSpans                  []tempoScopeSpans `json:"scopeSpans"`
	InstrumentationLibrarySpans []tempoScopeSpans `json:"instrumentationLibrarySpans"`
}

type tempoScopeSpans struct {
	Spans []tempoSpan `json:"spans"`
}

type tempoSpan struct {
	TraceID           string           `json:"traceId"`
	SpanID            string           `json:"spanId"`
	ParentSpanID      string           `json:"parentSpanId"`
	Name              string           `json:"name"`
	Kind              string           `json:"kind"`
	StartTimeUnixNano json.Number      `json:"startTimeUnixNano"`
	EndTimeUnixNano   json.Number      `json:"endTimeUnixNano"`
	Attributes        []tempoAttribute `json:"attributes"`
	Status            struct {
		Code any `json:"code"`
	} `json:"status"`
}

type tempoAttribute struct {
	Key   string        `json:"key"`
	Value tempoAnyValue `json:"value"`
}

type tempoAnyValue struct {
	StringValue *string      `json:"stringValue"`
	IntValue    *json.Number `json:"intValue"`
	DoubleValue *json.Number `json:"doubleValue"`
	BoolValue   *bool        `json:"boolValue"`
}

func (r *TempoReader) Get(ctx context.Context, organizationID string, query biz.DetailQuery) (biz.Detail, error) {
	requestURL, _ := url.Parse(r.endpoint + "/api/traces/" + query.TraceID)
	values := requestURL.Query()
	values.Set("start", strconv.FormatInt(query.From.Unix(), 10))
	values.Set("end", strconv.FormatInt(query.To.Unix(), 10))
	requestURL.RawQuery = values.Encode()

	var response tempoTraceResponse
	err := r.getJSON(ctx, organizationID, requestURL.String(), &response)
	if err != nil {
		return biz.Detail{}, err
	}
	batches := response.Batches
	if len(batches) == 0 {
		batches = response.ResourceSpans
	}
	spans := make([]biz.Span, 0)
	totalSpans := 0
	for _, batch := range batches {
		resource := attributeMap(batch.Resource.Attributes)
		if resource["owndock.project.id"] != query.ProjectID {
			return biz.Detail{}, biz.ErrInvalidResult
		}
		scopes := append(append([]tempoScopeSpans(nil), batch.ScopeSpans...), batch.InstrumentationLibrarySpans...)
		for _, scope := range scopes {
			for _, input := range scope.Spans {
				totalSpans++
				span, ok := spanFromTempo(input, resource, query.TraceID)
				if !ok {
					return biz.Detail{}, biz.ErrInvalidResult
				}
				if len(spans) < biz.MaximumSpans {
					spans = append(spans, span)
				}
			}
		}
	}
	if len(spans) == 0 {
		return biz.Detail{}, biz.ErrNotFound
	}
	sort.Slice(spans, func(left, right int) bool { return spans[left].StartTime.Before(spans[right].StartTime) })
	start, end := spans[0].StartTime, spans[0].StartTime.Add(spans[0].Duration)
	root := spans[0]
	for _, span := range spans {
		if span.StartTime.Before(start) {
			start = span.StartTime
		}
		if candidate := span.StartTime.Add(span.Duration); candidate.After(end) {
			end = candidate
		}
		if span.ParentSpanID == "" {
			root = span
		}
	}
	return biz.Detail{Summary: biz.Summary{
		TraceID: query.TraceID, ProjectID: query.ProjectID, RootServiceName: root.ServiceName,
		RootSpanName: root.Name, StartTime: start, Duration: end.Sub(start), SpanCount: len(spans),
	}, Spans: spans, Truncated: totalSpans > biz.MaximumSpans}, nil
}

func spanFromTempo(input tempoSpan, resource map[string]string, expectedTraceID string) (biz.Span, bool) {
	traceID, traceOK := normalizedID(input.TraceID)
	spanID, spanOK := normalizedID(input.SpanID)
	parentID, parentOK := normalizedOptionalID(input.ParentSpanID)
	startNanos, startErr := strconv.ParseInt(string(input.StartTimeUnixNano), 10, 64)
	endNanos, endErr := strconv.ParseInt(string(input.EndTimeUnixNano), 10, 64)
	serviceName := resource["service.name"]
	if !traceOK || !spanOK || !parentOK || traceID != expectedTraceID || startErr != nil || endErr != nil ||
		endNanos < startNanos || strings.TrimSpace(input.Name) == "" || serviceName == "" {
		return biz.Span{}, false
	}
	attributes := attributeMap(input.Attributes)
	return biz.Span{
		SpanID: spanID, ParentSpanID: parentID, Name: input.Name, ServiceName: serviceName,
		Kind: normalizeEnum(input.Kind, "SPAN_KIND_"), Status: normalizeStatus(input.Status.Code),
		StartTime: time.Unix(0, startNanos).UTC(), Duration: time.Duration(endNanos - startNanos),
		ApplicationID: resource["service.name"], EnvironmentID: resource["deployment.environment.name"],
		ManagedHostID: resource["owndock.managed_host.id"], RuntimeTargetID: resource["owndock.runtime_target.id"],
		InstanceID: resource["service.instance.id"], ReleaseID: resource["owndock.release.id"],
		DeploymentID: resource["owndock.deployment.id"], Attributes: allowlistedAttributes(attributes),
	}, true
}

func normalizedID(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil && (len(decoded) == 8 || len(decoded) == 16) {
		return hex.EncodeToString(decoded), true
	}
	decoded, err := hex.DecodeString(value)
	return strings.ToLower(value), err == nil && (len(decoded) == 8 || len(decoded) == 16)
}

func normalizedOptionalID(value string) (string, bool) {
	if strings.TrimSpace(value) == "" {
		return "", true
	}
	return normalizedID(value)
}

func normalizeEnum(value, prefix string) string {
	value = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(value), prefix))
	if value == "" {
		return "unspecified"
	}
	return value
}

func normalizeStatus(value any) string {
	switch typed := value.(type) {
	case string:
		return normalizeEnum(typed, "STATUS_CODE_")
	case float64:
		return map[float64]string{1: "ok", 2: "error"}[typed]
	case json.Number:
		return map[string]string{"1": "ok", "2": "error"}[string(typed)]
	default:
		return "unset"
	}
}

func attributeMap(attributes []tempoAttribute) map[string]string {
	output := make(map[string]string, len(attributes))
	for _, attribute := range attributes {
		if value, ok := attribute.Value.string(); ok {
			output[attribute.Key] = value
		}
	}
	return output
}

func (value tempoAnyValue) string() (string, bool) {
	switch {
	case value.StringValue != nil:
		return *value.StringValue, true
	case value.IntValue != nil:
		return string(*value.IntValue), true
	case value.DoubleValue != nil:
		return string(*value.DoubleValue), true
	case value.BoolValue != nil:
		return strconv.FormatBool(*value.BoolValue), true
	default:
		return "", false
	}
}

func allowlistedAttributes(input map[string]string) map[string]string {
	allowed := map[string]struct{}{
		"http.request.method": {}, "http.method": {}, "http.route": {}, "http.response.status_code": {},
		"http.status_code": {}, "rpc.system": {}, "rpc.service": {}, "rpc.method": {}, "db.system": {},
		"server.address": {}, "server.port": {}, "network.protocol.name": {}, "error.type": {},
	}
	output := make(map[string]string)
	for key, value := range input {
		if _, ok := allowed[key]; ok && len(value) <= biz.MaximumAttributeLen {
			output[key] = value
		}
	}
	return output
}

func (r *TempoReader) getJSON(ctx context.Context, organizationID, target string, output any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	request.Header.Set("X-Scope-OrgID", organizationID)
	request.Header.Set("Accept", "application/json")
	response, err := r.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return biz.ErrNotFound
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return fmt.Errorf("Tempo query returned status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumTempoResponseBytes+1))
	if err != nil || len(body) > maximumTempoResponseBytes {
		return fmt.Errorf("Tempo response exceeds the allowed size")
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	if err := decoder.Decode(output); err != nil {
		return fmt.Errorf("invalid Tempo response: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("invalid Tempo response")
	}
	return nil
}
