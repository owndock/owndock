package data

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owndock/owndock/internal/modules/logs/biz"
	"github.com/owndock/owndock/internal/shared/logredaction"
)

const maximumLokiResponseBytes = 8 * 1024 * 1024

var responseRedactor = logredaction.New("", nil)

type LokiReader struct {
	endpoint string
	client   *http.Client
}

func NewLokiReader(endpoint string, timeout time.Duration) (*LokiReader, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(endpoint), "/"))
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		return nil, fmt.Errorf("invalid Loki endpoint")
	}
	if timeout <= 0 || timeout > 30*time.Second {
		return nil, fmt.Errorf("invalid Loki timeout")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &LokiReader{endpoint: parsed.String(), client: client}, nil
}

type lokiResponse struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string       `json:"resultType"`
		Result     []lokiStream `json:"result"`
	} `json:"data"`
}

type lokiStream struct {
	Stream map[string]string   `json:"stream"`
	Values [][]json.RawMessage `json:"values"`
}

func (r *LokiReader) Query(ctx context.Context, organizationID string, projects []string, query biz.Query) (biz.Result, error) {
	if len(projects) == 0 {
		return biz.Result{Status: biz.StatusNoData}, nil
	}
	requestURL, err := url.Parse(r.endpoint + "/loki/api/v1/query_range")
	if err != nil {
		return biz.Result{}, err
	}
	end := query.To
	if !query.Before.IsZero() {
		end = query.Before
	}
	values := requestURL.Query()
	values.Set("query", buildLogQL(projects, query))
	values.Set("start", strconv.FormatInt(query.From.UnixNano(), 10))
	values.Set("end", strconv.FormatInt(end.UnixNano(), 10))
	values.Set("direction", "backward")
	values.Set("limit", strconv.Itoa(min(query.Limit*5+1, 1000)))
	requestURL.RawQuery = values.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return biz.Result{}, err
	}
	request.Header.Set("X-Scope-OrgID", organizationID)
	request.Header.Set("Accept", "application/json")
	response, err := r.client.Do(request)
	if err != nil {
		return biz.Result{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return biz.Result{}, fmt.Errorf("Loki query returned status %d", response.StatusCode)
	}
	var decoded lokiResponse
	decoder := json.NewDecoder(io.LimitReader(response.Body, maximumLokiResponseBytes+1))
	if err := decoder.Decode(&decoded); err != nil || decoded.Status != "success" || decoded.Data.ResultType != "streams" {
		return biz.Result{}, fmt.Errorf("invalid Loki response")
	}
	events := make([]biz.Event, 0, query.Limit+1)
	for _, stream := range decoded.Data.Result {
		for _, raw := range stream.Values {
			event, ok := eventFromLoki(organizationID, stream.Stream, raw)
			if ok && slices.Contains(projects, event.ProjectID) {
				events = append(events, event)
			}
		}
	}
	sort.Slice(events, func(left, right int) bool {
		if events[left].Timestamp.Equal(events[right].Timestamp) {
			return events[left].ID > events[right].ID
		}
		return events[left].Timestamp.After(events[right].Timestamp)
	})
	if query.BeforeEventID != "" {
		events = slices.DeleteFunc(events, func(event biz.Event) bool {
			return event.Timestamp.Equal(query.Before) && event.ID >= query.BeforeEventID
		})
	}
	truncated := len(events) > query.Limit
	if truncated {
		events = events[:query.Limit]
	}
	if len(events) == 0 {
		return biz.Result{Status: biz.StatusNoData}, nil
	}
	return biz.Result{Status: biz.StatusAvailable, Events: events, Truncated: truncated}, nil
}

func buildLogQL(projects []string, query biz.Query) string {
	escaped := make([]string, 0, len(projects))
	for _, project := range projects {
		escaped = append(escaped, regexp.QuoteMeta(project))
	}
	selector := `{owndock_project_id=~` + strconv.Quote(`^(?:`+strings.Join(escaped, "|")+`)$`) + `}`
	filters := []struct{ key, value string }{
		{"service_name", query.ApplicationID}, {"deployment_environment_name", query.EnvironmentID},
		{"owndock_managed_host_id", query.ManagedHostID}, {"owndock_runtime_target_id", query.RuntimeTargetID},
		{"service_instance_id", query.InstanceID}, {"owndock_deployment_id", query.DeploymentID},
		{"trace_id", query.TraceID}, {"severity_text", query.Level},
	}
	for _, filter := range filters {
		if filter.value != "" {
			selector += ` | ` + filter.key + `=` + strconv.Quote(filter.value)
		}
	}
	if query.Text != "" {
		selector += ` |= ` + strconv.Quote(query.Text)
	}
	return selector
}

func eventFromLoki(organizationID string, labels map[string]string, raw []json.RawMessage) (biz.Event, bool) {
	if len(raw) < 2 {
		return biz.Event{}, false
	}
	var timestampValue, message string
	if json.Unmarshal(raw[0], &timestampValue) != nil || json.Unmarshal(raw[1], &message) != nil || len(message) > biz.MaximumMessageBytes {
		return biz.Event{}, false
	}
	nanoseconds, err := strconv.ParseInt(timestampValue, 10, 64)
	if err != nil {
		return biz.Event{}, false
	}
	fields := make(map[string]string)
	if len(raw) >= 3 {
		_ = json.Unmarshal(raw[2], &fields)
	}
	value := func(key string) string {
		if item := labels[key]; item != "" {
			return item
		}
		return fields[key]
	}
	timestamp := time.Unix(0, nanoseconds).UTC()
	identity := strings.Join([]string{organizationID, timestampValue, value("owndock_project_id"),
		value("service_name"), value("service_instance_id"), message}, "\x00")
	digest := sha256.Sum256([]byte(identity))
	return biz.Event{
		ID: hex.EncodeToString(digest[:]), Timestamp: timestamp, Message: responseRedactor.Redact(message),
		Level: value("severity_text"), Stream: value("stream_name"),
		ProjectID: value("owndock_project_id"), ApplicationID: value("service_name"),
		EnvironmentID: value("deployment_environment_name"), ManagedHostID: value("owndock_managed_host_id"),
		RuntimeTargetID: value("owndock_runtime_target_id"), InstanceID: value("service_instance_id"),
		ReleaseID: value("owndock_release_id"), DeploymentID: value("owndock_deployment_id"),
		TraceID: value("trace_id"), SpanID: value("span_id"), Fields: allowlistedFields(fields),
	}, true
}

func allowlistedFields(input map[string]string) map[string]string {
	allowed := map[string]struct{}{
		"http_method": {}, "http_route": {}, "http_status_code": {}, "error_type": {},
		"exception_type": {}, "event_name": {}, "logger_name": {}, "thread_name": {},
	}
	output := make(map[string]string)
	for key, value := range input {
		if _, ok := allowed[key]; ok && len(value) <= 1024 {
			output[key] = responseRedactor.Redact(value)
		}
	}
	return output
}
