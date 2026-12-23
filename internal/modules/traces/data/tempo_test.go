package data

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/traces/biz"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func TestTempoSearchConstructsTenantScopedTraceQL(t *testing.T) {
	var captured *http.Request
	reader := &TempoReader{endpoint: "http://tempo:3200", client: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		captured = request
		return jsonResponse(`{"traces":[{"traceID":"0123456789abcdef0123456789abcdef","rootServiceName":"api","rootTraceName":"GET /orders","startTimeUnixNano":"1790927940000000000","durationMs":12.5,"spanCount":3}]}`), nil
	})}}
	from := time.Date(2026, 10, 2, 7, 0, 0, 0, time.UTC)
	result, err := reader.Search(t.Context(), "org-a", biz.Query{From: from, To: from.Add(time.Hour), Limit: 20, ProjectID: `project-"a`, ApplicationID: "api"})
	if err != nil {
		t.Fatal(err)
	}
	if captured.Header.Get("X-Scope-OrgID") != "org-a" {
		t.Fatalf("tenant header = %q", captured.Header.Get("X-Scope-OrgID"))
	}
	query := captured.URL.Query().Get("q")
	if !strings.Contains(query, `resource."owndock.project.id" = "project-\"a"`) || !strings.Contains(query, `resource.service.name = "api"`) {
		t.Fatalf("TraceQL = %q", query)
	}
	if result.Status != biz.StatusAvailable || len(result.Traces) != 1 {
		t.Fatalf("result = %+v", result)
	}
}

func TestTempoGetRejectsCrossProjectTrace(t *testing.T) {
	reader := &TempoReader{endpoint: "http://tempo:3200", client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(`{"batches":[{"resource":{"attributes":[{"key":"owndock.project.id","value":{"stringValue":"project-b"}},{"key":"service.name","value":{"stringValue":"api"}}]},"scopeSpans":[{"spans":[]}]}]}`), nil
	})}}
	_, err := reader.Get(t.Context(), "org-a", biz.DetailQuery{ProjectID: "project-a", TraceID: "0123456789abcdef0123456789abcdef", From: time.Now().Add(-time.Hour), To: time.Now()})
	if err != biz.ErrInvalidResult {
		t.Fatalf("Get error = %v, want invalid result", err)
	}
}

func TestTempoGetNormalizesAndBoundsSpanEvidence(t *testing.T) {
	reader := &TempoReader{endpoint: "http://tempo:3200", client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(`{"batches":[{"resource":{"attributes":[{"key":"owndock.project.id","value":{"stringValue":"project-a"}},{"key":"service.name","value":{"stringValue":"api"}},{"key":"deployment.environment.name","value":{"stringValue":"production"}}]},"scopeSpans":[{"spans":[{"traceId":"ASNFZ4mrze8BI0VniavN7w==","spanId":"ASNFZ4mrze8=","name":"GET /orders","kind":"SPAN_KIND_SERVER","startTimeUnixNano":"1790927940000000000","endTimeUnixNano":"1790927940012500000","attributes":[{"key":"http.route","value":{"stringValue":"/orders"}},{"key":"secret.token","value":{"stringValue":"must-not-leak"}}],"status":{"code":"STATUS_CODE_OK"}}]}]}]}`), nil
	})}}
	detail, err := reader.Get(t.Context(), "org-a", biz.DetailQuery{ProjectID: "project-a", TraceID: "0123456789abcdef0123456789abcdef", From: time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.Spans) != 1 || detail.Spans[0].SpanID != "0123456789abcdef" || detail.Spans[0].Attributes["http.route"] != "/orders" {
		t.Fatalf("detail = %+v", detail)
	}
	if _, leaked := detail.Spans[0].Attributes["secret.token"]; leaked {
		t.Fatal("unapproved attribute leaked")
	}
}

func jsonResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
