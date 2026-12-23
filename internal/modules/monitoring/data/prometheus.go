package data

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/owndock/owndock/internal/modules/monitoring/biz"
)

const maximumPrometheusResponseBytes = 16 * 1024 * 1024

type PrometheusReader struct {
	endpoint     string
	client       *http.Client
	timeout      time.Duration
	routes       RouteResolver
	applications ApplicationResolver
}

type ingressSummaryAccumulator struct {
	projectID       string
	applicationID   string
	applicationName string
	requestCount    float64
	errorCount      float64
	ingressBytes    float64
	egressBytes     float64
	buckets         map[float64]float64
}

func (r *PrometheusReader) WithRouteResolver(routes RouteResolver) *PrometheusReader {
	if r != nil {
		r.routes = routes
		r.applications = nil
		if applications, ok := routes.(ApplicationResolver); ok {
			r.applications = applications
		}
	}
	return r
}

func (r *PrometheusReader) WithApplicationResolver(applications ApplicationResolver) *PrometheusReader {
	if r != nil {
		r.applications = applications
	}
	return r
}

func NewPrometheusReader(endpoint string, timeout time.Duration) (*PrometheusReader, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(endpoint), "/"))
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		timeout < time.Second || timeout > 30*time.Second {
		return nil, errors.New("invalid Prometheus endpoint")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &PrometheusReader{
		endpoint: parsed.String() + "/api/v1/query_range",
		client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		timeout: timeout,
	}, nil
}

type metricQuery struct {
	name       string
	unit       string
	expression func(string, time.Duration) string
}

var resourceMetricQueries = []metricQuery{
	{name: "cpu_usage", unit: "percent", expression: func(selector string, _ time.Duration) string {
		return "avg by (" + identityLabels + ") (container_cpu_utilization" + selector + ") * 100"
	}},
	{name: "memory_usage", unit: "bytes", expression: func(selector string, _ time.Duration) string {
		return "max by (" + identityLabels + ") (container_memory_usage_total" + selector + ")"
	}},
	{name: "network_receive_bytes", unit: "bytes_per_second", expression: func(selector string, window time.Duration) string {
		return "sum by (" + identityLabels + ") (rate(container_network_io_usage_rx_bytes" + selector + "[" + promDuration(window) + "]))"
	}},
	{name: "network_transmit_bytes", unit: "bytes_per_second", expression: func(selector string, window time.Duration) string {
		return "sum by (" + identityLabels + ") (rate(container_network_io_usage_tx_bytes" + selector + "[" + promDuration(window) + "]))"
	}},
	{name: "disk_read_bytes", unit: "bytes_per_second", expression: func(selector string, window time.Duration) string {
		return "sum by (" + identityLabels + ") (rate(container_blockio_io_service_bytes_recursive" + addMatcher(selector, `operation=~"(?i)read"`) + "[" + promDuration(window) + "]))"
	}},
	{name: "disk_write_bytes", unit: "bytes_per_second", expression: func(selector string, window time.Duration) string {
		return "sum by (" + identityLabels + ") (rate(container_blockio_io_service_bytes_recursive" + addMatcher(selector, `operation=~"(?i)write"`) + "[" + promDuration(window) + "]))"
	}},
}

var ingressMetricQueries = []metricQuery{
	{name: "request_rate", unit: "requests_per_second", expression: func(selector string, window time.Duration) string {
		return "sum by (owndock_managed_host_id,host) (rate(caddy_http_request_duration_seconds_count" + selector + "[" + promDuration(window) + "]))"
	}},
	{name: "error_rate", unit: "ratio", expression: func(selector string, window time.Duration) string {
		all := "sum by (owndock_managed_host_id,host) (rate(caddy_http_request_duration_seconds_count" + selector + "[" + promDuration(window) + "]))"
		errors := "sum by (owndock_managed_host_id,host) (rate(caddy_http_request_duration_seconds_count" + addMatcher(selector, `code=~"5.."`) + "[" + promDuration(window) + "]))"
		return "(" + errors + " or 0 * " + all + ") / " + all
	}},
	{name: "latency_p95", unit: "milliseconds", expression: func(selector string, window time.Duration) string {
		return "histogram_quantile(0.95, sum by (le,owndock_managed_host_id,host) (rate(caddy_http_request_duration_seconds_bucket" + selector + "[" + promDuration(window) + "]))) * 1000"
	}},
	{name: "latency_p50", unit: "milliseconds", expression: func(selector string, window time.Duration) string {
		return "histogram_quantile(0.50, sum by (le,owndock_managed_host_id,host) (rate(caddy_http_request_duration_seconds_bucket" + selector + "[" + promDuration(window) + "]))) * 1000"
	}},
	{name: "latency_p99", unit: "milliseconds", expression: func(selector string, window time.Duration) string {
		return "histogram_quantile(0.99, sum by (le,owndock_managed_host_id,host) (rate(caddy_http_request_duration_seconds_bucket" + selector + "[" + promDuration(window) + "]))) * 1000"
	}},
	{name: "ingress_bytes", unit: "bytes_per_second", expression: func(selector string, window time.Duration) string {
		return "sum by (owndock_managed_host_id,host) (rate(caddy_http_request_size_bytes_sum" + selector + "[" + promDuration(window) + "]))"
	}},
	{name: "egress_bytes", unit: "bytes_per_second", expression: func(selector string, window time.Duration) string {
		return "sum by (owndock_managed_host_id,host) (rate(caddy_http_response_size_bytes_sum" + selector + "[" + promDuration(window) + "]))"
	}},
}

var applicationMetricQueries = []metricQuery{
	{name: "request_rate", unit: "requests_per_second", expression: func(selector string, window time.Duration) string {
		return "sum by (" + identityLabels + ") (rate(http_server_request_duration_count" + selector + "[" + promDuration(window) + "]))"
	}},
	{name: "error_rate", unit: "ratio", expression: func(selector string, window time.Duration) string {
		all := "sum by (" + identityLabels + ") (rate(http_server_request_duration_count" + selector + "[" + promDuration(window) + "]))"
		errors := "sum by (" + identityLabels + ") (rate(http_server_request_duration_count" + addMatcher(selector, `http_response_status_code=~"5.."`) + "[" + promDuration(window) + "]))"
		return "(" + errors + " or 0 * " + all + ") / " + all
	}},
	{name: "latency_p95", unit: "milliseconds", expression: func(selector string, window time.Duration) string {
		return "histogram_quantile(0.95, sum by (le," + identityLabels + ") (rate(http_server_request_duration_bucket" + selector + "[" + promDuration(window) + "]))) * 1000"
	}},
	{name: "latency_p50", unit: "milliseconds", expression: func(selector string, window time.Duration) string {
		return "histogram_quantile(0.50, sum by (le," + identityLabels + ") (rate(http_server_request_duration_bucket" + selector + "[" + promDuration(window) + "]))) * 1000"
	}},
	{name: "latency_p99", unit: "milliseconds", expression: func(selector string, window time.Duration) string {
		return "histogram_quantile(0.99, sum by (le," + identityLabels + ") (rate(http_server_request_duration_bucket" + selector + "[" + promDuration(window) + "]))) * 1000"
	}},
}

const identityLabels = "owndock_organization_id,owndock_project_id,service_name,deployment_environment_name,owndock_release_id,owndock_runtime_target_id,owndock_managed_host_id,service_instance_id"

func (r *PrometheusReader) Query(ctx context.Context, organizationID string, projectIDs []string, query biz.Query) (biz.Result, error) {
	if r == nil || organizationID == "" || len(projectIDs) == 0 {
		return biz.Result{Status: biz.StatusNoData}, nil
	}
	// Prometheus floors timestamps to milliseconds. Keep range samples
	// inside the requested interval without shifting summary evaluations.
	seriesQuery := query
	seriesQuery.From = query.From.Add(time.Millisecond - 1).Truncate(time.Millisecond)
	seriesQuery.To = query.To.Truncate(time.Millisecond)
	if seriesQuery.From.After(seriesQuery.To) {
		return biz.Result{Status: biz.StatusNoData}, nil
	}
	selector := prometheusSelector(organizationID, projectIDs, query)
	window := query.Step * 4
	if window < time.Minute {
		window = time.Minute
	}
	if window > time.Hour {
		window = time.Hour
	}
	queryContext, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	type result struct {
		index  int
		series []promSeries
		err    error
	}
	metricQueries := make([]metricQuery, 0, len(resourceMetricQueries)+len(applicationMetricQueries))
	metricQueries = append(metricQueries, resourceMetricQueries...)
	metricQueries = append(metricQueries, applicationMetricQueries...)
	results := make(chan result, len(metricQueries))
	var wait sync.WaitGroup
	for index, definition := range metricQueries {
		wait.Add(1)
		go func(index int, definition metricQuery) {
			defer wait.Done()
			series, err := r.queryRange(queryContext, definition.expression(selector, window), seriesQuery)
			results <- result{index: index, series: series, err: err}
		}(index, definition)
	}
	wait.Wait()
	close(results)

	ordered := make([][]promSeries, len(metricQueries))
	for item := range results {
		if item.err != nil {
			return biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
		}
		ordered[item.index] = item.series
	}
	output := make([]biz.Series, 0)
	truncated := false
	for index, seriesSet := range ordered {
		definition := metricQueries[index]
		for _, item := range seriesSet {
			series, ok := metricSeries(item, definition, organizationID, projectIDs)
			if !ok {
				continue
			}
			if len(output) == biz.MaximumSeries {
				truncated = true
				break
			}
			output = append(output, series)
		}
	}
	var (
		routes          []RouteMetricIdentity
		routesTruncated bool
		summary         *biz.Summary
		services        []biz.ServiceSummary
	)
	if r.routes != nil {
		var routeErr error
		routes, routesTruncated, routeErr = r.routes.ResolveMonitoringRoutes(queryContext, organizationID, projectIDs)
		if routeErr != nil {
			return biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
		}
		routes = filterMetricRoutes(routes, query)
		ingressSeries, ingressTruncated, ingressErr := r.queryIngressMetrics(queryContext, organizationID, routes, seriesQuery, window, biz.MaximumSeries-len(output))
		if ingressErr != nil {
			return biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
		}
		output = append(output, ingressSeries...)
		truncated = truncated || routesTruncated || ingressTruncated
		if !routesTruncated {
			summary, services, ingressErr = r.queryIngressSummary(queryContext, organizationID, routes, query)
			if ingressErr != nil {
				return biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
			}
		}
	}
	if r.applications != nil && !routesTruncated {
		applications, applicationsTruncated, applicationErr := r.applications.ResolveMonitoringApplications(queryContext, organizationID, projectIDs)
		if applicationErr != nil {
			return biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
		}
		truncated = truncated || applicationsTruncated
		if !applicationsTruncated {
			applications = filterMetricApplications(applications, routes, query)
			applicationSummary, applicationServices, applicationErr := r.queryApplicationSummary(queryContext, organizationID, projectIDs, applications, query)
			if applicationErr != nil {
				return biz.Result{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
			}
			if summary == nil {
				summary = applicationSummary
			}
			services = append(services, applicationServices...)
		}
	}
	if len(output) == 0 && summary == nil {
		return biz.Result{Status: biz.StatusNoData}, nil
	}
	sort.Slice(output, func(i, j int) bool {
		left, right := output[i], output[j]
		return left.Metric+left.ProjectID+left.ApplicationID+left.InstanceID < right.Metric+right.ProjectID+right.ApplicationID+right.InstanceID
	})
	sort.Slice(services, func(i, j int) bool {
		return services[i].ProjectID+services[i].ApplicationID < services[j].ProjectID+services[j].ApplicationID
	})
	if len(services) > biz.MaximumSeries {
		services = services[:biz.MaximumSeries]
		truncated = true
	}
	return biz.Result{Status: biz.StatusAvailable, Summary: summary, Services: services, Series: output, Truncated: truncated}, nil
}

func (r *PrometheusReader) queryIngressSummary(ctx context.Context, organizationID string, routes []RouteMetricIdentity, query biz.Query) (*biz.Summary, []biz.ServiceSummary, error) {
	if len(routes) == 0 {
		return nil, []biz.ServiceSummary{}, nil
	}
	duration := query.To.Sub(query.From)
	if duration <= 0 {
		return nil, nil, errors.New("invalid ingress summary window")
	}
	selector := ingressPrometheusSelector(organizationID, routes)
	window := promDuration(duration)
	expressions := []string{
		"sum by (owndock_managed_host_id,host) (increase(caddy_http_request_duration_seconds_count" + selector + "[" + window + "]))",
		"sum by (owndock_managed_host_id,host) (increase(caddy_http_request_duration_seconds_count" + addMatcher(selector, `code=~"5.."`) + "[" + window + "]))",
		"sum by (owndock_managed_host_id,host) (increase(caddy_http_request_size_bytes_sum" + selector + "[" + window + "]))",
		"sum by (owndock_managed_host_id,host) (increase(caddy_http_response_size_bytes_sum" + selector + "[" + window + "]))",
		"sum by (le,owndock_managed_host_id,host) (increase(caddy_http_request_duration_seconds_bucket" + selector + "[" + window + "]))",
	}
	evaluationStep := query.Step
	if evaluationStep <= 0 || evaluationStep > duration {
		evaluationStep = duration
	}
	evaluationQuery := query
	evaluationQuery.From = query.To.Add(-evaluationStep)
	type summaryResult struct {
		index  int
		series []promSeries
		err    error
	}
	results := make(chan summaryResult, len(expressions))
	var wait sync.WaitGroup
	for index, expression := range expressions {
		wait.Add(1)
		go func(index int, expression string) {
			defer wait.Done()
			series, err := r.queryRange(ctx, expression, evaluationQuery)
			results <- summaryResult{index: index, series: series, err: err}
		}(index, expression)
	}
	wait.Wait()
	close(results)
	ordered := make([][]promSeries, len(expressions))
	for result := range results {
		if result.err != nil {
			return nil, nil, result.err
		}
		ordered[result.index] = result.series
	}
	identities := make(map[string]RouteMetricIdentity, len(routes))
	applications := make(map[string]*ingressSummaryAccumulator)
	total := &ingressSummaryAccumulator{buckets: map[float64]float64{}}
	for _, route := range routes {
		identities[route.ManagedHostID+"\x00"+route.Hostname] = route
		key := route.ProjectID + "\x00" + route.ApplicationID
		if _, ok := applications[key]; !ok {
			name := route.ApplicationName
			if name == "" {
				name = route.ApplicationID
			}
			applications[key] = &ingressSummaryAccumulator{projectID: route.ProjectID, applicationID: route.ApplicationID, applicationName: name, buckets: map[float64]float64{}}
		}
	}
	for index, set := range ordered {
		for _, item := range set {
			route, ok := identities[item.Metric["owndock_managed_host_id"]+"\x00"+item.Metric["host"]]
			if !ok {
				continue
			}
			points, valid := prometheusPoints(item)
			if !valid || points[len(points)-1].Value < 0 {
				return nil, nil, errors.New("invalid ingress summary result")
			}
			value := points[len(points)-1].Value
			application := applications[route.ProjectID+"\x00"+route.ApplicationID]
			switch index {
			case 0:
				total.requestCount += value
				application.requestCount += value
			case 1:
				total.errorCount += value
				application.errorCount += value
			case 2:
				total.ingressBytes += value
				application.ingressBytes += value
			case 3:
				total.egressBytes += value
				application.egressBytes += value
			case 4:
				boundary, parseErr := strconv.ParseFloat(item.Metric["le"], 64)
				if parseErr != nil {
					return nil, nil, errors.New("invalid ingress histogram boundary")
				}
				total.buckets[boundary] += value
				application.buckets[boundary] += value
			}
		}
	}
	summary, ok := summaryFromAccumulator(total)
	if !ok {
		return nil, nil, errors.New("invalid ingress summary")
	}
	if summary == nil {
		return nil, []biz.ServiceSummary{}, nil
	}
	services := make([]biz.ServiceSummary, 0, len(applications))
	for _, application := range applications {
		item, valid := summaryFromAccumulator(application)
		if !valid {
			return nil, nil, errors.New("invalid ingress service summary")
		}
		if item == nil {
			continue
		}
		services = append(services, biz.ServiceSummary{
			ProjectID: application.projectID, ApplicationID: application.applicationID, ApplicationName: application.applicationName,
			RequestCount: item.RequestCount, ErrorCount: item.ErrorCount, ErrorRate: item.ErrorRate,
			P95LatencyMS: item.P95LatencyMS, IngressBytes: item.IngressBytes, EgressBytes: item.EgressBytes,
		})
	}
	sort.Slice(services, func(i, j int) bool {
		return services[i].ProjectID+services[i].ApplicationID < services[j].ProjectID+services[j].ApplicationID
	})
	return summary, services, nil
}

func (r *PrometheusReader) queryApplicationSummary(
	ctx context.Context,
	organizationID string,
	projectIDs []string,
	applications []ApplicationMetricIdentity,
	query biz.Query,
) (*biz.Summary, []biz.ServiceSummary, error) {
	if len(applications) == 0 {
		return nil, []biz.ServiceSummary{}, nil
	}
	duration := query.To.Sub(query.From)
	if duration <= 0 {
		return nil, nil, errors.New("invalid application summary window")
	}
	selector := prometheusSelector(organizationID, projectIDs, query)
	window := promDuration(duration)
	group := "owndock_project_id,service_name"
	expressions := []string{
		"sum by (" + group + ") (increase(http_server_request_duration_count" + selector + "[" + window + "]))",
		"sum by (" + group + ") (increase(http_server_request_duration_count" + addMatcher(selector, `http_response_status_code=~"5.."`) + "[" + window + "]))",
		"sum by (le," + group + ") (increase(http_server_request_duration_bucket" + selector + "[" + window + "]))",
	}
	evaluationStep := query.Step
	if evaluationStep <= 0 || evaluationStep > duration {
		evaluationStep = duration
	}
	evaluationQuery := query
	evaluationQuery.From = query.To.Add(-evaluationStep)
	type summaryResult struct {
		index  int
		series []promSeries
		err    error
	}
	results := make(chan summaryResult, len(expressions))
	var wait sync.WaitGroup
	for index, expression := range expressions {
		wait.Add(1)
		go func(index int, expression string) {
			defer wait.Done()
			series, err := r.queryRange(ctx, expression, evaluationQuery)
			results <- summaryResult{index: index, series: series, err: err}
		}(index, expression)
	}
	wait.Wait()
	close(results)
	ordered := make([][]promSeries, len(expressions))
	for result := range results {
		if result.err != nil {
			return nil, nil, result.err
		}
		ordered[result.index] = result.series
	}
	allowed := make(map[string]*ingressSummaryAccumulator, len(applications))
	for _, application := range applications {
		key := application.ProjectID + "\x00" + application.ApplicationID
		allowed[key] = &ingressSummaryAccumulator{
			projectID: application.ProjectID, applicationID: application.ApplicationID,
			applicationName: application.ApplicationName, buckets: map[float64]float64{},
		}
	}
	total := &ingressSummaryAccumulator{buckets: map[float64]float64{}}
	for index, set := range ordered {
		for _, item := range set {
			application := allowed[item.Metric["owndock_project_id"]+"\x00"+item.Metric["service_name"]]
			if application == nil {
				continue
			}
			points, valid := prometheusPoints(item)
			if !valid || points[len(points)-1].Value < 0 {
				return nil, nil, errors.New("invalid application summary result")
			}
			value := points[len(points)-1].Value
			switch index {
			case 0:
				total.requestCount += value
				application.requestCount += value
			case 1:
				total.errorCount += value
				application.errorCount += value
			case 2:
				boundary, parseErr := strconv.ParseFloat(item.Metric["le"], 64)
				if parseErr != nil {
					return nil, nil, errors.New("invalid application histogram boundary")
				}
				total.buckets[boundary] += value
				application.buckets[boundary] += value
			}
		}
	}
	summary, ok := summaryFromAccumulator(total)
	if !ok {
		return nil, nil, errors.New("invalid application summary")
	}
	if summary == nil {
		return nil, []biz.ServiceSummary{}, nil
	}
	services := make([]biz.ServiceSummary, 0, len(allowed))
	for _, application := range allowed {
		item, valid := summaryFromAccumulator(application)
		if !valid {
			return nil, nil, errors.New("invalid application service summary")
		}
		if item == nil {
			continue
		}
		services = append(services, biz.ServiceSummary{
			ProjectID: application.projectID, ApplicationID: application.applicationID,
			ApplicationName: application.applicationName, RequestCount: item.RequestCount,
			ErrorCount: item.ErrorCount, ErrorRate: item.ErrorRate, P95LatencyMS: item.P95LatencyMS,
		})
	}
	return summary, services, nil
}

func summaryFromAccumulator(value *ingressSummaryAccumulator) (*biz.Summary, bool) {
	tolerance := math.Max(0.001, value.requestCount*0.000001)
	histogramCount, hasHistogramCount := value.buckets[math.Inf(1)]
	if value.errorCount > value.requestCount+tolerance ||
		(value.requestCount > 0 && (!hasHistogramCount || math.Abs(histogramCount-value.requestCount) > tolerance)) {
		return nil, false
	}
	requests, requestsOK := roundedNonNegative(value.requestCount)
	errorsCount, errorsOK := roundedNonNegative(value.errorCount)
	ingressBytes, ingressOK := roundedNonNegative(value.ingressBytes)
	egressBytes, egressOK := roundedNonNegative(value.egressBytes)
	if !requestsOK || !errorsOK || !ingressOK || !egressOK || errorsCount > requests {
		return nil, false
	}
	if requests == 0 {
		return nil, errorsCount == 0
	}
	p50, p50OK := histogramQuantile(0.50, value.buckets)
	p95, p95OK := histogramQuantile(0.95, value.buckets)
	p99, p99OK := histogramQuantile(0.99, value.buckets)
	if !p50OK || !p95OK || !p99OK {
		return nil, false
	}
	return &biz.Summary{
		RequestCount: requests, ErrorCount: errorsCount, ErrorRate: float64(errorsCount) / float64(requests),
		P50LatencyMS: p50, P95LatencyMS: p95, P99LatencyMS: p99,
		IngressBytes: ingressBytes, EgressBytes: egressBytes,
	}, true
}

func roundedNonNegative(value float64) (uint64, bool) {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > float64(^uint64(0)) {
		return 0, false
	}
	return uint64(math.Round(value)), true
}

func histogramQuantile(quantile float64, buckets map[float64]float64) (float64, bool) {
	if quantile <= 0 || quantile >= 1 || len(buckets) < 2 {
		return 0, false
	}
	bounds := make([]float64, 0, len(buckets))
	for boundary := range buckets {
		if math.IsNaN(boundary) {
			return 0, false
		}
		bounds = append(bounds, boundary)
	}
	sort.Float64s(bounds)
	if !math.IsInf(bounds[len(bounds)-1], 1) {
		return 0, false
	}
	total := buckets[bounds[len(bounds)-1]]
	if total <= 0 || math.IsNaN(total) || math.IsInf(total, 0) {
		return 0, false
	}
	rank := quantile * total
	previousBoundary, previousCount := 0.0, 0.0
	for _, boundary := range bounds {
		count := buckets[boundary]
		if math.IsNaN(count) || math.IsInf(count, 0) || count < previousCount {
			return 0, false
		}
		if count >= rank {
			if math.IsInf(boundary, 1) {
				if previousBoundary == 0 {
					return 0, false
				}
				return previousBoundary * 1000, true
			}
			if count == previousCount {
				return boundary * 1000, true
			}
			fraction := (rank - previousCount) / (count - previousCount)
			return (previousBoundary + (boundary-previousBoundary)*fraction) * 1000, true
		}
		previousBoundary, previousCount = boundary, count
	}
	return 0, false
}

// QueryAvailability reads exact counter increases over the requested SLO
// window. The ordinary Query method returns sampled chart series; integrating
// those samples would make the error budget dependent on the display step and
// could miss traffic between points.
func (r *PrometheusReader) QueryAvailability(ctx context.Context, organizationID string, projectIDs []string, query biz.Query) (biz.AvailabilityResult, error) {
	if r == nil || organizationID == "" || len(projectIDs) == 0 {
		return biz.AvailabilityResult{Status: biz.StatusNoData}, nil
	}
	if r.routes == nil {
		return biz.AvailabilityResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	queryContext, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	routes, truncated, err := r.routes.ResolveMonitoringRoutes(queryContext, organizationID, projectIDs)
	if err != nil || truncated {
		return biz.AvailabilityResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	routes = filterMetricRoutes(routes, query)
	if len(routes) == 0 {
		return r.queryApplicationAvailability(queryContext, organizationID, projectIDs, query)
	}
	duration := query.To.Sub(query.From)
	if duration <= 0 {
		return biz.AvailabilityResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	selector := ingressPrometheusSelector(organizationID, routes)
	window := promDuration(duration)
	expressions := []string{
		"sum by (owndock_managed_host_id,host) (increase(caddy_http_request_duration_seconds_count" + selector + "[" + window + "]))",
		"sum by (owndock_managed_host_id,host) (increase(caddy_http_request_duration_seconds_count" + addMatcher(selector, `code=~"5.."`) + "[" + window + "]))",
	}
	evaluationStep := query.Step
	if evaluationStep <= 0 || evaluationStep > duration {
		evaluationStep = duration
	}
	evaluationQuery := query
	evaluationQuery.From = query.To.Add(-evaluationStep)
	type countResult struct {
		index  int
		series []promSeries
		err    error
	}
	results := make(chan countResult, len(expressions))
	var wait sync.WaitGroup
	for index, expression := range expressions {
		wait.Add(1)
		go func(index int, expression string) {
			defer wait.Done()
			series, queryErr := r.queryRange(queryContext, expression, evaluationQuery)
			results <- countResult{index: index, series: series, err: queryErr}
		}(index, expression)
	}
	wait.Wait()
	close(results)
	ordered := make([][]promSeries, len(expressions))
	for result := range results {
		if result.err != nil {
			return biz.AvailabilityResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
		}
		ordered[result.index] = result.series
	}
	allowed := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		allowed[route.ManagedHostID+"\x00"+route.Hostname] = struct{}{}
	}
	requests, requestsOK := sumExactCounterIncreases(ordered[0], allowed)
	errorsCount, errorsOK := sumExactCounterIncreases(ordered[1], allowed)
	if !requestsOK || !errorsOK || errorsCount > requests {
		return biz.AvailabilityResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	if requests == 0 {
		return biz.AvailabilityResult{Status: biz.StatusNoData}, nil
	}
	return biz.AvailabilityResult{Status: biz.StatusAvailable, RequestCount: requests, ErrorCount: errorsCount}, nil
}

func (r *PrometheusReader) queryApplicationAvailability(ctx context.Context, organizationID string, projectIDs []string, query biz.Query) (biz.AvailabilityResult, error) {
	duration := query.To.Sub(query.From)
	if duration <= 0 {
		return biz.AvailabilityResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	selector := prometheusSelector(organizationID, projectIDs, query)
	window := promDuration(duration)
	expressions := []string{
		"sum(increase(http_server_request_duration_count" + selector + "[" + window + "]))",
		"sum(increase(http_server_request_duration_count" + addMatcher(selector, `http_response_status_code=~"5.."`) + "[" + window + "]))",
	}
	ordered, err := r.queryExactApplicationCounts(ctx, expressions, query, duration)
	if err != nil {
		return biz.AvailabilityResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	requests, requestsOK := sumAllExactCounterIncreases(ordered[0])
	errorsCount, errorsOK := sumAllExactCounterIncreases(ordered[1])
	if !requestsOK || !errorsOK || errorsCount > requests {
		return biz.AvailabilityResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	if requests == 0 {
		return biz.AvailabilityResult{Status: biz.StatusNoData}, nil
	}
	return biz.AvailabilityResult{Status: biz.StatusAvailable, RequestCount: requests, ErrorCount: errorsCount}, nil
}

// QueryLatency counts requests outside a fixed exported histogram boundary.
// Supporting only exact bucket boundaries avoids estimating an SLO from a
// percentile or assuming a distribution inside one bucket.
func (r *PrometheusReader) QueryLatency(ctx context.Context, organizationID string, projectIDs []string, query biz.Query, thresholdMS uint64) (biz.LatencyResult, error) {
	boundary, ok := latencyHistogramBoundary(thresholdMS)
	if r == nil || organizationID == "" || len(projectIDs) == 0 || !ok {
		return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	if r.routes == nil {
		return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	queryContext, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	routes, truncated, err := r.routes.ResolveMonitoringRoutes(queryContext, organizationID, projectIDs)
	if err != nil || truncated {
		return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	routes = filterMetricRoutes(routes, query)
	if len(routes) == 0 {
		return r.queryApplicationLatency(queryContext, organizationID, projectIDs, query, boundary)
	}
	duration := query.To.Sub(query.From)
	if duration <= 0 {
		return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	selector := ingressPrometheusSelector(organizationID, routes)
	window := promDuration(duration)
	expressions := []string{
		"sum by (owndock_managed_host_id,host) (increase(caddy_http_request_duration_seconds_count" + selector + "[" + window + "]))",
		"sum by (owndock_managed_host_id,host) (increase(caddy_http_request_duration_seconds_bucket" + addMatcher(selector, "le="+strconv.Quote(boundary)) + "[" + window + "]))",
	}
	evaluationStep := query.Step
	if evaluationStep <= 0 || evaluationStep > duration {
		evaluationStep = duration
	}
	evaluationQuery := query
	evaluationQuery.From = query.To.Add(-evaluationStep)
	type countResult struct {
		index  int
		series []promSeries
		err    error
	}
	results := make(chan countResult, len(expressions))
	var wait sync.WaitGroup
	for index, expression := range expressions {
		wait.Add(1)
		go func(index int, expression string) {
			defer wait.Done()
			series, queryErr := r.queryRange(queryContext, expression, evaluationQuery)
			results <- countResult{index: index, series: series, err: queryErr}
		}(index, expression)
	}
	wait.Wait()
	close(results)
	ordered := make([][]promSeries, len(expressions))
	for result := range results {
		if result.err != nil {
			return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
		}
		ordered[result.index] = result.series
	}
	allowed := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		allowed[route.ManagedHostID+"\x00"+route.Hostname] = struct{}{}
	}
	requests, requestsOK := sumExactCounterIncreases(ordered[0], allowed)
	goodEvents, goodEventsOK := sumExactCounterIncreases(ordered[1], allowed)
	if !requestsOK || !goodEventsOK || goodEvents > requests {
		return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	if requests == 0 {
		return biz.LatencyResult{Status: biz.StatusNoData}, nil
	}
	return biz.LatencyResult{Status: biz.StatusAvailable, RequestCount: requests, BadEventCount: requests - goodEvents}, nil
}

func (r *PrometheusReader) queryApplicationLatency(ctx context.Context, organizationID string, projectIDs []string, query biz.Query, boundary string) (biz.LatencyResult, error) {
	duration := query.To.Sub(query.From)
	if duration <= 0 {
		return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	selector := prometheusSelector(organizationID, projectIDs, query)
	window := promDuration(duration)
	expressions := []string{
		"sum(increase(http_server_request_duration_count" + selector + "[" + window + "]))",
		"sum(increase(http_server_request_duration_bucket" + addMatcher(selector, "le="+strconv.Quote(boundary)) + "[" + window + "]))",
	}
	ordered, err := r.queryExactApplicationCounts(ctx, expressions, query, duration)
	if err != nil {
		return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	requests, requestsOK := sumAllExactCounterIncreases(ordered[0])
	goodEvents, goodEventsOK := sumAllExactCounterIncreases(ordered[1])
	if !requestsOK || !goodEventsOK || goodEvents > requests || requests > 0 && len(ordered[1]) == 0 {
		return biz.LatencyResult{Status: biz.StatusUnavailable, AvailabilityReason: "telemetry_provider_unavailable"}, nil
	}
	if requests == 0 {
		return biz.LatencyResult{Status: biz.StatusNoData}, nil
	}
	return biz.LatencyResult{Status: biz.StatusAvailable, RequestCount: requests, BadEventCount: requests - goodEvents}, nil
}

func (r *PrometheusReader) queryExactApplicationCounts(ctx context.Context, expressions []string, query biz.Query, duration time.Duration) ([][]promSeries, error) {
	evaluationStep := query.Step
	if evaluationStep <= 0 || evaluationStep > duration {
		evaluationStep = duration
	}
	evaluationQuery := query
	evaluationQuery.From = query.To.Add(-evaluationStep)
	type countResult struct {
		index  int
		series []promSeries
		err    error
	}
	results := make(chan countResult, len(expressions))
	var wait sync.WaitGroup
	for index, expression := range expressions {
		wait.Add(1)
		go func(index int, expression string) {
			defer wait.Done()
			series, err := r.queryRange(ctx, expression, evaluationQuery)
			results <- countResult{index: index, series: series, err: err}
		}(index, expression)
	}
	wait.Wait()
	close(results)
	ordered := make([][]promSeries, len(expressions))
	for result := range results {
		if result.err != nil {
			return nil, result.err
		}
		ordered[result.index] = result.series
	}
	return ordered, nil
}

func latencyHistogramBoundary(thresholdMS uint64) (string, bool) {
	switch thresholdMS {
	case 100:
		return "0.1", true
	case 250:
		return "0.25", true
	case 500:
		return "0.5", true
	case 1000:
		return "1", true
	case 2500:
		return "2.5", true
	case 5000:
		return "5", true
	default:
		return "", false
	}
}

func sumExactCounterIncreases(series []promSeries, allowed map[string]struct{}) (uint64, bool) {
	total := 0.0
	for _, item := range series {
		if _, ok := allowed[item.Metric["owndock_managed_host_id"]+"\x00"+item.Metric["host"]]; !ok {
			continue
		}
		points, ok := prometheusPoints(item)
		if !ok {
			return 0, false
		}
		value := points[len(points)-1].Value
		if value < 0 {
			return 0, false
		}
		total += value
		if math.IsNaN(total) || math.IsInf(total, 0) || total > float64(^uint64(0)) {
			return 0, false
		}
	}
	return uint64(math.Round(total)), true
}

func sumAllExactCounterIncreases(series []promSeries) (uint64, bool) {
	total := 0.0
	for _, item := range series {
		points, ok := prometheusPoints(item)
		if !ok {
			return 0, false
		}
		value := points[len(points)-1].Value
		if value < 0 {
			return 0, false
		}
		total += value
		if math.IsNaN(total) || math.IsInf(total, 0) || total > float64(^uint64(0)) {
			return 0, false
		}
	}
	return uint64(math.Round(total)), true
}

type prometheusResponse struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string       `json:"resultType"`
		Result     []promSeries `json:"result"`
	} `json:"data"`
}

type promSeries struct {
	Metric map[string]string   `json:"metric"`
	Values [][]json.RawMessage `json:"values"`
}

func (r *PrometheusReader) queryRange(ctx context.Context, expression string, query biz.Query) ([]promSeries, error) {
	values := url.Values{}
	values.Set("query", expression)
	values.Set("start", query.From.Format(time.RFC3339Nano))
	values.Set("end", query.To.Format(time.RFC3339Nano))
	values.Set("step", promDuration(query.Step))
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := r.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("Prometheus returned status %d", response.StatusCode)
	}
	var payload prometheusResponse
	decoder := json.NewDecoder(io.LimitReader(response.Body, maximumPrometheusResponseBytes+1))
	if err := decoder.Decode(&payload); err != nil || payload.Status != "success" || payload.Data.ResultType != "matrix" {
		return nil, errors.New("invalid Prometheus response")
	}
	return payload.Data.Result, nil
}

func prometheusSelector(organizationID string, projectIDs []string, query biz.Query) string {
	matchers := []string{"owndock_organization_id=" + strconv.Quote(organizationID)}
	projects := make([]string, 0, len(projectIDs))
	for _, projectID := range projectIDs {
		projects = append(projects, regexp.QuoteMeta(projectID))
	}
	matchers = append(matchers, "owndock_project_id=~"+strconv.Quote("^(?:"+strings.Join(projects, "|")+")$"))
	for _, filter := range []struct{ label, value string }{
		{"service_name", query.ApplicationID},
		{"deployment_environment_name", query.EnvironmentID},
		{"owndock_release_id", query.ReleaseID},
		{"owndock_runtime_target_id", query.RuntimeTargetID},
		{"owndock_managed_host_id", query.ManagedHostID},
		{"service_instance_id", query.InstanceID},
	} {
		if filter.value != "" {
			matchers = append(matchers, filter.label+"="+strconv.Quote(filter.value))
		}
	}
	return "{" + strings.Join(matchers, ",") + "}"
}

func addMatcher(selector, matcher string) string {
	return strings.TrimSuffix(selector, "}") + "," + matcher + "}"
}

func promDuration(value time.Duration) string {
	seconds := int64(value / time.Second)
	if seconds%3600 == 0 {
		return strconv.FormatInt(seconds/3600, 10) + "h"
	}
	if seconds%60 == 0 {
		return strconv.FormatInt(seconds/60, 10) + "m"
	}
	return strconv.FormatInt(seconds, 10) + "s"
}

func metricSeries(input promSeries, definition metricQuery, organizationID string, projectIDs []string) (biz.Series, bool) {
	if input.Metric["owndock_organization_id"] != organizationID ||
		!contains(projectIDs, input.Metric["owndock_project_id"]) {
		return biz.Series{}, false
	}
	points, ok := prometheusPoints(input)
	if !ok {
		return biz.Series{}, false
	}
	return biz.Series{
		Metric: definition.name, Unit: definition.unit,
		ProjectID: input.Metric["owndock_project_id"], ApplicationID: input.Metric["service_name"],
		EnvironmentID: input.Metric["deployment_environment_name"], ReleaseID: input.Metric["owndock_release_id"],
		RuntimeTargetID: input.Metric["owndock_runtime_target_id"], ManagedHostID: input.Metric["owndock_managed_host_id"],
		InstanceID: input.Metric["service_instance_id"],
		Points:     points,
	}, true
}

func prometheusPoints(input promSeries) ([]biz.Point, bool) {
	points := make([]biz.Point, 0, len(input.Values))
	for _, rawPoint := range input.Values {
		if len(rawPoint) != 2 {
			return nil, false
		}
		var timestamp float64
		var valueText string
		if json.Unmarshal(rawPoint[0], &timestamp) != nil || json.Unmarshal(rawPoint[1], &valueText) != nil {
			return nil, false
		}
		value, err := strconv.ParseFloat(valueText, 64)
		if err != nil {
			return nil, false
		}
		if math.IsNaN(value) || math.IsInf(value, 0) {
			continue
		}
		// Prometheus samples are millisecond timestamps. Truncating the
		// fractional seconds can move a boundary sample outside the query.
		millis := int64(math.Round(timestamp * 1000))
		points = append(points, biz.Point{Timestamp: time.UnixMilli(millis).UTC(), Value: value})
	}
	if len(points) == 0 {
		return nil, false
	}
	return points, true
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func filterMetricRoutes(routes []RouteMetricIdentity, query biz.Query) []RouteMetricIdentity {
	if query.ReleaseID != "" || query.InstanceID != "" {
		return []RouteMetricIdentity{}
	}
	output := make([]RouteMetricIdentity, 0, len(routes))
	for _, route := range routes {
		if (query.ProjectID == "" || route.ProjectID == query.ProjectID) &&
			(query.ApplicationID == "" || route.ApplicationID == query.ApplicationID) &&
			(query.EnvironmentID == "" || route.EnvironmentID == query.EnvironmentID) &&
			(query.RuntimeTargetID == "" || route.RuntimeTargetID == query.RuntimeTargetID) &&
			(query.ManagedHostID == "" || route.ManagedHostID == query.ManagedHostID) {
			output = append(output, route)
		}
	}
	return output
}

func filterMetricApplications(
	applications []ApplicationMetricIdentity,
	routes []RouteMetricIdentity,
	query biz.Query,
) []ApplicationMetricIdentity {
	routeBacked := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		routeBacked[route.ProjectID+"\x00"+route.ApplicationID] = struct{}{}
	}
	output := make([]ApplicationMetricIdentity, 0, len(applications))
	for _, application := range applications {
		if query.ProjectID != "" && application.ProjectID != query.ProjectID ||
			query.ApplicationID != "" && application.ApplicationID != query.ApplicationID {
			continue
		}
		if _, routed := routeBacked[application.ProjectID+"\x00"+application.ApplicationID]; routed {
			continue
		}
		output = append(output, application)
	}
	return output
}

func (r *PrometheusReader) queryIngressMetrics(ctx context.Context, organizationID string, routes []RouteMetricIdentity, query biz.Query, window time.Duration, remaining int) ([]biz.Series, bool, error) {
	if len(routes) == 0 {
		return []biz.Series{}, false, nil
	}
	selector := ingressPrometheusSelector(organizationID, routes)
	type result struct {
		index  int
		series []promSeries
		err    error
	}
	results := make(chan result, len(ingressMetricQueries))
	var wait sync.WaitGroup
	for index, definition := range ingressMetricQueries {
		wait.Add(1)
		go func(index int, definition metricQuery) {
			defer wait.Done()
			series, err := r.queryRange(ctx, definition.expression(selector, window), query)
			results <- result{index: index, series: series, err: err}
		}(index, definition)
	}
	wait.Wait()
	close(results)
	ordered := make([][]promSeries, len(ingressMetricQueries))
	for item := range results {
		if item.err != nil {
			return nil, false, item.err
		}
		ordered[item.index] = item.series
	}
	identities := make(map[string]RouteMetricIdentity, len(routes))
	for _, route := range routes {
		identities[route.ManagedHostID+"\x00"+route.Hostname] = route
	}
	output := make([]biz.Series, 0)
	truncated := false
	for index, set := range ordered {
		definition := ingressMetricQueries[index]
		for _, item := range set {
			identity, ok := identities[item.Metric["owndock_managed_host_id"]+"\x00"+item.Metric["host"]]
			if !ok {
				continue
			}
			points, ok := prometheusPoints(item)
			if !ok {
				continue
			}
			if len(output) >= remaining {
				truncated = true
				continue
			}
			output = append(output, biz.Series{Metric: definition.name, Unit: definition.unit,
				ProjectID: identity.ProjectID, ApplicationID: identity.ApplicationID,
				EnvironmentID: identity.EnvironmentID, RuntimeTargetID: identity.RuntimeTargetID,
				ManagedHostID: identity.ManagedHostID, Points: points})
		}
	}
	return output, truncated, nil
}

func ingressPrometheusSelector(organizationID string, routes []RouteMetricIdentity) string {
	hostnames := make([]string, 0, len(routes))
	managedHosts := make([]string, 0, len(routes))
	hostSeen, managedSeen := map[string]struct{}{}, map[string]struct{}{}
	for _, route := range routes {
		if _, ok := hostSeen[route.Hostname]; !ok {
			hostSeen[route.Hostname] = struct{}{}
			hostnames = append(hostnames, regexp.QuoteMeta(route.Hostname))
		}
		if _, ok := managedSeen[route.ManagedHostID]; !ok {
			managedSeen[route.ManagedHostID] = struct{}{}
			managedHosts = append(managedHosts, regexp.QuoteMeta(route.ManagedHostID))
		}
	}
	sort.Strings(hostnames)
	sort.Strings(managedHosts)
	return "{" + strings.Join([]string{
		"owndock_organization_id=" + strconv.Quote(organizationID),
		"owndock_managed_host_id=~" + strconv.Quote("^(?:"+strings.Join(managedHosts, "|")+")$"),
		"host=~" + strconv.Quote("^(?:"+strings.Join(hostnames, "|")+")$"),
		`handler="reverse_proxy"`, `server="managed"`,
	}, ",") + "}"
}
