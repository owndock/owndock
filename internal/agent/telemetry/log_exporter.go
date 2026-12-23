package agenttelemetry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	collectorlogsv1 "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	logsv1 "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

const otlpProtobufContentType = "application/x-protobuf"

type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type otlpLogExporter struct {
	endpoint string
	client   httpDoer
}

func newOTLPLogExporter(controlEndpoint string, client httpDoer) (*otlpLogExporter, error) {
	endpoint, err := url.Parse(strings.TrimSpace(controlEndpoint))
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		endpoint.Path != "/api/v1/agent/connect" || client == nil {
		return nil, errInvalidLogTailer
	}
	endpoint.Path = "/api/v1/agent/logs"
	return &otlpLogExporter{endpoint: endpoint.String(), client: client}, nil
}

func (e *otlpLogExporter) Export(
	ctx context.Context,
	container managedLogContainer,
	records []capturedLog,
) error {
	if len(records) == 0 || len(records) > maximumBatchRecords {
		return errInvalidLogTailer
	}
	request := &collectorlogsv1.ExportLogsServiceRequest{
		ResourceLogs: []*logsv1.ResourceLogs{{
			Resource:  &resourcev1.Resource{Attributes: resourceAttributes(container.attributes)},
			ScopeLogs: []*logsv1.ScopeLogs{{LogRecords: logRecords(records)}},
		}},
	}
	payload, err := proto.Marshal(request)
	if err != nil || len(payload) == 0 || len(payload) > maximumBatchBytes {
		return errInvalidLogTailer
	}
	httpRequest, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		e.endpoint,
		bytes.NewReader(payload),
	)
	if err != nil {
		return err
	}
	httpRequest.Header.Set("Content-Type", otlpProtobufContentType)
	httpRequest.Header.Set("Accept", otlpProtobufContentType)
	httpRequest.Header.Set("Content-Encoding", "identity")
	response, err := e.client.Do(httpRequest)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("Agent log export returned status %d", response.StatusCode)
	}
	if contentType := response.Header.Get("Content-Type"); contentType != "" &&
		!strings.HasPrefix(strings.ToLower(contentType), otlpProtobufContentType) {
		return errors.New("Agent log export returned an invalid content type")
	}
	return nil
}

var resourceAttributeOrder = []string{
	"owndock.organization.id",
	"owndock.project.id",
	"service.name",
	"deployment.environment.name",
	"owndock.release.id",
	"owndock.deployment.id",
	"owndock.runtime_target.id",
	"owndock.managed_host.id",
	"service.instance.id",
	"container.id",
}

func resourceAttributes(values map[string]string) []*commonv1.KeyValue {
	attributes := make([]*commonv1.KeyValue, 0, len(resourceAttributeOrder))
	for _, key := range resourceAttributeOrder {
		attributes = append(attributes, stringAttribute(key, values[key]))
	}
	return attributes
}

func logRecords(values []capturedLog) []*logsv1.LogRecord {
	records := make([]*logsv1.LogRecord, 0, len(values))
	for _, value := range values {
		records = append(records, &logsv1.LogRecord{
			TimeUnixNano:         uint64(value.timestamp.UnixNano()),
			ObservedTimeUnixNano: uint64(value.timestamp.UnixNano()),
			Body: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{
				StringValue: value.body,
			}},
			Attributes: []*commonv1.KeyValue{stringAttribute("log.iostream", value.stream)},
		})
	}
	return records
}

func stringAttribute(key, value string) *commonv1.KeyValue {
	return &commonv1.KeyValue{
		Key: key,
		Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{
			StringValue: value,
		}},
	}
}
