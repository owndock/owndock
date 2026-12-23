package worker

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/owndock/owndock/internal/modules/logs/biz"
)

const maximumExportAttempts = 3

type ExportRepository interface {
	ClaimExport(context.Context, string, time.Time, time.Duration) (biz.ExportJob, bool, error)
	CompleteExport(context.Context, biz.ExportJob, string, time.Time, []byte) error
	FailExport(context.Context, biz.ExportJob, string, string, time.Time, time.Time, bool) error
}

type Exporter struct {
	repository ExportRepository
	reader     biz.Reader
	owner      string
	lease      time.Duration
	now        func() time.Time
}

func NewExporter(repository ExportRepository, reader biz.Reader, owner string, lease time.Duration, now func() time.Time) (*Exporter, error) {
	if repository == nil || reader == nil || owner == "" || lease < time.Minute || lease > 10*time.Minute {
		return nil, errors.New("log exporter is unavailable")
	}
	if now == nil {
		now = time.Now
	}
	return &Exporter{repository: repository, reader: reader, owner: owner, lease: lease, now: now}, nil
}

func (e *Exporter) ProcessOne(ctx context.Context) (bool, error) {
	now := e.now().UTC()
	job, claimed, err := e.repository.ClaimExport(ctx, e.owner, now, e.lease)
	if err != nil || !claimed {
		return claimed, err
	}
	content, records, rawBytes, failure, err := e.render(ctx, job)
	if err != nil {
		terminal := job.Attempts >= maximumExportAttempts || failure == "export_limit_exceeded"
		retryAt := now.Add(time.Duration(job.Attempts) * time.Minute)
		if failErr := e.repository.FailExport(ctx, job, e.owner, failure, now, retryAt, terminal); failErr != nil {
			return true, failErr
		}
		return true, nil
	}
	digest := sha256.Sum256(content)
	completed := e.now().UTC()
	job.RecordCount, job.UncompressedSize, job.CompressedSize = records, rawBytes, int64(len(content))
	job.SHA256, job.CompletedAt = hex.EncodeToString(digest[:]), &completed
	if err := e.repository.CompleteExport(ctx, job, e.owner, completed, content); err != nil {
		return true, err
	}
	return true, nil
}

func (e *Exporter) render(ctx context.Context, job biz.ExportJob) ([]byte, int, int64, string, error) {
	var output bytes.Buffer
	zipper, _ := gzip.NewWriterLevel(&output, gzip.BestSpeed)
	query := job.Query
	query.Limit = biz.MaximumLimit
	records := 0
	var rawBytes int64
	for {
		result, err := e.reader.Query(ctx, job.OrganizationID, []string{job.ProjectID}, query)
		if err != nil {
			_ = zipper.Close()
			return nil, 0, 0, "log_provider_unavailable", err
		}
		if result.Status == biz.StatusUnavailable {
			_ = zipper.Close()
			return nil, 0, 0, "log_provider_unavailable", errors.New("log provider unavailable")
		}
		for _, event := range result.Events {
			line, marshalErr := json.Marshal(exportEventFromDomain(event))
			if marshalErr != nil {
				_ = zipper.Close()
				return nil, 0, 0, "export_encoding_failed", marshalErr
			}
			line = append(line, '\n')
			records++
			rawBytes += int64(len(line))
			if records > biz.MaximumExportRecords || rawBytes > biz.MaximumExportBytes {
				_ = zipper.Close()
				return nil, 0, 0, "export_limit_exceeded", biz.ErrInvalidExport
			}
			if _, err := zipper.Write(line); err != nil {
				_ = zipper.Close()
				return nil, 0, 0, "export_encoding_failed", err
			}
		}
		if !result.Truncated || len(result.Events) == 0 {
			break
		}
		last := result.Events[len(result.Events)-1]
		query.Before, query.BeforeEventID = last.Timestamp, last.ID
	}
	if err := zipper.Close(); err != nil {
		return nil, 0, 0, "export_encoding_failed", err
	}
	if output.Len() > biz.MaximumExportBytes {
		return nil, 0, 0, "export_limit_exceeded", biz.ErrInvalidExport
	}
	return output.Bytes(), records, rawBytes, "", nil
}

type exportEvent struct {
	ID              string            `json:"id"`
	Timestamp       time.Time         `json:"timestamp"`
	Level           string            `json:"level,omitempty"`
	Message         string            `json:"message"`
	Stream          string            `json:"stream,omitempty"`
	ProjectID       string            `json:"project_id"`
	ApplicationID   string            `json:"application_id,omitempty"`
	EnvironmentID   string            `json:"environment_id,omitempty"`
	ManagedHostID   string            `json:"managed_host_id,omitempty"`
	RuntimeTargetID string            `json:"runtime_target_id,omitempty"`
	InstanceID      string            `json:"instance_id,omitempty"`
	ReleaseID       string            `json:"release_id,omitempty"`
	DeploymentID    string            `json:"deployment_id,omitempty"`
	TraceID         string            `json:"trace_id,omitempty"`
	SpanID          string            `json:"span_id,omitempty"`
	Fields          map[string]string `json:"fields,omitempty"`
}

func exportEventFromDomain(event biz.Event) exportEvent {
	return exportEvent{ID: event.ID, Timestamp: event.Timestamp, Level: event.Level,
		Message: event.Message, Stream: event.Stream, ProjectID: event.ProjectID,
		ApplicationID: event.ApplicationID, EnvironmentID: event.EnvironmentID,
		ManagedHostID: event.ManagedHostID, RuntimeTargetID: event.RuntimeTargetID,
		InstanceID: event.InstanceID, ReleaseID: event.ReleaseID, DeploymentID: event.DeploymentID,
		TraceID: event.TraceID, SpanID: event.SpanID, Fields: event.Fields}
}

type ExporterLoop struct {
	exporter         *Exporter
	pollInterval     time.Duration
	operationTimeout time.Duration
	onError          func(error)
}

func NewExporterLoop(exporter *Exporter, pollInterval, operationTimeout time.Duration, onError func(error)) (*ExporterLoop, error) {
	if exporter == nil || pollInterval < time.Second || pollInterval > time.Minute ||
		operationTimeout < time.Second || operationTimeout > exporter.lease || onError == nil {
		return nil, errors.New("log exporter loop is invalid")
	}
	return &ExporterLoop{exporter: exporter, pollInterval: pollInterval, operationTimeout: operationTimeout, onError: onError}, nil
}

func (l *ExporterLoop) Run(ctx context.Context) error {
	ticker := time.NewTicker(l.pollInterval)
	defer ticker.Stop()
	for {
		for {
			operationContext, cancel := context.WithTimeout(ctx, l.operationTimeout)
			processed, err := l.exporter.ProcessOne(operationContext)
			cancel()
			if err != nil {
				l.onError(err)
				break
			}
			if !processed {
				break
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
