package worker

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/logs/biz"
)

type exportRepositoryStub struct {
	job        biz.ExportJob
	content    []byte
	completed  bool
	failed     bool
	leaseOwner string
	leaseUntil time.Time
}

func (s *exportRepositoryStub) ClaimExport(_ context.Context, owner string, now time.Time, lease time.Duration) (biz.ExportJob, bool, error) {
	if s.job.Status == biz.ExportQueued {
		s.job.Attempts++
	}
	s.job.Status, s.leaseOwner, s.leaseUntil = biz.ExportRunning, owner, now.Add(lease)
	return s.job, true, nil
}

func (s *exportRepositoryStub) CompleteExport(_ context.Context, job biz.ExportJob, owner string, now time.Time, content []byte) error {
	if s.leaseOwner != owner || !s.leaseUntil.After(now) {
		return biz.ErrExportNotFound
	}
	s.job, s.content, s.completed = job, append([]byte(nil), content...), true
	return nil
}

func (s *exportRepositoryStub) FailExport(context.Context, biz.ExportJob, string, string, time.Time, time.Time, bool) error {
	s.failed = true
	return nil
}

type exportReaderStub struct {
	calls   int
	onQuery func()
}

func (s *exportReaderStub) Query(_ context.Context, _ string, _ []string, query biz.Query) (biz.Result, error) {
	s.calls++
	if s.onQuery != nil {
		s.onQuery()
	}
	if s.calls == 1 {
		return biz.Result{Status: biz.StatusAvailable, Truncated: true, Events: []biz.Event{{
			ID: "event-2", Timestamp: query.To.Add(-time.Minute), ProjectID: query.ProjectID,
			Message: "authorization=[REDACTED]", TraceID: "trace-1",
		}}}, nil
	}
	return biz.Result{Status: biz.StatusAvailable, Events: []biz.Event{{
		ID: "event-1", Timestamp: query.To.Add(-2 * time.Minute), ProjectID: query.ProjectID, Message: "ready",
	}}}, nil
}

func TestExporterPaginatesAndCreatesBoundedGzipNDJSON(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	repository := &exportRepositoryStub{job: biz.ExportJob{ID: "export-1", OrganizationID: "org-1", ProjectID: "project-1",
		Query:  biz.Query{From: now.Add(-time.Hour), To: now, ProjectID: "project-1", Limit: biz.MaximumLimit},
		Status: biz.ExportQueued, ExpiresAt: now.Add(time.Hour)}}
	reader := &exportReaderStub{}
	exporter, err := NewExporter(repository, reader, "worker-1", 3*time.Minute, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	processed, err := exporter.ProcessOne(t.Context())
	if err != nil || !processed || !repository.completed || repository.failed || reader.calls != 2 || repository.job.RecordCount != 2 {
		t.Fatalf("processed=%v completed=%v failed=%v calls=%d job=%+v err=%v", processed, repository.completed, repository.failed, reader.calls, repository.job, err)
	}
	readerZip, err := gzip.NewReader(bytesReader(repository.content))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(readerZip)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytesReader(payload))
	var first, second map[string]any
	if decoder.Decode(&first) != nil || decoder.Decode(&second) != nil || first["id"] != "event-2" || second["id"] != "event-1" {
		t.Fatalf("payload = %s", payload)
	}
}

func TestExporterRejectsContentWriteAfterLeaseTakeover(t *testing.T) {
	now := time.Date(2026, 10, 3, 6, 0, 0, 0, time.UTC)
	repository := &exportRepositoryStub{job: biz.ExportJob{ID: "export-fence", OrganizationID: "org-1", ProjectID: "project-1",
		Query:  biz.Query{From: now.Add(-time.Hour), To: now, ProjectID: "project-1", Limit: biz.MaximumLimit},
		Status: biz.ExportQueued, ExpiresAt: now.Add(time.Hour)}}
	reader := &exportReaderStub{}
	reader.onQuery = func() {
		repository.leaseOwner = "worker-new"
		repository.leaseUntil = now.Add(5 * time.Minute)
	}
	exporter, err := NewExporter(repository, reader, "worker-old", 3*time.Minute, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	processed, err := exporter.ProcessOne(t.Context())
	if !processed || !errors.Is(err, biz.ErrExportNotFound) || repository.completed || len(repository.content) != 0 {
		t.Fatalf("stale exporter result processed=%t err=%v completed=%t content=%d", processed, err, repository.completed, len(repository.content))
	}
}

type byteReader struct {
	value  []byte
	offset int
}

func bytesReader(value []byte) *byteReader { return &byteReader{value: value} }

func (r *byteReader) Read(output []byte) (int, error) {
	if r.offset >= len(r.value) {
		return 0, io.EOF
	}
	count := copy(output, r.value[r.offset:])
	r.offset += count
	return count, nil
}
