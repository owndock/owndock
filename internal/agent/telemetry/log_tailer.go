// Package agenttelemetry contains host telemetry services that must retain
// the Agent's Docker and mTLS trust boundary.
package agenttelemetry

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"

	"github.com/owndock/owndock/internal/shared/logredaction"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
)

const (
	maximumManagedContainers = 256
	maximumLogBodyBytes      = 64 * 1024
	maximumLinePrefixBytes   = maximumLogBodyBytes + 256
	maximumBatchRecords      = 128
	maximumBatchBytes        = 1024 * 1024
	logQueueRecords          = 8
	logRequestTimeout        = 15 * time.Second
	dockerRequestTimeout     = 10 * time.Second
	minimumRetryDelay        = time.Second
	maximumRetryDelay        = 30 * time.Second
)

var (
	errInvalidLogTailer = errors.New("Agent log tailer configuration is invalid")
	logIdentity         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
	containerIdentity   = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
	runtimeLogRedactor  = logredaction.New("", nil)
)

// LogTailerConfig is deliberately small. Batch sizes, request deadlines and
// retry bounds are implementation safety limits rather than remote knobs.
type LogTailerConfig struct {
	DockerSocket    string
	StateDirectory  string
	ControlEndpoint string
	OrganizationID  string
	ManagedHostID   string
	PollInterval    time.Duration
	InitialBackfill time.Duration
	BatchInterval   time.Duration
	Logger          *slog.Logger
}

type dockerLogEngine interface {
	ContainerList(context.Context, client.ContainerListOptions) (client.ContainerListResult, error)
	ContainerInspect(context.Context, string, client.ContainerInspectOptions) (client.ContainerInspectResult, error)
	ContainerLogs(context.Context, string, client.ContainerLogsOptions) (client.ContainerLogsResult, error)
	Close() error
}

type logExporter interface {
	Export(context.Context, managedLogContainer, []capturedLog) error
}

type logCursorStore interface {
	Get(string) (time.Time, bool)
	Advance(string, time.Time) error
}

// LogTailer discovers only containers carrying the current enrolled
// Organization/Managed Host labels, verifies their complete immutable OwnDock
// identity with inspect, and exports Docker logs through the Agent mTLS client.
type LogTailer struct {
	config   LogTailerConfig
	engine   dockerLogEngine
	exporter logExporter
	cursors  logCursorStore
	now      func() time.Time
}

type managedLogContainer struct {
	id         string
	tty        bool
	attributes map[string]string
}

type capturedLog struct {
	timestamp time.Time
	body      string
	stream    string
}

type workerResult struct {
	containerID string
	err         error
	fatal       bool
}

func NewLogTailer(config LogTailerConfig, httpClient *http.Client) (*LogTailer, error) {
	if err := validateLogTailerConfig(config); err != nil || httpClient == nil {
		return nil, errInvalidLogTailer
	}
	engine, err := client.New(client.WithHost("unix://" + config.DockerSocket))
	if err != nil {
		return nil, fmt.Errorf("create Agent log Docker client: %w", err)
	}
	cursors, err := newFileLogCursorStore(config.StateDirectory, maximumManagedContainers*4)
	if err != nil {
		_ = engine.Close()
		return nil, err
	}
	exporter, err := newOTLPLogExporter(config.ControlEndpoint, httpClient)
	if err != nil {
		_ = engine.Close()
		return nil, err
	}
	return newLogTailer(config, engine, exporter, cursors), nil
}

func newLogTailer(
	config LogTailerConfig,
	engine dockerLogEngine,
	exporter logExporter,
	cursors logCursorStore,
) *LogTailer {
	if config.Logger == nil {
		config.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &LogTailer{config: config, engine: engine, exporter: exporter, cursors: cursors, now: time.Now}
}

func validateLogTailerConfig(config LogTailerConfig) error {
	endpoint, err := url.Parse(strings.TrimSpace(config.ControlEndpoint))
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		endpoint.Path != "/api/v1/agent/connect" ||
		!filepath.IsAbs(config.DockerSocket) || filepath.Clean(config.DockerSocket) != config.DockerSocket ||
		!filepath.IsAbs(config.StateDirectory) || filepath.Clean(config.StateDirectory) != config.StateDirectory ||
		strings.ContainsRune(config.DockerSocket, '\x00') || strings.ContainsRune(config.StateDirectory, '\x00') ||
		!logIdentity.MatchString(config.OrganizationID) || !logIdentity.MatchString(config.ManagedHostID) ||
		config.PollInterval < time.Second || config.PollInterval > 5*time.Minute ||
		config.InitialBackfill < time.Second || config.InitialBackfill > 24*time.Hour ||
		config.BatchInterval < 100*time.Millisecond || config.BatchInterval > time.Minute {
		return errInvalidLogTailer
	}
	return nil
}

// Run retries Docker discovery and individual log streams without taking down
// the control-plane connection. Only loss of the durable cursor invariant is
// fatal, because silently advancing without persistence would lose logs after
// restart.
func (t *LogTailer) Run(ctx context.Context) error {
	if t == nil || t.engine == nil || t.exporter == nil || t.cursors == nil {
		return errInvalidLogTailer
	}
	runContext, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() { _ = t.engine.Close() }()

	active := make(map[string]context.CancelFunc)
	results := make(chan workerResult, maximumManagedContainers)
	var workers sync.WaitGroup
	defer func() {
		for _, stop := range active {
			stop()
		}
		workers.Wait()
	}()

	reconcile := func() {
		containers, err := t.discover(runContext)
		if err != nil {
			t.config.Logger.Warn("Agent Docker log discovery unavailable", "error.category", "docker_unavailable")
			return
		}
		if len(containers) > maximumManagedContainers {
			containers = containers[:maximumManagedContainers]
			t.config.Logger.Warn("Agent Docker log discovery truncated", "limit", maximumManagedContainers)
		}
		for _, container := range containers {
			if _, exists := active[container.id]; exists {
				continue
			}
			workerContext, stop := context.WithCancel(runContext)
			active[container.id] = stop
			workers.Add(1)
			go func(value managedLogContainer) {
				defer workers.Done()
				err, fatal := t.tailContainer(workerContext, value)
				select {
				case results <- workerResult{containerID: value.id, err: err, fatal: fatal}:
				case <-runContext.Done():
				}
			}(container)
		}
	}

	reconcile()
	ticker := time.NewTicker(t.config.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case result := <-results:
			if stop, exists := active[result.containerID]; exists {
				stop()
				delete(active, result.containerID)
			}
			if result.fatal {
				return result.err
			}
			if result.err != nil && !errors.Is(result.err, context.Canceled) {
				t.config.Logger.Warn(
					"Agent Docker log stream interrupted",
					"container.id", result.containerID,
					"error.category", "log_stream_unavailable",
				)
			}
		case <-ticker.C:
			reconcile()
		}
	}
}

func (t *LogTailer) discover(ctx context.Context) ([]managedLogContainer, error) {
	// One deadline covers the list and every inspect so a large or unhealthy
	// daemon cannot multiply the per-request timeout by the container count.
	requestContext, cancel := context.WithTimeout(ctx, dockerRequestTimeout)
	defer cancel()
	filters := make(client.Filters).Add(
		"label",
		runtimeidentity.OrganizationIDLabel+"="+t.config.OrganizationID,
		runtimeidentity.ManagedHostIDLabel+"="+t.config.ManagedHostID,
	)
	result, err := t.engine.ContainerList(requestContext, client.ContainerListOptions{
		All: false, Size: false, Limit: maximumManagedContainers + 1, Filters: filters,
	})
	if err != nil {
		return nil, err
	}
	containers := make([]managedLogContainer, 0, len(result.Items))
	for _, summary := range result.Items {
		if !containerIdentity.MatchString(summary.ID) {
			continue
		}
		inspection, inspectErr := t.engine.ContainerInspect(
			requestContext,
			summary.ID,
			client.ContainerInspectOptions{},
		)
		if inspectErr != nil {
			continue
		}
		container, identityErr := t.managedContainer(summary.ID, inspection)
		if identityErr != nil {
			t.config.Logger.Warn(
				"Agent rejected Docker log source identity",
				"container.id", summary.ID,
				"error.category", "runtime_identity_invalid",
			)
			continue
		}
		containers = append(containers, container)
	}
	return containers, nil
}

func (t *LogTailer) managedContainer(
	requestedID string,
	inspection client.ContainerInspectResult,
) (managedLogContainer, error) {
	container := inspection.Container
	if container.ID != requestedID || container.Config == nil || container.State == nil ||
		!container.State.Running || !containerIdentity.MatchString(container.ID) {
		return managedLogContainer{}, errInvalidLogTailer
	}
	labels := container.Config.Labels
	values := map[string]string{
		"owndock.organization.id":     labels[runtimeidentity.OrganizationIDLabel],
		"owndock.project.id":          labels[runtimeidentity.ProjectIDLabel],
		"service.name":                labels[runtimeidentity.ApplicationIDLabel],
		"deployment.environment.name": labels[runtimeidentity.EnvironmentIDLabel],
		"owndock.release.id":          labels[runtimeidentity.ReleaseIDLabel],
		"owndock.deployment.id":       labels[runtimeidentity.DeploymentIDLabel],
		"owndock.runtime_target.id":   labels[runtimeidentity.RuntimeTargetIDLabel],
		"owndock.managed_host.id":     labels[runtimeidentity.ManagedHostIDLabel],
		"service.instance.id":         container.ID,
		"container.id":                container.ID,
	}
	for _, value := range values {
		if !logIdentity.MatchString(value) {
			return managedLogContainer{}, errInvalidLogTailer
		}
	}
	if values["owndock.organization.id"] != t.config.OrganizationID ||
		values["owndock.managed_host.id"] != t.config.ManagedHostID {
		return managedLogContainer{}, errInvalidLogTailer
	}
	return managedLogContainer{id: container.ID, tty: container.Config.Tty, attributes: values}, nil
}

func (t *LogTailer) tailContainer(ctx context.Context, container managedLogContainer) (error, bool) {
	now := t.now().UTC()
	since := now.Add(-t.config.InitialBackfill)
	if cursor, exists := t.cursors.Get(container.id); exists && cursor.After(since) && cursor.Before(now.Add(time.Minute)) {
		since = cursor
	}
	stream, err := t.engine.ContainerLogs(ctx, container.id, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Since:      since.Format(time.RFC3339Nano),
		Timestamps: true,
		Follow:     true,
		Tail:       "all",
	})
	if err != nil {
		return err, false
	}
	defer stream.Close()

	records := make(chan capturedLog, logQueueRecords)
	parsed := make(chan error, 1)
	go func() {
		err := parseDockerLogStream(ctx, stream, container.tty, records)
		close(records)
		parsed <- err
	}()
	if err := t.exportRecords(ctx, container, records); err != nil {
		return err, true
	}
	return <-parsed, false
}

func (t *LogTailer) exportRecords(
	ctx context.Context,
	container managedLogContainer,
	records <-chan capturedLog,
) error {
	timer := time.NewTimer(t.config.BatchInterval)
	defer timer.Stop()
	batch := make([]capturedLog, 0, maximumBatchRecords)
	batchBytes := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := t.exportWithRetry(ctx, container, batch); err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		}
		latest := batch[0].timestamp
		for _, record := range batch[1:] {
			if record.timestamp.After(latest) {
				latest = record.timestamp
			}
		}
		if err := t.cursors.Advance(container.id, latest); err != nil {
			return fmt.Errorf("persist Agent log cursor: %w", err)
		}
		batch = batch[:0]
		batchBytes = 0
		return nil
	}
	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(t.config.BatchInterval)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case record, open := <-records:
			if !open {
				return flush()
			}
			recordBytes := len(record.body) + len(record.stream) + 128
			if len(batch) > 0 && (len(batch) >= maximumBatchRecords || batchBytes+recordBytes > maximumBatchBytes) {
				if err := flush(); err != nil {
					return err
				}
				resetTimer()
			}
			batch = append(batch, record)
			batchBytes += recordBytes
			if len(batch) >= maximumBatchRecords {
				if err := flush(); err != nil {
					return err
				}
				resetTimer()
			}
		case <-timer.C:
			if err := flush(); err != nil {
				return err
			}
			timer.Reset(t.config.BatchInterval)
		}
	}
}

func (t *LogTailer) exportWithRetry(
	ctx context.Context,
	container managedLogContainer,
	batch []capturedLog,
) error {
	delay := minimumRetryDelay
	for {
		requestContext, cancel := context.WithTimeout(ctx, logRequestTimeout)
		err := t.exporter.Export(requestContext, container, batch)
		cancel()
		if err == nil {
			return nil
		}
		t.config.Logger.Warn(
			"Agent log export retry scheduled",
			"container.id", container.id,
			"error.category", "log_export_unavailable",
			"delay", delay.String(),
		)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
		if delay < maximumRetryDelay {
			delay *= 2
			if delay > maximumRetryDelay {
				delay = maximumRetryDelay
			}
		}
	}
}

func parseDockerLogStream(
	ctx context.Context,
	reader io.Reader,
	tty bool,
	output chan<- capturedLog,
) error {
	if tty {
		return parseTimestampedLines(ctx, reader, "stdout", output)
	}
	header := make([]byte, 8)
	for {
		_, err := io.ReadFull(reader, header)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if header[1] != 0 || header[2] != 0 || header[3] != 0 {
			return errors.New("invalid Docker log frame")
		}
		streamName := ""
		switch header[0] {
		case 1:
			streamName = "stdout"
		case 2:
			streamName = "stderr"
		default:
			return errors.New("invalid Docker log stream")
		}
		frame := &io.LimitedReader{R: reader, N: int64(binary.BigEndian.Uint32(header[4:]))}
		if frame.N == 0 {
			continue
		}
		if err := parseTimestampedLines(ctx, frame, streamName, output); err != nil {
			return err
		}
		if frame.N != 0 {
			return io.ErrUnexpectedEOF
		}
	}
}

func parseTimestampedLines(
	ctx context.Context,
	reader io.Reader,
	stream string,
	output chan<- capturedLog,
) error {
	buffered := bufio.NewReaderSize(reader, maximumLinePrefixBytes)
	for {
		line, err := buffered.ReadSlice('\n')
		overflow := errors.Is(err, bufio.ErrBufferFull)
		if overflow {
			prefix := append([]byte(nil), line...)
			for overflow {
				_, err = buffered.ReadSlice('\n')
				overflow = errors.Is(err, bufio.ErrBufferFull)
			}
			line = prefix
		}
		if len(line) > 0 {
			record, recordErr := parseTimestampedLine(line, stream, len(line) >= maximumLinePrefixBytes)
			if recordErr != nil {
				return recordErr
			}
			select {
			case output <- record:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func parseTimestampedLine(line []byte, stream string, oversized bool) (capturedLog, error) {
	line = []byte(strings.TrimRight(string(line), "\r\n"))
	separator := -1
	for index, value := range line {
		if value == ' ' {
			separator = index
			break
		}
	}
	if separator < 1 {
		return capturedLog{}, errors.New("Docker log timestamp is missing")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, string(line[:separator]))
	if err != nil {
		return capturedLog{}, errors.New("Docker log timestamp is invalid")
	}
	body := string(line[separator+1:])
	if oversized || len(body) > maximumLogBodyBytes {
		body = "[owndock: oversized container log line dropped]"
	}
	body = runtimeLogRedactor.Redact(body)
	if len(body) > maximumLogBodyBytes {
		body = "[owndock: container log line could not be represented safely]"
	}
	return capturedLog{timestamp: timestamp.UTC(), body: body, stream: stream}, nil
}
