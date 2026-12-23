package agentconfig

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	kratosconfig "github.com/go-kratos/kratos/v2/config"
	"github.com/go-kratos/kratos/v2/config/file"

	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

const (
	defaultHandshakeTimeout       = 10 * time.Second
	defaultServerSilenceTimeout   = 45 * time.Second
	defaultReconnectMinimum       = time.Second
	defaultReconnectMaximum       = 30 * time.Second
	defaultReconnectStableAfter   = time.Minute
	defaultMaxFrameBytes          = 64 * 1024
	defaultMaxConcurrentCommands  = 4
	defaultResultCacheSize        = 256
	defaultCutoverWatermarkSize   = 16384
	defaultIngressFenceSize       = 16384
	defaultIngressRequestTimeout  = 10 * time.Second
	defaultBootIDFile             = "/proc/sys/kernel/random/boot_id"
	defaultDockerSocket           = "/var/run/docker.sock"
	defaultTelemetryProxySocket   = "/run/owndock-agent/telemetry-docker.sock"
	defaultLogPollInterval        = 15 * time.Second
	defaultLogInitialBackfill     = 5 * time.Minute
	defaultLogBatchInterval       = 2 * time.Second
	defaultStateDirectory         = "/var/lib/owndock-agent"
	defaultHostTerminalShell      = "/bin/sh"
	defaultHostTerminationGrace   = 5 * time.Second
	defaultRotationRenewBefore    = 7 * 24 * time.Hour
	defaultRotationRetryDelay     = 15 * time.Minute
	defaultRotationRequestTimeout = 30 * time.Second
)

var ErrInvalidConfig = errors.New("Agent configuration is invalid")

type Config struct {
	Control              Control              `json:"control" yaml:"control"`
	Runtime              Runtime              `json:"runtime" yaml:"runtime"`
	Ingress              Ingress              `json:"ingress" yaml:"ingress"`
	HostTerminal         HostTerminal         `json:"host_terminal" yaml:"host_terminal"`
	CertificateRotation  CertificateRotation  `json:"certificate_rotation" yaml:"certificate_rotation"`
	TelemetryDockerProxy TelemetryDockerProxy `json:"telemetry_docker_proxy" yaml:"telemetry_docker_proxy"`
	LogCollection        LogCollection        `json:"log_collection" yaml:"log_collection"`
}

type Control struct {
	Endpoint              string   `json:"endpoint" yaml:"endpoint"`
	OrganizationID        string   `json:"organization_id" yaml:"organization_id"`
	ManagedHostID         string   `json:"managed_host_id" yaml:"managed_host_id"`
	IdentityID            string   `json:"identity_id" yaml:"identity_id"`
	InstanceID            string   `json:"instance_id" yaml:"instance_id"`
	BootIDFile            string   `json:"boot_id_file" yaml:"boot_id_file"`
	CACertificateFile     string   `json:"ca_certificate_file" yaml:"ca_certificate_file"`
	ClientCertificateFile string   `json:"client_certificate_file" yaml:"client_certificate_file"`
	ClientPrivateKeyFile  string   `json:"client_private_key_file" yaml:"client_private_key_file"`
	HandshakeTimeout      string   `json:"handshake_timeout" yaml:"handshake_timeout"`
	ServerSilenceTimeout  string   `json:"server_silence_timeout" yaml:"server_silence_timeout"`
	ReconnectMinimum      string   `json:"reconnect_minimum" yaml:"reconnect_minimum"`
	ReconnectMaximum      string   `json:"reconnect_maximum" yaml:"reconnect_maximum"`
	ReconnectStableAfter  string   `json:"reconnect_stable_after" yaml:"reconnect_stable_after"`
	MaxFrameBytes         int      `json:"max_frame_bytes" yaml:"max_frame_bytes"`
	MaxConcurrentCommands int      `json:"max_concurrent_commands" yaml:"max_concurrent_commands"`
	Capabilities          []string `json:"capabilities" yaml:"capabilities"`
}

type Runtime struct {
	DockerSocket         string `json:"docker_socket" yaml:"docker_socket"`
	StateDirectory       string `json:"state_directory" yaml:"state_directory"`
	ResultCacheSize      int    `json:"result_cache_size" yaml:"result_cache_size"`
	CutoverWatermarkSize int    `json:"cutover_watermark_size" yaml:"cutover_watermark_size"`
}

type TelemetryDockerProxy struct {
	Enabled    bool   `json:"enabled" yaml:"enabled"`
	SocketPath string `json:"socket_path" yaml:"socket_path"`
}

// LogCollection controls the Agent-native Docker log tailer. Keeping this
// disabled in Defaults preserves compatibility with configurations written by
// Agents that predate the tailer; enrollment and the checked-in production
// template explicitly opt in.
type LogCollection struct {
	Enabled         bool   `json:"enabled" yaml:"enabled"`
	PollInterval    string `json:"poll_interval" yaml:"poll_interval"`
	InitialBackfill string `json:"initial_backfill" yaml:"initial_backfill"`
	BatchInterval   string `json:"batch_interval" yaml:"batch_interval"`
}

type Ingress struct {
	Enabled        bool   `json:"enabled" yaml:"enabled"`
	FenceSize      int    `json:"fence_size" yaml:"fence_size"`
	RequestTimeout string `json:"request_timeout" yaml:"request_timeout"`
}

type HostTerminal struct {
	Enabled          bool   `json:"enabled" yaml:"enabled"`
	User             string `json:"user" yaml:"user"`
	Shell            string `json:"shell" yaml:"shell"`
	TerminationGrace string `json:"termination_grace" yaml:"termination_grace"`
}

type CertificateRotation struct {
	Enabled        bool   `json:"enabled" yaml:"enabled"`
	RenewBefore    string `json:"renew_before" yaml:"renew_before"`
	RetryDelay     string `json:"retry_delay" yaml:"retry_delay"`
	RequestTimeout string `json:"request_timeout" yaml:"request_timeout"`
}

// Defaults returns a detached Agent configuration with operational defaults.
// Identity, endpoints and credential paths remain caller-owned values.
func Defaults() Config {
	return Config{
		Control: Control{
			BootIDFile:            defaultBootIDFile,
			HandshakeTimeout:      defaultHandshakeTimeout.String(),
			ServerSilenceTimeout:  defaultServerSilenceTimeout.String(),
			ReconnectMinimum:      defaultReconnectMinimum.String(),
			ReconnectMaximum:      defaultReconnectMaximum.String(),
			ReconnectStableAfter:  defaultReconnectStableAfter.String(),
			MaxFrameBytes:         defaultMaxFrameBytes,
			MaxConcurrentCommands: defaultMaxConcurrentCommands,
			Capabilities:          baselineCapabilities(),
		},
		Runtime: Runtime{
			DockerSocket:         defaultDockerSocket,
			StateDirectory:       defaultStateDirectory,
			ResultCacheSize:      defaultResultCacheSize,
			CutoverWatermarkSize: defaultCutoverWatermarkSize,
		},
		TelemetryDockerProxy: TelemetryDockerProxy{
			SocketPath: defaultTelemetryProxySocket,
		},
		LogCollection: LogCollection{
			PollInterval:    defaultLogPollInterval.String(),
			InitialBackfill: defaultLogInitialBackfill.String(),
			BatchInterval:   defaultLogBatchInterval.String(),
		},
		Ingress: Ingress{
			FenceSize:      defaultIngressFenceSize,
			RequestTimeout: defaultIngressRequestTimeout.String(),
		},
		HostTerminal: HostTerminal{
			Shell:            defaultHostTerminalShell,
			TerminationGrace: defaultHostTerminationGrace.String(),
		},
		CertificateRotation: CertificateRotation{
			RenewBefore:    defaultRotationRenewBefore.String(),
			RetryDelay:     defaultRotationRetryDelay.String(),
			RequestTimeout: defaultRotationRequestTimeout.String(),
		},
	}
}

// MarshalYAML validates a generated configuration before serializing it.
func MarshalYAML(config Config) ([]byte, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	value, err := yaml.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("marshal Agent config: %w", err)
	}
	return value, nil
}

func Load(path string) (Config, error) {
	sourcePath := strings.TrimSpace(path)
	if sourcePath == "" {
		return Config{}, ErrInvalidConfig
	}
	loader := kratosconfig.New(
		kratosconfig.WithSource(file.NewSource(sourcePath)),
	)
	defer func() { _ = loader.Close() }()
	if err := loader.Load(); err != nil {
		return Config{}, fmt.Errorf("load Agent config: %w", err)
	}
	config := Defaults()
	if err := loader.Scan(&config); err != nil {
		return Config{}, fmt.Errorf("scan Agent config: %w", err)
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func (c Config) Validate() error {
	endpoint, err := url.Parse(strings.TrimSpace(c.Control.Endpoint))
	if err != nil || endpoint.Scheme != "https" ||
		endpoint.Host == "" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		endpoint.Path != "/api/v1/agent/connect" {
		return fmt.Errorf("%w: control.endpoint", ErrInvalidConfig)
	}
	for name, value := range map[string]string{
		"control.organization_id": c.Control.OrganizationID,
		"control.managed_host_id": c.Control.ManagedHostID,
		"control.identity_id":     c.Control.IdentityID,
		"control.instance_id":     c.Control.InstanceID,
	} {
		if !validIdentifier(value) {
			return fmt.Errorf("%w: %s", ErrInvalidConfig, name)
		}
	}
	for name, value := range map[string]string{
		"control.boot_id_file":            c.Control.BootIDFile,
		"control.ca_certificate_file":     c.Control.CACertificateFile,
		"control.client_certificate_file": c.Control.ClientCertificateFile,
		"control.client_private_key_file": c.Control.ClientPrivateKeyFile,
		"runtime.docker_socket":           c.Runtime.DockerSocket,
		"runtime.state_directory":         c.Runtime.StateDirectory,
	} {
		if !cleanAbsolutePath(value) {
			return fmt.Errorf("%w: %s", ErrInvalidConfig, name)
		}
	}
	if (c.TelemetryDockerProxy.SocketPath != "" &&
		!cleanAbsolutePath(c.TelemetryDockerProxy.SocketPath)) ||
		(c.TelemetryDockerProxy.Enabled && c.TelemetryDockerProxy.SocketPath == "") {
		return fmt.Errorf("%w: telemetry_docker_proxy.socket_path", ErrInvalidConfig)
	}
	handshake, err := c.Control.HandshakeTimeoutDuration()
	if err != nil {
		return fmt.Errorf("%w: control.handshake_timeout", ErrInvalidConfig)
	}
	silence, err := c.Control.ServerSilenceTimeoutDuration()
	if err != nil || silence <= handshake {
		return fmt.Errorf("%w: control.server_silence_timeout", ErrInvalidConfig)
	}
	minimum, err := c.Control.ReconnectMinimumDuration()
	if err != nil {
		return fmt.Errorf("%w: control.reconnect_minimum", ErrInvalidConfig)
	}
	maximum, err := c.Control.ReconnectMaximumDuration()
	if err != nil || maximum < minimum || maximum > 10*time.Minute {
		return fmt.Errorf("%w: control.reconnect_maximum", ErrInvalidConfig)
	}
	if _, err := c.Control.ReconnectStableAfterDuration(); err != nil {
		return fmt.Errorf("%w: control.reconnect_stable_after", ErrInvalidConfig)
	}
	if c.Control.MaxFrameBytes < 1024 ||
		c.Control.MaxFrameBytes > 1024*1024 {
		return fmt.Errorf("%w: control.max_frame_bytes", ErrInvalidConfig)
	}
	if c.Control.MaxConcurrentCommands < 1 ||
		c.Control.MaxConcurrentCommands > 64 {
		return fmt.Errorf(
			"%w: control.max_concurrent_commands",
			ErrInvalidConfig,
		)
	}
	if !validCapabilities(c.Control.Capabilities) {
		return fmt.Errorf("%w: control.capabilities", ErrInvalidConfig)
	}
	if inventoryCapabilitiesEnabled(c.Control.Capabilities) &&
		c.Control.MaxFrameBytes < 64*1024 {
		return fmt.Errorf(
			"%w: control.max_frame_bytes requires 65536 for inventory",
			ErrInvalidConfig,
		)
	}
	if (capabilityEnabled(
		c.Control.Capabilities,
		agentprotocol.CapabilityTerminalContainer,
	) || capabilityEnabled(
		c.Control.Capabilities,
		agentprotocol.CapabilityTerminalHost,
	)) && c.Control.MaxFrameBytes < agentprotocol.MinimumTerminalFrameBytes {
		return fmt.Errorf(
			"%w: control.max_frame_bytes requires 65536 for terminal",
			ErrInvalidConfig,
		)
	}
	hostCapability := capabilityEnabled(
		c.Control.Capabilities,
		agentprotocol.CapabilityTerminalHost,
	)
	if hostCapability != c.HostTerminal.Enabled {
		return fmt.Errorf(
			"%w: terminal.host capability and host_terminal.enabled must match",
			ErrInvalidConfig,
		)
	}
	if hostCapability {
		if !validSystemUser(c.HostTerminal.User) ||
			!supportedHostShell(c.HostTerminal.Shell) {
			return fmt.Errorf("%w: host_terminal identity", ErrInvalidConfig)
		}
		grace, graceErr := c.HostTerminal.TerminationGraceDuration()
		if graceErr != nil || grace > 30*time.Second {
			return fmt.Errorf("%w: host_terminal.termination_grace", ErrInvalidConfig)
		}
	}
	if c.Runtime.ResultCacheSize < 1 ||
		c.Runtime.ResultCacheSize > 4096 {
		return fmt.Errorf("%w: runtime.result_cache_size", ErrInvalidConfig)
	}
	if c.Runtime.CutoverWatermarkSize < 1 ||
		c.Runtime.CutoverWatermarkSize > 65536 {
		return fmt.Errorf(
			"%w: runtime.cutover_watermark_size",
			ErrInvalidConfig,
		)
	}
	if c.TelemetryDockerProxy.Enabled &&
		c.TelemetryDockerProxy.SocketPath == c.Runtime.DockerSocket {
		return fmt.Errorf(
			"%w: telemetry Docker proxy must not replace the Agent runtime socket",
			ErrInvalidConfig,
		)
	}
	logPollInterval, pollErr := c.LogCollection.PollIntervalDuration()
	logInitialBackfill, backfillErr := c.LogCollection.InitialBackfillDuration()
	logBatchInterval, batchErr := c.LogCollection.BatchIntervalDuration()
	if pollErr != nil || logPollInterval < time.Second || logPollInterval > 5*time.Minute ||
		backfillErr != nil || logInitialBackfill < time.Second || logInitialBackfill > 24*time.Hour ||
		batchErr != nil || logBatchInterval < 100*time.Millisecond || logBatchInterval > time.Minute {
		return fmt.Errorf("%w: log_collection durations", ErrInvalidConfig)
	}
	ingressCapabilities := 0
	for _, capability := range []string{
		agentprotocol.CapabilityIngressPrepare,
		agentprotocol.CapabilityIngressCommit,
		agentprotocol.CapabilityIngressAbort,
	} {
		if capabilityEnabled(c.Control.Capabilities, capability) {
			ingressCapabilities++
		}
	}
	if ingressCapabilities != 0 && ingressCapabilities != 3 ||
		(ingressCapabilities == 3) != c.Ingress.Enabled {
		return fmt.Errorf(
			"%w: ingress transaction capabilities and ingress.enabled must match",
			ErrInvalidConfig,
		)
	}
	if c.Ingress.FenceSize < 1 || c.Ingress.FenceSize > 65536 {
		return fmt.Errorf("%w: ingress.fence_size", ErrInvalidConfig)
	}
	ingressTimeout, err := c.Ingress.RequestTimeoutDuration()
	if err != nil || ingressTimeout < time.Second || ingressTimeout > time.Minute {
		return fmt.Errorf("%w: ingress.request_timeout", ErrInvalidConfig)
	}
	if c.CertificateRotation.Enabled {
		if c.Control.ClientCertificateFile != c.Control.ClientPrivateKeyFile {
			return fmt.Errorf("%w: certificate_rotation requires one identity bundle", ErrInvalidConfig)
		}
		renewBefore, renewErr := c.CertificateRotation.RenewBeforeDuration()
		retryDelay, retryErr := c.CertificateRotation.RetryDelayDuration()
		requestTimeout, timeoutErr := c.CertificateRotation.RequestTimeoutDuration()
		if renewErr != nil || renewBefore < time.Hour || renewBefore > 30*24*time.Hour ||
			retryErr != nil || retryDelay < time.Minute || retryDelay > 24*time.Hour ||
			timeoutErr != nil || requestTimeout < time.Second || requestTimeout > 2*time.Minute {
			return fmt.Errorf("%w: certificate_rotation durations", ErrInvalidConfig)
		}
	}
	return nil
}

func baselineCapabilities() []string {
	return []string{
		agentprotocol.CapabilityRuntimeProbe,
		agentprotocol.CapabilityDeploymentPrepare,
		agentprotocol.CapabilityDeploymentStage,
		agentprotocol.CapabilityDeploymentActivate,
		agentprotocol.CapabilityDeploymentCancel,
		agentprotocol.CapabilityRuntimeRemove,
		agentprotocol.CapabilityCutoverRelease,
		agentprotocol.CapabilityDiagnosticRoute,
	}
}

// ValidateCapabilities applies the same supported-capability and inventory
// grouping rules used when loading the runtime configuration.
func ValidateCapabilities(values []string) error {
	if !validCapabilities(values) {
		return fmt.Errorf("%w: control.capabilities", ErrInvalidConfig)
	}
	return nil
}

func validCapabilities(values []string) bool {
	if len(values) == 0 || len(values) > 64 {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	inventoryCount := 0
	for _, value := range values {
		if !agentprotocol.SupportsCapability(value) {
			return false
		}
		if _, exists := seen[value]; exists {
			return false
		}
		seen[value] = struct{}{}
		switch value {
		case agentprotocol.CapabilityInventoryPrepare,
			agentprotocol.CapabilityInventoryChunk,
			agentprotocol.CapabilityInventoryRelease,
			agentprotocol.CapabilityInventoryEvents:
			inventoryCount++
		}
	}
	return inventoryCount == 0 || inventoryCount == 4
}

func inventoryCapabilitiesEnabled(values []string) bool {
	for _, value := range values {
		if value == agentprotocol.CapabilityInventoryPrepare {
			return true
		}
	}
	return false
}

func capabilityEnabled(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func validSystemUser(value string) bool {
	if value == "" || len(value) > 32 || value[0] == '-' || value[0] == '.' {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '_' || character == '-' || character == '.' {
			continue
		}
		return false
	}
	return true
}

func supportedHostShell(value string) bool {
	switch value {
	case "/bin/sh", "/bin/bash", "/bin/ash":
		return true
	default:
		return false
	}
}

func (c Control) HandshakeTimeoutDuration() (time.Duration, error) {
	return parseDuration(c.HandshakeTimeout, defaultHandshakeTimeout)
}

func (c Ingress) RequestTimeoutDuration() (time.Duration, error) {
	return parseDuration(c.RequestTimeout, defaultIngressRequestTimeout)
}

func (c Control) ServerSilenceTimeoutDuration() (time.Duration, error) {
	return parseDuration(
		c.ServerSilenceTimeout,
		defaultServerSilenceTimeout,
	)
}

func (c Control) ReconnectMinimumDuration() (time.Duration, error) {
	return parseDuration(c.ReconnectMinimum, defaultReconnectMinimum)
}

func (c Control) ReconnectMaximumDuration() (time.Duration, error) {
	return parseDuration(c.ReconnectMaximum, defaultReconnectMaximum)
}

func (c Control) ReconnectStableAfterDuration() (time.Duration, error) {
	return parseDuration(
		c.ReconnectStableAfter,
		defaultReconnectStableAfter,
	)
}

func (c HostTerminal) TerminationGraceDuration() (time.Duration, error) {
	return parseDuration(c.TerminationGrace, defaultHostTerminationGrace)
}

func (c CertificateRotation) RenewBeforeDuration() (time.Duration, error) {
	return parseDuration(c.RenewBefore, defaultRotationRenewBefore)
}

func (c CertificateRotation) RetryDelayDuration() (time.Duration, error) {
	return parseDuration(c.RetryDelay, defaultRotationRetryDelay)
}

func (c CertificateRotation) RequestTimeoutDuration() (time.Duration, error) {
	return parseDuration(c.RequestTimeout, defaultRotationRequestTimeout)
}

func (c LogCollection) PollIntervalDuration() (time.Duration, error) {
	return parseDuration(c.PollInterval, defaultLogPollInterval)
}

func (c LogCollection) InitialBackfillDuration() (time.Duration, error) {
	return parseDuration(c.InitialBackfill, defaultLogInitialBackfill)
}

func (c LogCollection) BatchIntervalDuration() (time.Duration, error) {
	return parseDuration(c.BatchInterval, defaultLogBatchInterval)
}

func ReadBootID(path string) (string, error) {
	path = filepath.Clean(strings.TrimSpace(path))
	if !filepath.IsAbs(path) {
		return "", ErrInvalidConfig
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect Agent boot ID: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: control.boot_id_file", ErrInvalidConfig)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read Agent boot ID: %w", err)
	}
	defer func() { _ = file.Close() }()
	value, err := io.ReadAll(io.LimitReader(file, 257))
	if err != nil {
		return "", fmt.Errorf("read Agent boot ID: %w", err)
	}
	if len(value) > 256 {
		return "", fmt.Errorf("%w: control.boot_id_file", ErrInvalidConfig)
	}
	bootID := strings.TrimSpace(string(value))
	if !validIdentifier(bootID) {
		return "", fmt.Errorf("%w: control.boot_id_file", ErrInvalidConfig)
	}
	return bootID, nil
}

func parseDuration(value string, fallback time.Duration) (time.Duration, error) {
	if strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, ErrInvalidConfig
	}
	return duration, nil
}

func cleanAbsolutePath(value string) bool {
	trimmed := strings.TrimSpace(value)
	return trimmed != "" &&
		filepath.IsAbs(trimmed) &&
		filepath.Clean(trimmed) == trimmed &&
		!strings.ContainsRune(trimmed, '\x00')
}

func validIdentifier(value string) bool {
	if value == "" || len(value) > 128 ||
		value == "." || value == ".." || value[0] == '.' {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '-' || character == '_' || character == '.' {
			continue
		}
		return false
	}
	return true
}
