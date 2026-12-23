package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	agentconfig "github.com/owndock/owndock/internal/agent/config"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
	"github.com/owndock/owndock/internal/shared/evidencefile"
	"github.com/owndock/owndock/internal/shared/runtimeidentity"
	"github.com/owndock/owndock/internal/shared/runtimeinventory"
	"github.com/owndock/owndock/internal/shared/runtimespec"
)

const (
	organizationID  = "conformance-organization"
	hostID          = "conformance-host"
	identityID      = "conformance-identity"
	instanceID      = "conformance-instance"
	contentType     = "application/x-ndjson"
	deploymentImage = "nginx@sha256:1eff5a5f3fcf8431a0abb7eddf5471fec24e5e1905a2581aeacdb07a4479b92b"
	maximumMaterial = 1 << 20
	maximumRequest  = 64 << 10
)

type materialPaths struct {
	directory    string
	ca           string
	caKey        string
	serverBundle string
	clientCert   string
	clientKey    string
	clientBundle string
	bootID       string
	state        string
	config       string
}

type fixtureIdentity struct {
	organizationID string
	hostID         string
	identityID     string
	instanceID     string
}

func newFixtureIdentity(host, identity, instance string) (fixtureIdentity, error) {
	for _, value := range []string{host, identity, instance} {
		if value == "" || len(value) > 128 || value[0] == '.' {
			return fixtureIdentity{}, errors.New("fixture identity is invalid")
		}
		for _, character := range value {
			if character >= 'a' && character <= 'z' ||
				character >= 'A' && character <= 'Z' ||
				character >= '0' && character <= '9' ||
				character == '-' || character == '_' || character == '.' {
				continue
			}
			return fixtureIdentity{}, errors.New("fixture identity is invalid")
		}
	}
	return fixtureIdentity{
		organizationID: organizationID, hostID: host,
		identityID: identity, instanceID: instance,
	}, nil
}

type agentFrame struct {
	Type          string                       `json:"type"`
	Sequence      uint64                       `json:"sequence"`
	Hello         *agentHello                  `json:"hello,omitempty"`
	CommandResult *agentCommandResult          `json:"command_result,omitempty"`
	Terminal      *agentprotocol.TerminalFrame `json:"terminal,omitempty"`
}

type agentHello struct {
	OrganizationID  string   `json:"organization_id"`
	ManagedHostID   string   `json:"managed_host_id"`
	AgentIdentityID string   `json:"agent_identity_id"`
	InstanceID      string   `json:"instance_id"`
	BootID          string   `json:"boot_id"`
	AgentVersion    string   `json:"agent_version"`
	ProtocolVersion string   `json:"protocol_version"`
	Capabilities    []string `json:"capabilities"`
}

type agentCommandResult struct {
	CommandID    string                           `json:"command_id"`
	Status       agentprotocol.AgentCommandStatus `json:"status"`
	ErrorCode    string                           `json:"error_code,omitempty"`
	RuntimeProbe *agentRuntimeProbeResult         `json:"runtime_probe,omitempty"`
	Inventory    *agentRuntimeInventoryResult     `json:"runtime_inventory,omitempty"`
}

type agentRuntimeProbeResult struct {
	Status agentprotocol.RuntimeProbeStatus `json:"status"`
}

type agentRuntimeInventoryResult struct {
	Manifest *agentRuntimeInventoryManifest `json:"manifest,omitempty"`
	Chunk    *runtimeinventory.Chunk        `json:"chunk,omitempty"`
	Events   *runtimeinventory.EventBatch   `json:"events,omitempty"`
}

type agentRuntimeInventoryManifest struct {
	ObservationID     string                   `json:"observation_id"`
	SchemaVersion     int                      `json:"schema_version"`
	ExpectedChunks    int                      `json:"expected_chunks"`
	ExpectedResources int                      `json:"expected_resources"`
	RetentionSeconds  int                      `json:"retention_seconds"`
	Events            []runtimeinventory.Event `json:"events,omitempty"`
	EventsTruncated   bool                     `json:"events_truncated,omitempty"`
}

type serverFrame struct {
	Type                     string                         `json:"type"`
	Sequence                 uint64                         `json:"sequence"`
	SessionID                string                         `json:"session_id,omitempty"`
	ProtocolVersion          string                         `json:"protocol_version,omitempty"`
	HeartbeatIntervalSeconds int64                          `json:"heartbeat_interval_seconds,omitempty"`
	MaxFrameBytes            int                            `json:"max_frame_bytes,omitempty"`
	AcknowledgedSequence     uint64                         `json:"acknowledged_sequence,omitempty"`
	ServerTime               time.Time                      `json:"server_time,omitzero"`
	CommandID                string                         `json:"command_id,omitempty"`
	Command                  *agentprotocol.CommandDocument `json:"command,omitempty"`
	Terminal                 *agentprotocol.TerminalFrame   `json:"terminal,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fatal(errors.New("usage: agentconformance materials|identity|config|container-name|serve|serve-dual|docker-proxy|rotation-serve"))
	}
	var err error
	switch os.Args[1] {
	case "materials":
		err = runMaterials(os.Args[2:])
	case "identity":
		err = runIdentity(os.Args[2:])
	case "config":
		err = runConfig(os.Args[2:])
	case "container-name":
		err = runContainerName(os.Args[2:])
	case "serve":
		err = runServer(os.Args[2:])
	case "serve-dual":
		err = runDualServer(os.Args[2:])
	case "docker-proxy":
		err = runDockerProxy(os.Args[2:])
	case "rotation-serve":
		err = runRotationServer(os.Args[2:])
	default:
		err = errors.New("usage: agentconformance materials|identity|config|container-name|serve|serve-dual|docker-proxy|rotation-serve")
	}
	if err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	_, _ = fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func runContainerName(arguments []string) error {
	flags := flag.NewFlagSet("container-name", flag.ContinueOnError)
	var projectID, applicationID, environmentID, runtimeTargetID string
	flags.StringVar(&projectID, "project", "", "project ID")
	flags.StringVar(&applicationID, "application", "", "application ID")
	flags.StringVar(&environmentID, "environment", "", "environment ID")
	flags.StringVar(&runtimeTargetID, "runtime-target", "", "runtime target ID")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("container-name arguments are invalid")
	}
	name, err := runtimeidentity.ContainerName(
		projectID,
		applicationID,
		environmentID,
		runtimeTargetID,
	)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, name)
	return err
}

func runMaterials(arguments []string) error {
	flags := flag.NewFlagSet("materials", flag.ContinueOnError)
	var output, fixtureHostID, fixtureIdentityID, fixtureInstanceID string
	flags.StringVar(&output, "output", "", "absolute output directory")
	flags.StringVar(&fixtureHostID, "host-id", hostID, "fixture managed host ID")
	flags.StringVar(&fixtureIdentityID, "identity-id", identityID, "fixture Agent identity ID")
	flags.StringVar(&fixtureInstanceID, "instance-id", instanceID, "fixture Agent instance ID")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("materials requires --output")
	}
	paths, err := pathsFor(output)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(paths.directory, 0o700); err != nil {
		return err
	}
	directoryInfo, err := os.Lstat(paths.directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("conformance material directory must not be a symlink")
	}
	entries, err := os.ReadDir(paths.directory)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("conformance material directory must be empty")
	}
	if err := os.Mkdir(paths.state, 0o700); err != nil {
		return err
	}
	if err := writeFile(paths.bootID, []byte("conformance-boot\n"), 0o600); err != nil {
		return err
	}
	fixtureIdentity, err := newFixtureIdentity(fixtureHostID, fixtureIdentityID, fixtureInstanceID)
	if err != nil {
		return err
	}
	return generatePKI(paths, fixtureIdentity, time.Now().UTC())
}

func runIdentity(arguments []string) error {
	flags := flag.NewFlagSet("identity", flag.ContinueOnError)
	var authority, output, fixtureHostID, fixtureIdentityID, fixtureInstanceID string
	flags.StringVar(&authority, "authority", "", "absolute authority material directory")
	flags.StringVar(&output, "output", "", "absolute empty output directory")
	flags.StringVar(&fixtureHostID, "host-id", "", "fixture managed host ID")
	flags.StringVar(&fixtureIdentityID, "identity-id", identityID, "fixture Agent identity ID")
	flags.StringVar(&fixtureInstanceID, "instance-id", instanceID, "fixture Agent instance ID")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("identity arguments are invalid")
	}
	authorityPaths, err := pathsFor(authority)
	if err != nil {
		return err
	}
	outputPaths, err := pathsFor(output)
	if err != nil || authorityPaths.directory == outputPaths.directory {
		return errors.New("identity output must differ from its authority")
	}
	identity, err := newFixtureIdentity(fixtureHostID, fixtureIdentityID, fixtureInstanceID)
	if err != nil {
		return err
	}
	if err := initializeMaterialDirectory(outputPaths); err != nil {
		return err
	}
	caCertificate, caPrivate, caPEM, err := loadRotationIssuer(authorityPaths)
	if err != nil {
		return err
	}
	defer clearBytes(caPrivate)
	defer clearBytes(caPEM)
	if err := writeFile(outputPaths.ca, caPEM, 0o644); err != nil {
		return err
	}
	return issueFixtureClientIdentity(
		outputPaths, identity, big.NewInt(5), caCertificate, caPrivate, time.Now().UTC(),
	)
}

func initializeMaterialDirectory(paths materialPaths) error {
	if err := os.MkdirAll(paths.directory, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(paths.directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("conformance material directory must be a real directory")
	}
	entries, err := os.ReadDir(paths.directory)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("conformance material directory must be empty")
	}
	if err := os.Mkdir(paths.state, 0o700); err != nil {
		return err
	}
	return writeFile(paths.bootID, []byte("conformance-boot\n"), 0o600)
}

func runConfig(arguments []string) error {
	flags := flag.NewFlagSet("config", flag.ContinueOnError)
	var output, endpoint, dockerSocket, fixtureHostID, fixtureIdentityID, fixtureInstanceID string
	var enableRotation, deploymentCapabilities, inventoryCapabilities, terminalCapabilities bool
	flags.StringVar(&output, "output", "", "absolute material directory")
	flags.StringVar(&endpoint, "endpoint", "", "Agent control HTTPS endpoint")
	flags.StringVar(&dockerSocket, "docker-socket", "/var/run/docker.sock", "absolute Docker Engine Unix socket")
	flags.BoolVar(&enableRotation, "enable-rotation", false, "enable immediate conformance rotation")
	flags.BoolVar(&deploymentCapabilities, "deployment-capabilities", false, "enable deployment command capabilities")
	flags.BoolVar(&inventoryCapabilities, "inventory-capabilities", false, "enable runtime inventory capabilities")
	flags.BoolVar(&terminalCapabilities, "terminal-capabilities", false, "enable container terminal capability")
	flags.StringVar(&fixtureHostID, "host-id", hostID, "fixture managed host ID")
	flags.StringVar(&fixtureIdentityID, "identity-id", identityID, "fixture Agent identity ID")
	flags.StringVar(&fixtureInstanceID, "instance-id", instanceID, "fixture Agent instance ID")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("config requires --output and --endpoint")
	}
	paths, err := pathsFor(output)
	if err != nil {
		return err
	}
	fixtureIdentity, err := newFixtureIdentity(fixtureHostID, fixtureIdentityID, fixtureInstanceID)
	if err != nil {
		return err
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() != "127.0.0.1" ||
		parsed.Path != "/api/v1/agent/connect" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("conformance endpoint is invalid")
	}
	if !filepath.IsAbs(dockerSocket) || filepath.Clean(dockerSocket) != dockerSocket ||
		len(dockerSocket) > 4096 || strings.ContainsRune(dockerSocket, '\x00') {
		return errors.New("conformance Docker socket path is invalid")
	}
	for _, required := range []string{
		paths.ca, paths.clientCert, paths.clientKey, paths.bootID,
	} {
		if _, err := regularFile(required); err != nil {
			return err
		}
	}
	config := agentconfig.Defaults()
	config.Control.Endpoint = endpoint
	config.Control.OrganizationID = fixtureIdentity.organizationID
	config.Control.ManagedHostID = fixtureIdentity.hostID
	config.Control.IdentityID = fixtureIdentity.identityID
	config.Control.InstanceID = fixtureIdentity.instanceID
	config.Control.BootIDFile = paths.bootID
	config.Control.CACertificateFile = paths.ca
	if enableRotation {
		config.Control.ClientCertificateFile = paths.clientBundle
		config.Control.ClientPrivateKeyFile = paths.clientBundle
	} else {
		config.Control.ClientCertificateFile = paths.clientCert
		config.Control.ClientPrivateKeyFile = paths.clientKey
	}
	config.Control.ReconnectMinimum = "100ms"
	config.Control.ReconnectMaximum = "500ms"
	config.Control.ReconnectStableAfter = "1s"
	config.Control.Capabilities = conformanceCapabilities(
		deploymentCapabilities,
		inventoryCapabilities,
		terminalCapabilities,
	)
	config.Runtime.DockerSocket = dockerSocket
	config.Runtime.StateDirectory = paths.state
	config.CertificateRotation.Enabled = enableRotation
	if enableRotation {
		// Fixture certificates have 12h remaining and a 13h lifetime.
		// A window >= lifetime would trigger the half-life safeguard.
		config.CertificateRotation.RenewBefore = "12h30m"
		config.CertificateRotation.RetryDelay = "1m"
		config.CertificateRotation.RequestTimeout = "2s"
	}
	value, err := agentconfig.MarshalYAML(config)
	if err != nil {
		return err
	}
	return writeFile(paths.config, value, 0o600)
}

func runServer(arguments []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	var listen, materialDirectory, readyFile, resultFile string
	var fixtureHostID, fixtureIdentityID, fixtureInstanceID string
	var timeout time.Duration
	var expectedClientSerial int64
	flags.StringVar(&listen, "listen", "127.0.0.1:0", "loopback listen address")
	flags.StringVar(&materialDirectory, "materials", "", "absolute material directory")
	flags.StringVar(&readyFile, "ready-file", "", "absolute endpoint output file")
	flags.StringVar(&resultFile, "result-file", "", "absolute result output file")
	flags.Int64Var(&expectedClientSerial, "expected-client-serial", 0, "optional exact client certificate serial")
	flags.StringVar(&fixtureHostID, "host-id", hostID, "fixture managed host ID")
	flags.StringVar(&fixtureIdentityID, "identity-id", identityID, "fixture Agent identity ID")
	flags.StringVar(&fixtureInstanceID, "instance-id", instanceID, "fixture Agent instance ID")
	flags.DurationVar(&timeout, "timeout", 30*time.Second, "one-shot conformance timeout")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || timeout <= 0 {
		return errors.New("serve arguments are invalid")
	}
	paths, err := pathsFor(materialDirectory)
	if err != nil {
		return err
	}
	fixtureIdentity, err := newFixtureIdentity(fixtureHostID, fixtureIdentityID, fixtureInstanceID)
	if err != nil {
		return err
	}
	readyFile, err = cleanAbsoluteOutput(readyFile)
	if err != nil {
		return err
	}
	resultFile, err = cleanAbsoluteOutput(resultFile)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(listen, "127.0.0.1:") {
		return errors.New("conformance server must listen on IPv4 loopback")
	}
	serverPEM, err := evidencefile.ReadRegular(paths.serverBundle, "conformance server bundle", true, maximumMaterial)
	if err != nil {
		return err
	}
	serverCertificate, err := tls.X509KeyPair(serverPEM, serverPEM)
	clearBytes(serverPEM)
	if err != nil {
		return err
	}
	caPEM, err := evidencefile.ReadRegular(paths.ca, "conformance CA certificate", false, maximumMaterial)
	if err != nil {
		return err
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(caPEM) {
		return errors.New("parse conformance CA")
	}
	listener, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	endpoint := "https://" + listener.Addr().String() + "/api/v1/agent/connect"
	if err := writeFile(readyFile, []byte(endpoint+"\n"), 0o600); err != nil {
		return err
	}

	completed := make(chan error, 1)
	handler := &conformanceHandler{
		resultFile: resultFile, completed: completed,
		expectedClientSerial: expectedClientSerial, identity: fixtureIdentity,
	}
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler:           handler,
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCertificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientRoots,
		NextProtos:   []string{"http/1.1"},
	})
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(tlsListener) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-completed:
		shutdownContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownContext)
		if err != nil {
			return err
		}
	case err := <-serveDone:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-timer.C:
		_ = server.Close()
		return errors.New("Agent conformance timed out")
	}
	return nil
}

func runDualServer(arguments []string) error {
	flags := flag.NewFlagSet("serve-dual", flag.ContinueOnError)
	var listen, materialDirectory, readyFile, resultA, resultB string
	var hostA, hostB, fixtureIdentityID, fixtureInstanceID, onlyHost, runtimeProbe string
	var commandSuffix, deploymentCommand, deploymentContainer, deploymentResult, inventoryCommand string
	var terminalContainer, terminalDeploymentID string
	var inventoryEventIDA, inventoryEventIDB, inventoryResult string
	var inventoryEventSinceA, inventoryEventSinceB string
	var deploymentCapabilities, inventoryCapabilities, inventoryEventsTruncated, terminalCapabilities bool
	var terminalBackpressure bool
	var terminalInputFlood bool
	var deploymentSequence uint64
	var terminalCutoverSequence uint64
	var timeout time.Duration
	flags.StringVar(&listen, "listen", "127.0.0.1:0", "loopback listen address")
	flags.StringVar(&materialDirectory, "materials", "", "authority material directory")
	flags.StringVar(&readyFile, "ready-file", "", "absolute endpoint output file")
	flags.StringVar(&resultA, "result-a", "", "Host A result output file")
	flags.StringVar(&resultB, "result-b", "", "Host B result output file")
	flags.StringVar(&hostA, "host-a", "conformance-host-a", "first managed host ID")
	flags.StringVar(&hostB, "host-b", "conformance-host-b", "second managed host ID")
	flags.StringVar(&fixtureIdentityID, "identity-id", identityID, "fixture Agent identity ID")
	flags.StringVar(&fixtureInstanceID, "instance-id", instanceID, "fixture Agent instance ID")
	flags.StringVar(&onlyHost, "only-host", "", "temporarily accept only this Host")
	flags.StringVar(&runtimeProbe, "runtime-probe", "expired", "expected runtime probe result: expired, ready, or unreachable")
	flags.StringVar(&commandSuffix, "command-suffix", "", "optional unique command ID suffix")
	flags.StringVar(&deploymentCommand, "deployment-command", "", "optional deployment command kind")
	flags.StringVar(&deploymentContainer, "deployment-container", "owndock-conformance", "stable deployment container name")
	flags.StringVar(&deploymentResult, "deployment-result", "succeeded", "expected deployment result: succeeded or stale_execution")
	flags.Uint64Var(&deploymentSequence, "deployment-sequence", 1, "deployment cutover sequence")
	flags.BoolVar(&deploymentCapabilities, "deployment-capabilities", false, "expect deployment command capabilities")
	flags.StringVar(&inventoryCommand, "inventory-command", "", "optional runtime inventory command kind")
	flags.StringVar(&inventoryEventIDA, "inventory-event-id-a", "", "expected Host A Docker event runtime ID")
	flags.StringVar(&inventoryEventIDB, "inventory-event-id-b", "", "expected Host B Docker event runtime ID")
	flags.StringVar(&inventoryEventSinceA, "inventory-event-since-a", "", "Host A Docker event inclusive cursor")
	flags.StringVar(&inventoryEventSinceB, "inventory-event-since-b", "", "Host B Docker event inclusive cursor")
	flags.StringVar(&inventoryResult, "inventory-result", "succeeded", "expected inventory result: succeeded or unavailable")
	flags.BoolVar(&inventoryEventsTruncated, "inventory-events-truncated", false, "expect a truncated inventory Event batch")
	flags.BoolVar(&inventoryCapabilities, "inventory-capabilities", false, "expect runtime inventory capabilities")
	flags.BoolVar(&terminalCapabilities, "terminal-capabilities", false, "expect container terminal capability")
	flags.StringVar(&terminalContainer, "terminal-container", "", "optional canonical container terminal target")
	flags.StringVar(&terminalDeploymentID, "terminal-deployment-id", "", "container terminal deployment ID")
	flags.Uint64Var(&terminalCutoverSequence, "terminal-cutover-sequence", 0, "container terminal cutover sequence")
	flags.BoolVar(&terminalBackpressure, "terminal-output-backpressure", false, "stop consuming flooding terminal output")
	flags.BoolVar(&terminalInputFlood, "terminal-input-backpressure", false, "flood a blocked terminal input")
	flags.DurationVar(&timeout, "timeout", 30*time.Second, "conformance timeout")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || timeout <= 0 ||
		hostA == hostB || onlyHost != "" && onlyHost != hostA && onlyHost != hostB ||
		runtimeProbe != "expired" && runtimeProbe != "ready" && runtimeProbe != "unreachable" ||
		commandSuffix != "" && !validCommandSuffix(commandSuffix) ||
		!validConformanceDeploymentCommand(deploymentCommand) ||
		deploymentCommand != "" && !deploymentCapabilities ||
		deploymentResult != "succeeded" && deploymentResult != "stale_execution" ||
		deploymentSequence == 0 ||
		deploymentResult == "stale_execution" &&
			deploymentCommand != string(agentprotocol.AgentCommandDeploymentActivate) ||
		!validConformanceInventoryCommand(inventoryCommand) ||
		inventoryCommand != "" && !inventoryCapabilities ||
		inventoryResult != "succeeded" && inventoryResult != "unavailable" ||
		inventoryResult == "unavailable" &&
			inventoryCommand != string(agentprotocol.AgentCommandInventoryEvents) ||
		inventoryResult != "succeeded" && inventoryEventsTruncated ||
		inventoryCommand == string(agentprotocol.AgentCommandInventoryEvents) &&
			(!validConformanceRuntimeID(inventoryEventIDA) ||
				!validConformanceRuntimeID(inventoryEventIDB) ||
				inventoryEventIDA == inventoryEventIDB) ||
		inventoryCommand != string(agentprotocol.AgentCommandInventoryEvents) &&
			(inventoryEventIDA != "" || inventoryEventIDB != "" || inventoryEventsTruncated) ||
		deploymentCommand != "" && inventoryCommand != "" ||
		terminalContainer != "" && (!terminalCapabilities || onlyHost == "" ||
			deploymentCommand != "" || inventoryCommand != "" ||
			terminalDeploymentID == "" || terminalCutoverSequence == 0) ||
		terminalContainer == "" && (terminalDeploymentID != "" || terminalCutoverSequence != 0 ||
			terminalBackpressure || terminalInputFlood) ||
		terminalBackpressure && terminalInputFlood {
		return errors.New("serve-dual arguments are invalid")
	}
	eventSinceA, eventSinceB, err := parseInventoryEventCursors(
		inventoryCommand,
		inventoryEventSinceA,
		inventoryEventSinceB,
	)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(listen, "127.0.0.1:") {
		return errors.New("dual conformance server must listen on IPv4 loopback")
	}
	if deploymentCommand != "" &&
		(deploymentContainer == "" || len(deploymentContainer) > 128) {
		return errors.New("dual conformance deployment container is invalid")
	}
	identityA, err := newFixtureIdentity(hostA, fixtureIdentityID, fixtureInstanceID)
	if err != nil {
		return err
	}
	identityB, err := newFixtureIdentity(hostB, fixtureIdentityID, fixtureInstanceID)
	if err != nil {
		return err
	}
	paths, err := pathsFor(materialDirectory)
	if err != nil {
		return err
	}
	for target, value := range map[string]*string{
		"ready": &readyFile, "result-a": &resultA, "result-b": &resultB,
	} {
		cleaned, cleanErr := cleanAbsoluteOutput(*value)
		if cleanErr != nil {
			return fmt.Errorf("%s output: %w", target, cleanErr)
		}
		*value = cleaned
	}
	serverPEM, err := evidencefile.ReadRegular(paths.serverBundle, "conformance server bundle", true, maximumMaterial)
	if err != nil {
		return err
	}
	serverCertificate, err := tls.X509KeyPair(serverPEM, serverPEM)
	clearBytes(serverPEM)
	if err != nil {
		return err
	}
	caPEM, err := evidencefile.ReadRegular(paths.ca, "conformance CA certificate", false, maximumMaterial)
	if err != nil {
		return err
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(caPEM) {
		return errors.New("parse dual conformance CA")
	}
	listener, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	endpoint := "https://" + listener.Addr().String() + "/api/v1/agent/connect"
	if err := writeFile(readyFile, []byte(endpoint+"\n"), 0o600); err != nil {
		return err
	}
	completed := make(chan error, 1)
	runtimeDeadline := time.Time{}
	if runtimeProbe != "expired" || deploymentCommand != "" || inventoryCommand != "" {
		runtimeDeadline = time.Now().Add(timeout + 30*time.Second).UTC()
	}
	handler := &dualConformanceHandler{
		identities: map[string]fixtureIdentity{hostA: identityA, hostB: identityB},
		results:    map[string]string{hostA: resultA, hostB: resultB},
		onlyHost:   onlyHost, runtimeProbe: runtimeProbe,
		commandSuffix:            commandSuffix,
		runtimeDeadline:          runtimeDeadline,
		deploymentCommand:        deploymentCommand,
		deploymentContainer:      deploymentContainer,
		deploymentResult:         deploymentResult,
		deploymentSequence:       deploymentSequence,
		deploymentCapabilities:   deploymentCapabilities,
		terminalCapabilities:     terminalCapabilities,
		terminalContainer:        terminalContainer,
		terminalDeploymentID:     terminalDeploymentID,
		terminalCutoverSequence:  terminalCutoverSequence,
		terminalBackpressure:     terminalBackpressure,
		terminalInputFlood:       terminalInputFlood,
		inventoryCommand:         inventoryCommand,
		inventoryCapabilities:    inventoryCapabilities,
		inventoryResult:          inventoryResult,
		inventoryEventsTruncated: inventoryEventsTruncated,
		inventoryEventIDs: map[string]string{
			hostA: inventoryEventIDA,
			hostB: inventoryEventIDB,
		},
		inventoryEventSince: map[string]time.Time{
			hostA: eventSinceA,
			hostB: eventSinceB,
		},
		states: make(map[string]bool), inflight: make(map[string]bool),
		completed: completed,
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots,
		NextProtos: []string{"http/1.1"},
	})
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(tlsListener) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case result := <-completed:
		shutdownContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownContext)
		return result
	case serveErr := <-serveDone:
		if !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return nil
	case <-timer.C:
		_ = server.Close()
		return errors.New("dual Agent conformance timed out")
	}
}

type dualConformanceHandler struct {
	identities               map[string]fixtureIdentity
	results                  map[string]string
	onlyHost                 string
	runtimeProbe             string
	commandSuffix            string
	runtimeDeadline          time.Time
	deploymentCommand        string
	deploymentContainer      string
	deploymentResult         string
	deploymentSequence       uint64
	deploymentCapabilities   bool
	terminalCapabilities     bool
	terminalContainer        string
	terminalDeploymentID     string
	terminalCutoverSequence  uint64
	terminalBackpressure     bool
	terminalInputFlood       bool
	inventoryCommand         string
	inventoryCapabilities    bool
	inventoryResult          string
	inventoryEventsTruncated bool
	inventoryEventIDs        map[string]string
	inventoryEventSince      map[string]time.Time
	states                   map[string]bool
	inflight                 map[string]bool
	completed                chan<- error
	mu                       sync.Mutex
	once                     sync.Once
}

func (handler *dualConformanceHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	host, identity := handler.matchIdentity(request)
	if host == "" {
		http.Error(writer, "unknown Agent identity", http.StatusUnauthorized)
		handler.once.Do(func() { handler.completed <- errors.New("unknown dual Agent identity") })
		return
	}
	if handler.onlyHost != "" && host != handler.onlyHost {
		if err := rejectAgentStream(writer, request, identity); err != nil {
			handler.once.Do(func() { handler.completed <- err })
		}
		return
	}
	if !handler.claimHost(host) {
		// Fail-closed terminal scenarios intentionally make the Agent reconnect.
		// Do not let that replacement stream race the original request's result
		// write and complete the one-shot fixture first.
		_ = rejectAgentStream(writer, request, identity)
		return
	}
	child := &conformanceHandler{
		resultFile: handler.results[host], identity: identity,
		runtimeProbe: handler.runtimeProbe, commandSuffix: handler.commandSuffix,
		runtimeDeadline:          handler.runtimeDeadline,
		deploymentCommand:        handler.deploymentCommand,
		deploymentContainer:      handler.deploymentContainer,
		deploymentResult:         handler.deploymentResult,
		deploymentSequence:       handler.deploymentSequence,
		deploymentCapabilities:   handler.deploymentCapabilities,
		terminalCapabilities:     handler.terminalCapabilities,
		terminalContainer:        handler.terminalContainer,
		terminalDeploymentID:     handler.terminalDeploymentID,
		terminalCutoverSequence:  handler.terminalCutoverSequence,
		terminalBackpressure:     handler.terminalBackpressure,
		terminalInputFlood:       handler.terminalInputFlood,
		inventoryCommand:         handler.inventoryCommand,
		inventoryCapabilities:    handler.inventoryCapabilities,
		inventoryResult:          handler.inventoryResult,
		inventoryEventsTruncated: handler.inventoryEventsTruncated,
		inventoryEventID:         handler.inventoryEventIDs[host],
		inventoryEventSince:      handler.inventoryEventSince[host],
		inventoryForbiddenID:     handler.inventoryEventIDs[otherFixtureHost(handler.identities, host)],
	}
	err := child.handle(writer, request)
	finished := handler.finishHost(host, err == nil)
	if err != nil {
		handler.once.Do(func() { handler.completed <- err })
		return
	}
	if finished {
		handler.once.Do(func() { handler.completed <- nil })
	}
}

func (handler *dualConformanceHandler) claimHost(host string) bool {
	handler.mu.Lock()
	defer handler.mu.Unlock()
	if handler.states[host] || handler.inflight[host] {
		return false
	}
	handler.inflight[host] = true
	return true
}

func (handler *dualConformanceHandler) finishHost(host string, succeeded bool) bool {
	handler.mu.Lock()
	defer handler.mu.Unlock()
	delete(handler.inflight, host)
	if !succeeded {
		return false
	}
	handler.states[host] = true
	required := len(handler.identities)
	if handler.onlyHost != "" {
		required = 1
	}
	return len(handler.states) == required
}

func rejectAgentStream(
	writer http.ResponseWriter,
	request *http.Request,
	identity fixtureIdentity,
) error {
	if request.Method != http.MethodPost || request.URL.Path != "/api/v1/agent/connect" ||
		request.Header.Get("Content-Type") != contentType {
		return errors.New("invalid partitioned Agent request")
	}
	controller := http.NewResponseController(writer)
	if err := controller.EnableFullDuplex(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(request.Body)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	if !scanner.Scan() {
		return errors.New("partitioned Agent hello is missing")
	}
	var frame agentFrame
	if err := decodeStrict(scanner.Bytes(), &frame); err != nil ||
		frame.Type != "hello" || frame.Sequence != 1 || frame.Hello == nil ||
		frame.Hello.OrganizationID != identity.organizationID ||
		frame.Hello.ManagedHostID != identity.hostID ||
		frame.Hello.AgentIdentityID != identity.identityID ||
		frame.Hello.InstanceID != identity.instanceID {
		return errors.New("partitioned Agent hello identity is invalid")
	}
	http.Error(writer, "Agent temporarily unavailable", http.StatusServiceUnavailable)
	return controller.Flush()
}

func (handler *dualConformanceHandler) matchIdentity(request *http.Request) (string, fixtureIdentity) {
	if request.TLS == nil || len(request.TLS.VerifiedChains) == 0 ||
		len(request.TLS.PeerCertificates) == 0 || len(request.TLS.PeerCertificates[0].URIs) != 1 {
		return "", fixtureIdentity{}
	}
	actual := request.TLS.PeerCertificates[0].URIs[0].String()
	for host, identity := range handler.identities {
		if actual == fixtureIdentityURI(identity) {
			return host, identity
		}
	}
	return "", fixtureIdentity{}
}

func fixtureIdentityURI(identity fixtureIdentity) string {
	return "spiffe://owndock/organizations/" + identity.organizationID +
		"/managed-hosts/" + identity.hostID + "/agents/" + identity.identityID +
		"/instances/" + identity.instanceID
}

func runDockerProxy(arguments []string) error {
	flags := flag.NewFlagSet("docker-proxy", flag.ContinueOnError)
	var listen, upstream, readyFile string
	flags.StringVar(&listen, "listen", "", "absolute Unix socket path")
	flags.StringVar(&upstream, "upstream", "", "loopback Docker Engine TCP address")
	flags.StringVar(&readyFile, "ready-file", "", "absolute readiness output file")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("docker-proxy arguments are invalid")
	}
	if !filepath.IsAbs(listen) || filepath.Clean(listen) != listen || len(listen) > 100 {
		return errors.New("docker-proxy Unix socket path is invalid")
	}
	host, port, err := net.SplitHostPort(upstream)
	if err != nil || port == "" {
		return errors.New("docker-proxy upstream address is invalid")
	}
	address := net.ParseIP(host)
	if address == nil || !address.IsLoopback() {
		return errors.New("docker-proxy upstream must use a loopback IP address")
	}
	readyFile, err = cleanAbsoluteOutput(readyFile)
	if err != nil {
		return fmt.Errorf("docker-proxy ready output: %w", err)
	}
	parent, err := os.Lstat(filepath.Dir(listen))
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return errors.New("docker-proxy socket directory must be a real directory")
	}
	if _, err := os.Lstat(listen); !errors.Is(err, os.ErrNotExist) {
		return errors.New("docker-proxy Unix socket path already exists")
	}
	listener, err := net.Listen("unix", listen)
	if err != nil {
		return err
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(listen)
	}()
	if err := os.Chmod(listen, 0o600); err != nil {
		return err
	}
	if err := writeFile(readyFile, []byte(listen+"\n"), 0o600); err != nil {
		return err
	}
	for {
		local, err := listener.Accept()
		if err != nil {
			return err
		}
		go proxyDockerConnection(local, upstream)
	}
}

func proxyDockerConnection(local net.Conn, upstream string) {
	remote, err := net.DialTimeout("tcp", upstream, 5*time.Second)
	if err != nil {
		_ = local.Close()
		return
	}
	var closeOnce sync.Once
	closeBoth := func() {
		_ = local.Close()
		_ = remote.Close()
	}
	copyDone := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, local)
		copyDone <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(local, remote)
		copyDone <- struct{}{}
	}()
	<-copyDone
	closeOnce.Do(closeBoth)
}

type rotationRequest struct {
	RotationID string `json:"rotation_id"`
	CSRPEM     string `json:"csr_pem"`
}

type rotationResponse struct {
	AgentIdentityID      string    `json:"agent_identity_id"`
	ManagedHostID        string    `json:"managed_host_id"`
	RotationID           string    `json:"rotation_id"`
	CertificatePEM       string    `json:"certificate_pem"`
	CACertificatePEM     string    `json:"ca_certificate_pem"`
	CertificateExpiresAt time.Time `json:"certificate_expires_at"`
}

func runRotationServer(arguments []string) error {
	flags := flag.NewFlagSet("rotation-serve", flag.ContinueOnError)
	var listen, materialDirectory, readyFile, requestFile, expectedRequestFile, mode string
	var timeout time.Duration
	flags.StringVar(&listen, "listen", "127.0.0.1:0", "loopback listen address")
	flags.StringVar(&materialDirectory, "materials", "", "absolute material directory")
	flags.StringVar(&readyFile, "ready-file", "", "absolute endpoint output file")
	flags.StringVar(&requestFile, "request-file", "", "absolute canonical request output file")
	flags.StringVar(&expectedRequestFile, "expected-request-file", "", "exact prior request for recovery")
	flags.StringVar(&mode, "mode", "", "drop or respond")
	flags.DurationVar(&timeout, "timeout", 30*time.Second, "one-shot conformance timeout")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || timeout <= 0 ||
		mode != "drop" && mode != "respond" || mode == "respond" && expectedRequestFile == "" {
		return errors.New("rotation-serve arguments are invalid")
	}
	if !strings.HasPrefix(listen, "127.0.0.1:") {
		return errors.New("rotation conformance server must listen on IPv4 loopback")
	}
	paths, err := pathsFor(materialDirectory)
	if err != nil {
		return err
	}
	readyFile, err = cleanAbsoluteOutput(readyFile)
	if err != nil {
		return err
	}
	requestFile, err = cleanAbsoluteOutput(requestFile)
	if err != nil {
		return err
	}
	if expectedRequestFile != "" {
		expectedRequestFile, err = cleanAbsoluteInput(expectedRequestFile)
		if err != nil {
			return err
		}
	}
	serverPEM, err := evidencefile.ReadRegular(paths.serverBundle, "conformance server bundle", true, maximumMaterial)
	if err != nil {
		return err
	}
	serverCertificate, err := tls.X509KeyPair(serverPEM, serverPEM)
	clearBytes(serverPEM)
	if err != nil {
		return err
	}
	caCertificate, caPrivate, caPEM, err := loadRotationIssuer(paths)
	if err != nil {
		return err
	}
	defer clearBytes(caPrivate)
	defer clearBytes(caPEM)
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(caPEM) {
		return errors.New("parse rotation conformance CA")
	}
	listener, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	endpoint := "https://" + listener.Addr().String() + "/api/v1/agent/connect"
	if err := writeFile(readyFile, []byte(endpoint+"\n"), 0o600); err != nil {
		return err
	}
	completed := make(chan error, 1)
	handler := &rotationHandler{
		mode: mode, requestFile: requestFile, expectedRequestFile: expectedRequestFile,
		caCertificate: caCertificate, caPrivate: caPrivate, caPEM: caPEM,
		completed: completed,
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots,
		NextProtos: []string{"http/1.1"},
	})
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(tlsListener) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case result := <-completed:
		shutdownContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownContext)
		return result
	case serveErr := <-serveDone:
		if !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return nil
	case <-timer.C:
		_ = server.Close()
		return errors.New("Agent rotation conformance timed out")
	}
}

type rotationHandler struct {
	mode                string
	requestFile         string
	expectedRequestFile string
	caCertificate       *x509.Certificate
	caPrivate           ed25519.PrivateKey
	caPEM               []byte
	completed           chan<- error
	once                sync.Once
}

func (handler *rotationHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path == "/api/v1/agent/connect" {
		http.Error(writer, "control stream unavailable during rotation fixture", http.StatusServiceUnavailable)
		return
	}
	if request.URL.Path != "/api/v1/agent/certificate:rotate" {
		http.NotFound(writer, request)
		return
	}
	err := handler.handle(writer, request)
	handler.once.Do(func() { handler.completed <- err })
}

func (handler *rotationHandler) handle(writer http.ResponseWriter, request *http.Request) error {
	if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" ||
		request.URL.RawQuery != "" || request.TLS == nil || len(request.TLS.VerifiedChains) == 0 {
		return errors.New("invalid Agent rotation request metadata")
	}
	peer := request.TLS.PeerCertificates[0]
	expectedURI := "spiffe://owndock/organizations/" + organizationID +
		"/managed-hosts/" + hostID + "/agents/" + identityID +
		"/instances/" + instanceID
	if peer.SerialNumber == nil || !peer.SerialNumber.IsInt64() || peer.SerialNumber.Int64() != 3 ||
		len(peer.URIs) != 1 || peer.URIs[0].String() != expectedURI {
		return errors.New("rotation was not authenticated by the original Agent certificate")
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, 64*1024+1))
	if err != nil || len(body) == 0 || len(body) > 64*1024 {
		return errors.New("invalid Agent rotation request body")
	}
	defer clearBytes(body)
	var input rotationRequest
	if err := decodeStrict(body, &input); err != nil || input.RotationID == "" ||
		len(input.RotationID) > 128 || len(input.CSRPEM) == 0 || len(input.CSRPEM) > 16*1024 {
		return errors.New("invalid Agent rotation request")
	}
	canonical, err := json.Marshal(input)
	if err != nil {
		return err
	}
	defer clearBytes(canonical)
	if handler.expectedRequestFile != "" {
		expected, readErr := evidencefile.ReadRegular(
			handler.expectedRequestFile,
			"expected rotation request",
			true,
			maximumRequest,
		)
		if readErr != nil {
			return readErr
		}
		defer clearBytes(expected)
		if !bytes.Equal(expected, canonical) {
			return errors.New("recovered rotation changed its rotation ID or CSR")
		}
	}
	if err := writeFile(handler.requestFile, canonical, 0o600); err != nil {
		return err
	}
	if handler.mode == "drop" {
		hijacker, ok := writer.(http.Hijacker)
		if !ok {
			return errors.New("rotation response connection cannot be interrupted")
		}
		connection, _, err := hijacker.Hijack()
		if err != nil {
			return err
		}
		return connection.Close()
	}
	certificatePEM, expires, err := issueRotatedCertificate(
		handler.caCertificate, handler.caPrivate, input.CSRPEM, time.Now().UTC(),
	)
	if err != nil {
		return err
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusCreated)
	return json.NewEncoder(writer).Encode(rotationResponse{
		AgentIdentityID: identityID, ManagedHostID: hostID, RotationID: input.RotationID,
		CertificatePEM: string(certificatePEM), CACertificatePEM: string(handler.caPEM),
		CertificateExpiresAt: expires,
	})
}

func loadRotationIssuer(paths materialPaths) (*x509.Certificate, ed25519.PrivateKey, []byte, error) {
	caPEM, err := evidencefile.ReadRegular(paths.ca, "conformance CA certificate", false, maximumMaterial)
	if err != nil {
		return nil, nil, nil, err
	}
	block, rest := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		clearBytes(caPEM)
		return nil, nil, nil, errors.New("invalid conformance CA certificate")
	}
	caCertificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !caCertificate.IsCA {
		clearBytes(caPEM)
		return nil, nil, nil, errors.New("invalid conformance CA certificate")
	}
	info, err := regularFile(paths.caKey)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		clearBytes(caPEM)
		return nil, nil, nil, errors.New("conformance CA key must be private")
	}
	keyPEM, err := evidencefile.ReadRegular(paths.caKey, "conformance CA key", true, maximumMaterial)
	if err != nil {
		clearBytes(caPEM)
		return nil, nil, nil, err
	}
	defer clearBytes(keyPEM)
	keyBlock, keyRest := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" || len(bytes.TrimSpace(keyRest)) != 0 {
		clearBytes(caPEM)
		return nil, nil, nil, errors.New("invalid conformance CA key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	caPrivate, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok || !caPrivate.Public().(ed25519.PublicKey).Equal(caCertificate.PublicKey) {
		clearBytes(caPEM)
		return nil, nil, nil, errors.New("conformance CA key does not match certificate")
	}
	return caCertificate, caPrivate, caPEM, nil
}

func issueRotatedCertificate(
	ca *x509.Certificate,
	caPrivate ed25519.PrivateKey,
	csrValue string,
	now time.Time,
) ([]byte, time.Time, error) {
	block, rest := pem.Decode([]byte(csrValue))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, time.Time{}, errors.New("invalid rotation CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, time.Time{}, errors.New("invalid rotation CSR")
	}
	identityURI, err := url.Parse(
		"spiffe://owndock/organizations/" + organizationID + "/managed-hosts/" + hostID +
			"/agents/" + identityID + "/instances/" + instanceID,
	)
	if err != nil {
		return nil, time.Time{}, err
	}
	expires := now.Add(30 * 24 * time.Hour).UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "OwnDock Agent Rotated Client"},
		NotBefore: now.Add(-time.Minute), NotAfter: expires,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{identityURI},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, ca, csr.PublicKey, caPrivate)
	if err != nil {
		return nil, time.Time{}, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}), expires, nil
}

type conformanceHandler struct {
	resultFile               string
	completed                chan<- error
	expectedClientSerial     int64
	identity                 fixtureIdentity
	runtimeProbe             string
	commandSuffix            string
	runtimeDeadline          time.Time
	deploymentCommand        string
	deploymentContainer      string
	deploymentResult         string
	deploymentSequence       uint64
	deploymentCapabilities   bool
	terminalCapabilities     bool
	terminalContainer        string
	terminalDeploymentID     string
	terminalCutoverSequence  uint64
	terminalBackpressure     bool
	terminalInputFlood       bool
	inventoryCommand         string
	inventoryCapabilities    bool
	inventoryResult          string
	inventoryEventsTruncated bool
	inventoryEventID         string
	inventoryEventSince      time.Time
	inventoryForbiddenID     string
	once                     sync.Once
}

func (h *conformanceHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	err := h.handle(writer, request)
	h.once.Do(func() { h.completed <- err })
}

func (h *conformanceHandler) handle(writer http.ResponseWriter, request *http.Request) error {
	if request.Method != http.MethodPost || request.URL.Path != "/api/v1/agent/connect" ||
		request.Header.Get("Content-Type") != contentType || request.TLS == nil ||
		len(request.TLS.VerifiedChains) == 0 {
		http.Error(writer, "invalid conformance request", http.StatusBadRequest)
		return errors.New("invalid Agent conformance request")
	}
	peer := request.TLS.PeerCertificates[0]
	expectedURI := "spiffe://owndock/organizations/" + h.identity.organizationID +
		"/managed-hosts/" + h.identity.hostID + "/agents/" + h.identity.identityID +
		"/instances/" + h.identity.instanceID
	if len(peer.URIs) != 1 || peer.URIs[0].String() != expectedURI {
		http.Error(writer, "invalid conformance identity", http.StatusUnauthorized)
		return errors.New("Agent conformance certificate identity is invalid")
	}
	if h.expectedClientSerial > 0 &&
		(peer.SerialNumber == nil || !peer.SerialNumber.IsInt64() ||
			peer.SerialNumber.Int64() != h.expectedClientSerial) {
		http.Error(writer, "invalid conformance certificate serial", http.StatusUnauthorized)
		return errors.New("Agent conformance certificate serial is invalid")
	}
	controller := http.NewResponseController(writer)
	if err := controller.EnableFullDuplex(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(request.Body)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	if !scanner.Scan() {
		return errors.New("Agent hello is missing")
	}
	var helloFrame agentFrame
	if err := decodeStrict(scanner.Bytes(), &helloFrame); err != nil {
		return fmt.Errorf("decode Agent hello: %w", err)
	}
	if helloFrame.Type != "hello" || helloFrame.Sequence != 1 || helloFrame.Hello == nil {
		return errors.New("Agent hello shape is invalid")
	}
	hello := helloFrame.Hello
	expectedCapabilities := conformanceCapabilities(
		h.deploymentCapabilities,
		h.inventoryCapabilities,
		h.terminalCapabilities,
	)
	if hello.OrganizationID != h.identity.organizationID || hello.ManagedHostID != h.identity.hostID ||
		hello.AgentIdentityID != h.identity.identityID || hello.InstanceID != h.identity.instanceID ||
		hello.BootID != "conformance-boot" || hello.AgentVersion == "" ||
		hello.ProtocolVersion != agentprotocol.Version ||
		!slices.Equal(hello.Capabilities, expectedCapabilities) {
		return errors.New("Agent hello identity, version, or capabilities are invalid")
	}
	writer.Header().Set("Content-Type", contentType)
	writer.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(writer)
	if err := encoder.Encode(serverFrame{
		Type: "hello_ack", Sequence: 1,
		SessionID: "conformance-session", ProtocolVersion: agentprotocol.Version,
		HeartbeatIntervalSeconds: 1, MaxFrameBytes: 64 * 1024,
		ServerTime: time.Now().UTC(),
	}); err != nil {
		return err
	}
	if err := controller.Flush(); err != nil {
		return err
	}
	if h.terminalContainer != "" {
		return h.handleContainerTerminal(
			encoder,
			controller,
			scanner,
			hello,
			peer,
		)
	}
	expectedRuntimeProbe := h.runtimeProbe
	if expectedRuntimeProbe == "" {
		expectedRuntimeProbe = "expired"
	}
	command, err := h.conformanceCommand(expectedRuntimeProbe)
	if err != nil {
		return err
	}
	if err := command.Validate(); err != nil {
		return fmt.Errorf("create Agent conformance command: %w", err)
	}
	serverSequence := uint64(2)
	if err := encoder.Encode(serverFrame{
		Type: "command", Sequence: serverSequence,
		Command: agentprotocol.NewCommandDocument(command),
	}); err != nil {
		return err
	}
	if err := controller.Flush(); err != nil {
		return err
	}
	lastAgentSequence := helloFrame.Sequence
	heartbeatReceived := false
	commandResultReceived := false
	var validatedResult agentprotocol.AgentCommandResult
	for !heartbeatReceived || !commandResultReceived {
		if !scanner.Scan() {
			return errors.New("Agent heartbeat or command result is missing")
		}
		var frame agentFrame
		if err := decodeStrict(scanner.Bytes(), &frame); err != nil {
			return fmt.Errorf("decode Agent frame: %w", err)
		}
		if frame.Sequence <= lastAgentSequence || frame.Hello != nil {
			return errors.New("Agent frame sequence or shape is invalid")
		}
		lastAgentSequence = frame.Sequence
		serverSequence++
		switch frame.Type {
		case "heartbeat":
			if frame.CommandResult != nil {
				return errors.New("Agent heartbeat shape is invalid")
			}
			heartbeatReceived = true
			if err := encoder.Encode(serverFrame{
				Type: "heartbeat_ack", Sequence: serverSequence,
				AcknowledgedSequence: frame.Sequence,
				ServerTime:           time.Now().UTC(),
			}); err != nil {
				return err
			}
		case "command_result":
			if frame.CommandResult == nil || commandResultReceived {
				return errors.New("Agent command result shape is invalid")
			}
			result := agentprotocol.AgentCommandResult{
				CommandID: frame.CommandResult.CommandID,
				Status:    frame.CommandResult.Status,
				ErrorCode: frame.CommandResult.ErrorCode,
			}
			if frame.CommandResult.RuntimeProbe != nil {
				result.RuntimeProbe = &agentprotocol.RuntimeProbeResult{
					Status: frame.CommandResult.RuntimeProbe.Status,
				}
			}
			if frame.CommandResult.Inventory != nil {
				inventory := frame.CommandResult.Inventory
				result.Inventory = &agentprotocol.RuntimeInventoryResult{
					Chunk: inventory.Chunk, Events: inventory.Events,
				}
				if inventory.Manifest != nil {
					manifest := inventory.Manifest
					result.Inventory.Manifest = &agentprotocol.RuntimeInventoryManifest{
						ObservationID:     manifest.ObservationID,
						SchemaVersion:     manifest.SchemaVersion,
						ExpectedChunks:    manifest.ExpectedChunks,
						ExpectedResources: manifest.ExpectedResources,
						RetentionSeconds:  manifest.RetentionSeconds,
						Events:            append([]runtimeinventory.Event(nil), manifest.Events...),
						EventsTruncated:   manifest.EventsTruncated,
					}
				}
			}
			if err := result.Validate(command); err != nil {
				return fmt.Errorf("Agent conformance command result is invalid: %w", err)
			}
			if !h.validConformanceResult(result, expectedRuntimeProbe) {
				return fmt.Errorf(
					"Agent conformance command result is unexpected: status=%s code=%s",
					result.Status,
					result.ErrorCode,
				)
			}
			validatedResult = result
			commandResultReceived = true
			if err := encoder.Encode(serverFrame{
				Type: "command_result_ack", Sequence: serverSequence,
				AcknowledgedSequence: frame.Sequence,
				CommandID:            command.ID,
				ServerTime:           time.Now().UTC(),
			}); err != nil {
				return err
			}
		default:
			return errors.New("Agent conformance frame type is invalid")
		}
		if err := controller.Flush(); err != nil {
			return err
		}
	}
	result := fmt.Sprintf(
		"agent_version=%s\nprotocol_version=%s\nmanaged_host_id=%s\ncertificate_serial=%s\ncommand_id=%s\ncommand_status=%s\nstatus=passed\n",
		hello.AgentVersion,
		hello.ProtocolVersion,
		hello.ManagedHostID,
		peer.SerialNumber.String(),
		command.ID,
		h.conformanceCommandStatus(expectedRuntimeProbe),
	)
	if h.inventoryCommand != "" && h.inventoryResult == "succeeded" {
		inventoryDetails, err := h.conformanceInventoryDetails(validatedResult)
		if err != nil {
			return err
		}
		result += inventoryDetails
	}
	return writeFile(h.resultFile, []byte(result), 0o600)
}

func (h *conformanceHandler) handleContainerTerminal(
	encoder *json.Encoder,
	controller *http.ResponseController,
	scanner *bufio.Scanner,
	hello *agentHello,
	peer *x509.Certificate,
) error {
	const sessionID = "conformance-container-terminal"
	open := agentprotocol.TerminalOpen{
		Kind:            agentprotocol.TerminalKindContainer,
		DeploymentID:    h.terminalDeploymentID,
		ProjectID:       "conformance-project",
		ApplicationID:   "conformance-application",
		EnvironmentID:   "conformance-environment",
		RuntimeTargetID: "conformance-target-" + h.identity.hostID,
		ContainerName:   h.terminalContainer,
		CutoverSequence: h.terminalCutoverSequence,
		Columns:         100,
		Rows:            30,
	}
	if err := open.Validate(); err != nil {
		return fmt.Errorf("create Agent conformance terminal: %w", err)
	}
	serverSequence := uint64(2)
	if err := encoder.Encode(serverFrame{
		Type: "terminal", Sequence: serverSequence,
		Terminal: &agentprotocol.TerminalFrame{
			SessionID: sessionID, Sequence: 1,
			Type: agentprotocol.TerminalFrameOpen, Open: &open,
		},
	}); err != nil {
		return err
	}
	terminalInput := terminalProbeInput(h.terminalBackpressure, h.terminalInputFlood)
	for _, outbound := range []agentprotocol.TerminalFrame{
		{
			SessionID: sessionID, Sequence: 2,
			Type: agentprotocol.TerminalFrameStdin,
			Data: terminalInput,
		},
		{
			SessionID: sessionID, Sequence: 3,
			Type:    agentprotocol.TerminalFrameResize,
			Columns: 120, Rows: 40,
		},
	} {
		serverSequence++
		frame := outbound
		if err := encoder.Encode(serverFrame{
			Type: "terminal", Sequence: serverSequence, Terminal: &frame,
		}); err != nil {
			return err
		}
	}
	if err := controller.Flush(); err != nil {
		return err
	}
	if h.terminalInputFlood {
		// Do not fill the terminal until the shell has disabled echo and canonical
		// input. Otherwise the line discipline can discard the test payload.
		if err := controller.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return err
		}
		if err := waitForBlockedTerminal(scanner, sessionID); err != nil {
			return err
		}
		if err := controller.SetReadDeadline(time.Time{}); err != nil {
			return err
		}
		disconnected := make(chan struct{})
		go func() {
			defer close(disconnected)
			for scanner.Scan() {
			}
		}()
		payload := bytes.Repeat(
			[]byte{'x'},
			agentprotocol.MaximumTerminalDataBytes,
		)
		// The proxy, Docker Engine and PTY each buffer input. A fixed 8 MiB
		// can fit entirely into Linux socket buffers on hosted machines.
		// Bound both total payload and elapsed time including blocked writes.
		deadline := time.Now().Add(20 * time.Second)
		if err := controller.SetWriteDeadline(deadline); err != nil {
			return err
		}
		const frameLimit = (64 << 20) / agentprotocol.MaximumTerminalDataBytes
	flood:
		for sequence := uint64(4); sequence < 4+frameLimit; sequence++ {
			select {
			case <-disconnected:
				break flood
			default:
			}
			serverSequence++
			frame := agentprotocol.TerminalFrame{
				SessionID: sessionID, Sequence: sequence,
				Type: agentprotocol.TerminalFrameStdin,
				Data: payload,
			}
			if err := encoder.Encode(serverFrame{
				Type: "terminal", Sequence: serverSequence, Terminal: &frame,
			}); err != nil {
				break
			}
		}
		_ = controller.Flush()
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case <-disconnected:
		case <-timer.C:
			return errors.New("Agent blocked terminal input did not close its control stream")
		}
	} else {
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		<-timer.C
	}
	result := fmt.Sprintf(
		"agent_version=%s\nprotocol_version=%s\nmanaged_host_id=%s\ncertificate_serial=%s\nterminal_session_id=%s\nterminal_status=frames_sent\nstatus=passed\n",
		hello.AgentVersion,
		hello.ProtocolVersion,
		hello.ManagedHostID,
		peer.SerialNumber.String(),
		sessionID,
	)
	return writeFile(h.resultFile, []byte(result), 0o600)
}

func (h *conformanceHandler) conformanceCommand(
	expectedRuntimeProbe string,
) (agentprotocol.AgentCommand, error) {
	if h.inventoryCommand != "" {
		if h.runtimeDeadline.IsZero() {
			return agentprotocol.AgentCommand{},
				errors.New("inventory conformance command deadline is missing")
		}
		operation := strings.TrimPrefix(h.inventoryCommand, "runtime.inventory.")
		commandID := "conformance-inventory-" + operation + "-" + h.identity.hostID
		if h.commandSuffix != "" {
			commandID += "-" + h.commandSuffix
		}
		inventory := &agentprotocol.RuntimeInventoryCommand{
			RuntimeTargetID: "conformance-target-" + h.identity.hostID,
		}
		kind := agentprotocol.AgentCommandKind(h.inventoryCommand)
		switch kind {
		case agentprotocol.AgentCommandInventoryPrepare:
			inventory.ObservationID = "conformance-observation-" + h.identity.hostID
			inventory.MaxChunkBytes = runtimeinventory.DefaultChunkBytes
		case agentprotocol.AgentCommandInventoryChunk:
			inventory.ObservationID = "conformance-observation-" + h.identity.hostID
			inventory.MaxChunkBytes = runtimeinventory.DefaultChunkBytes
			inventory.ChunkIndex = 0
		case agentprotocol.AgentCommandInventoryRelease:
			inventory.ObservationID = "conformance-observation-" + h.identity.hostID
		case agentprotocol.AgentCommandInventoryEvents:
			inventory.EventSince = h.inventoryEventSince
			if inventory.EventSince.IsZero() {
				inventory.EventSince = time.Now().UTC().Add(-5 * time.Minute)
			}
			inventory.EventWaitSeconds = 2
		default:
			return agentprotocol.AgentCommand{}, errors.New("inventory conformance kind is invalid")
		}
		return agentprotocol.AgentCommand{
			ID: commandID, Kind: kind, Deadline: h.runtimeDeadline,
			Inventory: inventory,
		}, nil
	}
	if h.deploymentCommand == "" {
		commandID := "conformance-probe-" + h.identity.hostID
		if h.commandSuffix != "" {
			commandID += "-" + h.commandSuffix
		}
		deadline := time.Unix(1, 0).UTC()
		if expectedRuntimeProbe != "expired" {
			deadline = h.runtimeDeadline
		}
		if deadline.IsZero() {
			return agentprotocol.AgentCommand{},
				errors.New("live Agent conformance command deadline is missing")
		}
		return agentprotocol.AgentCommand{
			ID: commandID, Kind: agentprotocol.AgentCommandRuntimeProbe,
			Deadline: deadline,
			RuntimeProbe: &agentprotocol.RuntimeProbeCommand{
				RuntimeTargetID: "conformance-target-" + h.identity.hostID,
			},
		}, nil
	}
	if h.runtimeDeadline.IsZero() {
		return agentprotocol.AgentCommand{},
			errors.New("deployment conformance command deadline is missing")
	}
	operation := strings.TrimPrefix(h.deploymentCommand, "deployment.")
	commandID := "conformance-deployment-" + operation + "-" + h.identity.hostID
	if h.commandSuffix != "" {
		commandID += "-" + h.commandSuffix
	}
	deploymentSequence := h.deploymentSequence
	if deploymentSequence == 0 {
		deploymentSequence = 1
	}
	deploymentID := "conformance-deployment-" + h.identity.hostID
	if deploymentSequence > 1 {
		deploymentID += fmt.Sprintf("-v%d", deploymentSequence)
	}
	deployment := agentprotocol.DeploymentCommand{
		DeploymentID:    deploymentID,
		WorkerID:        "conformance-worker",
		FencingToken:    1,
		CutoverSequence: deploymentSequence,
		RuntimeTargetID: "conformance-target-" + h.identity.hostID,
		ContainerName:   h.deploymentContainer,
	}
	kind := agentprotocol.AgentCommandKind(h.deploymentCommand)
	switch kind {
	case agentprotocol.AgentCommandDeploymentPrepare:
		deployment.ImageDigest = deploymentImage
	case agentprotocol.AgentCommandDeploymentStage:
		deployment.ProjectID = "conformance-project"
		deployment.ApplicationID = "conformance-application"
		deployment.EnvironmentID = "conformance-environment"
		deployment.ImageDigest = deploymentImage
		deployment.RuntimeSpec = runtimespec.Spec{
			Resources: runtimespec.Resources{
				CPUMilli: 100, MemoryBytes: 64 * 1024 * 1024,
			},
		}
	case agentprotocol.AgentCommandDeploymentActivate,
		agentprotocol.AgentCommandDeploymentRetire:
	default:
		return agentprotocol.AgentCommand{}, errors.New("deployment conformance kind is invalid")
	}
	return agentprotocol.AgentCommand{
		ID: commandID, Kind: kind, Deadline: h.runtimeDeadline,
		Deployment: &deployment,
	}, nil
}

func (h *conformanceHandler) validConformanceResult(
	result agentprotocol.AgentCommandResult,
	expectedRuntimeProbe string,
) bool {
	if h.inventoryCommand != "" {
		if h.inventoryResult == "unavailable" {
			return result.Status == agentprotocol.AgentCommandFailed &&
				result.ErrorCode == "inventory_unavailable" &&
				result.RuntimeProbe == nil && result.Inventory == nil
		}
		return result.Status == agentprotocol.AgentCommandSucceeded &&
			result.ErrorCode == "" && result.RuntimeProbe == nil
	}
	if h.deploymentCommand != "" {
		if h.deploymentResult == "stale_execution" {
			return result.Status == agentprotocol.AgentCommandFailed &&
				result.ErrorCode == "stale_execution" && result.RuntimeProbe == nil
		}
		return result.Status == agentprotocol.AgentCommandSucceeded &&
			result.ErrorCode == "" && result.RuntimeProbe == nil
	}
	return validConformanceRuntimeProbe(result, expectedRuntimeProbe)
}

func (h *conformanceHandler) conformanceCommandStatus(expectedRuntimeProbe string) string {
	if h.inventoryCommand != "" {
		if h.inventoryResult == "unavailable" {
			return "inventory_unavailable"
		}
		return "inventory_succeeded"
	}
	if h.deploymentCommand != "" {
		if h.deploymentResult == "stale_execution" {
			return "deployment_stale_execution"
		}
		return "deployment_succeeded"
	}
	return conformanceRuntimeProbeStatus(expectedRuntimeProbe)
}

func (h *conformanceHandler) conformanceInventoryDetails(
	result agentprotocol.AgentCommandResult,
) (string, error) {
	if result.Inventory == nil {
		if h.inventoryCommand == string(agentprotocol.AgentCommandInventoryRelease) {
			return "", nil
		}
		return "", errors.New("Agent conformance inventory result is missing")
	}
	switch agentprotocol.AgentCommandKind(h.inventoryCommand) {
	case agentprotocol.AgentCommandInventoryPrepare:
		manifest := result.Inventory.Manifest
		if manifest == nil || manifest.ExpectedChunks != 1 ||
			manifest.ExpectedResources < 1 {
			return "", errors.New("Agent conformance inventory manifest is invalid")
		}
		return fmt.Sprintf(
			"inventory_expected_chunks=%d\ninventory_expected_resources=%d\n",
			manifest.ExpectedChunks,
			manifest.ExpectedResources,
		), nil
	case agentprotocol.AgentCommandInventoryChunk:
		chunk := result.Inventory.Chunk
		if chunk == nil {
			return "", errors.New("Agent conformance inventory chunk is missing")
		}
		expectedDeployment := "conformance-deployment-" + h.identity.hostID
		found := false
		for _, resource := range chunk.Resources {
			if resource.Kind != runtimeinventory.KindContainer ||
				resource.Name != h.deploymentContainer {
				continue
			}
			if resource.Labels["net.owndock.deployment_id"] != expectedDeployment {
				return "", errors.New("Agent conformance inventory crossed Host ownership")
			}
			found = true
		}
		if !found {
			return "", errors.New("Agent conformance deployment is absent from inventory")
		}
		return fmt.Sprintf(
			"inventory_resources=%d\ninventory_deployment_id=%s\n",
			len(chunk.Resources),
			expectedDeployment,
		), nil
	case agentprotocol.AgentCommandInventoryRelease:
		return "", nil
	case agentprotocol.AgentCommandInventoryEvents:
		batch := result.Inventory.Events
		if batch == nil || len(batch.Events) == 0 ||
			batch.Truncated != h.inventoryEventsTruncated ||
			h.inventoryEventID == "" ||
			h.inventoryForbiddenID == "" {
			return "", errors.New("Agent conformance inventory Event batch is invalid")
		}
		found := false
		var expectedOccurredAt time.Time
		for _, event := range batch.Events {
			if event.RuntimeID == h.inventoryForbiddenID {
				return "", errors.New("Agent conformance inventory Event crossed Host ownership")
			}
			if event.RuntimeID == h.inventoryEventID {
				found = true
				expectedOccurredAt = event.OccurredAt.UTC()
			}
		}
		if !found {
			return "", errors.New("Agent conformance expected Docker Event is absent")
		}
		return fmt.Sprintf(
			"inventory_events=%d\ninventory_events_truncated=%t\ninventory_event_runtime_id=%s\ninventory_event_occurred_at=%s\n",
			len(batch.Events),
			batch.Truncated,
			h.inventoryEventID,
			expectedOccurredAt.Format(time.RFC3339Nano),
		), nil
	default:
		return "", errors.New("Agent conformance inventory command is invalid")
	}
}

func parseInventoryEventCursors(
	inventoryCommand, valueA, valueB string,
) (time.Time, time.Time, error) {
	if inventoryCommand != string(agentprotocol.AgentCommandInventoryEvents) {
		if valueA != "" || valueB != "" {
			return time.Time{}, time.Time{}, errors.New(
				"inventory Event cursors require an Event command",
			)
		}
		return time.Time{}, time.Time{}, nil
	}
	if (valueA == "") != (valueB == "") {
		return time.Time{}, time.Time{}, errors.New(
			"both inventory Event cursors are required",
		)
	}
	if valueA == "" {
		return time.Time{}, time.Time{}, nil
	}
	parsedA, errA := time.Parse(time.RFC3339Nano, valueA)
	parsedB, errB := time.Parse(time.RFC3339Nano, valueB)
	if errA != nil || errB != nil || parsedA.IsZero() || parsedB.IsZero() {
		return time.Time{}, time.Time{}, errors.New(
			"inventory Event cursors must be RFC3339 timestamps",
		)
	}
	return parsedA.UTC(), parsedB.UTC(), nil
}

func conformanceCapabilities(deployment, inventory, terminal bool) []string {
	capabilities := []string{agentprotocol.CapabilityRuntimeProbe}
	if deployment {
		capabilities = append(
			capabilities,
			agentprotocol.CapabilityDeploymentPrepare,
			agentprotocol.CapabilityDeploymentStage,
			agentprotocol.CapabilityDeploymentActivate,
			agentprotocol.CapabilityDeploymentRetire,
			agentprotocol.CapabilityDeploymentCancel,
		)
	}
	if inventory {
		capabilities = append(
			capabilities,
			agentprotocol.CapabilityInventoryPrepare,
			agentprotocol.CapabilityInventoryChunk,
			agentprotocol.CapabilityInventoryRelease,
			agentprotocol.CapabilityInventoryEvents,
		)
	}
	if terminal {
		capabilities = append(capabilities, agentprotocol.CapabilityTerminalContainer)
	}
	return capabilities
}

func validConformanceDeploymentCommand(value string) bool {
	switch agentprotocol.AgentCommandKind(value) {
	case "", agentprotocol.AgentCommandDeploymentPrepare,
		agentprotocol.AgentCommandDeploymentStage,
		agentprotocol.AgentCommandDeploymentActivate,
		agentprotocol.AgentCommandDeploymentRetire:
		return true
	default:
		return false
	}
}

func validConformanceInventoryCommand(value string) bool {
	switch agentprotocol.AgentCommandKind(value) {
	case "", agentprotocol.AgentCommandInventoryPrepare,
		agentprotocol.AgentCommandInventoryChunk,
		agentprotocol.AgentCommandInventoryRelease,
		agentprotocol.AgentCommandInventoryEvents:
		return true
	default:
		return false
	}
}

func validConformanceRuntimeID(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if character < '0' ||
			(character > '9' && character < 'a') ||
			character > 'f' {
			return false
		}
	}
	return true
}

func otherFixtureHost(identities map[string]fixtureIdentity, host string) string {
	for candidate := range identities {
		if candidate != host {
			return candidate
		}
	}
	return ""
}

func validConformanceRuntimeProbe(
	result agentprotocol.AgentCommandResult,
	expected string,
) bool {
	if expected == "expired" {
		return result.Status == agentprotocol.AgentCommandFailed &&
			result.ErrorCode == "command_expired" && result.RuntimeProbe == nil
	}
	if result.Status != agentprotocol.AgentCommandSucceeded || result.ErrorCode != "" ||
		result.RuntimeProbe == nil {
		return false
	}
	return expected == "ready" &&
		result.RuntimeProbe.Status == agentprotocol.RuntimeProbeReady ||
		expected == "unreachable" &&
			result.RuntimeProbe.Status == agentprotocol.RuntimeProbeUnreachable
}

func conformanceRuntimeProbeStatus(expected string) string {
	if expected == "expired" {
		return "command_expired"
	}
	return "runtime_" + expected
}

func validCommandSuffix(value string) bool {
	if value == "" || len(value) > 48 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func decodeStrict(value []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("frame contains more than one JSON value")
	}
	return nil
}

func generatePKI(paths materialPaths, identity fixtureIdentity, now time.Time) error {
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OwnDock Agent Conformance CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		return err
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := writeFile(paths.ca, caPEM, 0o644); err != nil {
		return err
	}
	caKeyDER, err := x509.MarshalPKCS8PrivateKey(caPrivate)
	if err != nil {
		return err
	}
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKeyDER})
	defer clearBytes(caKeyPEM)
	if err := writeFile(paths.caKey, caKeyPEM, 0o600); err != nil {
		return err
	}
	if err := issueCertificate(
		paths.serverBundle, "", "OwnDock Agent Conformance Server", big.NewInt(2),
		x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")}, nil,
		caCertificate, caPrivate, now, true,
	); err != nil {
		return err
	}
	return issueFixtureClientIdentity(paths, identity, big.NewInt(3), caCertificate, caPrivate, now)
}

func issueFixtureClientIdentity(
	paths materialPaths,
	identity fixtureIdentity,
	serial *big.Int,
	caCertificate *x509.Certificate,
	caPrivate ed25519.PrivateKey,
	now time.Time,
) error {
	identityURI, err := url.Parse(
		"spiffe://owndock/organizations/" + identity.organizationID +
			"/managed-hosts/" + identity.hostID + "/agents/" + identity.identityID +
			"/instances/" + identity.instanceID,
	)
	if err != nil {
		return err
	}
	if err := issueCertificate(
		paths.clientCert, paths.clientKey,
		"OwnDock Agent Conformance Client", serial,
		x509.ExtKeyUsageClientAuth, nil, []*url.URL{identityURI},
		caCertificate, caPrivate, now, false,
	); err != nil {
		return err
	}
	certificatePEM, err := evidencefile.ReadRegular(paths.clientCert, "conformance client certificate", false, maximumMaterial)
	if err != nil {
		return err
	}
	privateKeyPEM, err := evidencefile.ReadRegular(paths.clientKey, "conformance client key", true, maximumMaterial)
	if err != nil {
		return err
	}
	defer clearBytes(privateKeyPEM)
	return writeFile(paths.clientBundle, append(certificatePEM, privateKeyPEM...), 0o600)
}

func issueCertificate(
	certificateOutput, privateKeyOutput, commonName string,
	serial *big.Int,
	usage x509.ExtKeyUsage,
	addresses []net.IP,
	identities []*url.URL,
	ca *x509.Certificate,
	caPrivate ed25519.PrivateKey,
	now time.Time,
	combined bool,
) error {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: commonName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		IPAddresses: addresses, URIs: identities,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, ca, publicKey, caPrivate)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return err
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	defer clearBytes(privatePEM)
	if combined {
		return writeFile(certificateOutput, append(certificatePEM, privatePEM...), 0o600)
	}
	if strings.TrimSpace(privateKeyOutput) == "" {
		return errors.New("client certificate output is invalid")
	}
	if err := writeFile(certificateOutput, certificatePEM, 0o644); err != nil {
		return err
	}
	return writeFile(privateKeyOutput, privatePEM, 0o600)
}

func pathsFor(directory string) (materialPaths, error) {
	directory = filepath.Clean(strings.TrimSpace(directory))
	if !filepath.IsAbs(directory) || directory == "/" {
		return materialPaths{}, errors.New("conformance output must be an absolute non-root directory")
	}
	return materialPaths{
		directory:    directory,
		ca:           filepath.Join(directory, "ca.pem"),
		caKey:        filepath.Join(directory, "ca-key.pem"),
		serverBundle: filepath.Join(directory, "server.pem"),
		clientCert:   filepath.Join(directory, "client.pem"),
		clientKey:    filepath.Join(directory, "client-key.pem"),
		clientBundle: filepath.Join(directory, "client-identity.pem"),
		bootID:       filepath.Join(directory, "boot-id"),
		state:        filepath.Join(directory, "state"),
		config:       filepath.Join(directory, "agent.yaml"),
	}, nil
}

func cleanAbsoluteOutput(path string) (string, error) {
	if strings.TrimSpace(path) != path || !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path {
		return "", errors.New("conformance output file must be absolute")
	}
	if err := evidencefile.ValidateNewOutput(path); err != nil {
		return "", err
	}
	return path, nil
}

func cleanAbsoluteInput(path string) (string, error) {
	path = filepath.Clean(strings.TrimSpace(path))
	if !filepath.IsAbs(path) || path == "/" {
		return "", errors.New("conformance input file must be absolute")
	}
	value, err := evidencefile.ReadRegular(path, "conformance input", true, maximumRequest)
	if err != nil {
		return "", err
	}
	clearBytes(value)
	return path, nil
}

func regularFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("conformance input must be a regular file")
	}
	return info, nil
}

func writeFile(path string, value []byte, mode os.FileMode) error {
	switch mode {
	case 0o600:
		return evidencefile.WritePrivate(path, value)
	case 0o644:
		return evidencefile.WritePublic(path, value)
	default:
		return errors.New("conformance output mode is invalid")
	}
}

func clearBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

// Send a newline to submit the command to the interactive shell.
func terminalProbeInput(outputFlood, inputFlood bool) []byte {
	terminalInput := []byte("printf 'owndock-terminal-container-open\\n'\n")
	if outputFlood {
		terminalInput = []byte(
			"sleep 2; dd if=/dev/zero bs=32768 count=512 2>/dev/null\n",
		)
	} else if inputFlood {
		terminalInput = []byte("stty -echo -icanon && printf 'owndock-%s\\n' input-blocked && sleep 40\n")
	}
	return terminalInput
}

func waitForBlockedTerminal(scanner *bufio.Scanner, sessionID string) error {
	marker := []byte("owndock-input-blocked")
	var tail []byte
	for scanner.Scan() {
		var frame agentFrame
		if err := json.Unmarshal(scanner.Bytes(), &frame); err != nil {
			return errors.New("invalid terminal readiness frame")
		}
		if frame.Type != "terminal" || frame.Terminal == nil || frame.Terminal.SessionID != sessionID || frame.Terminal.Type != agentprotocol.TerminalFrameStdout {
			continue
		}
		tail = append(tail, frame.Terminal.Data...)
		if bytes.Contains(tail, marker) {
			return nil
		}
		if len(tail) > len(marker) {
			tail = tail[len(tail)-len(marker):]
		}
	}
	return errors.New("terminal did not confirm blocked input")
}
