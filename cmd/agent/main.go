package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	agentconfig "github.com/owndock/owndock/internal/agent/config"
	agentcontrol "github.com/owndock/owndock/internal/agent/control"
	agentruntime "github.com/owndock/owndock/internal/agent/runtime"
	agenttelemetry "github.com/owndock/owndock/internal/agent/telemetry"
	"github.com/owndock/owndock/internal/shared/agentprotocol"
)

const serviceName = "owndock-agent"

var (
	version   = "dev"
	commit    = "unknown"
	buildTime = "unknown"
)

func main() {
	// Enrollment and heartbeat both require a semantic version.
	if version == "dev" {
		version = "0.0.0-dev"
	}
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, arguments []string) error {
	if len(arguments) > 0 && arguments[0] == "enroll" {
		return runEnrollment(ctx, arguments[1:])
	}
	if len(arguments) > 0 && arguments[0] == "inspect-config" {
		return runConfigInspection(arguments[1:], os.Stdout, os.Stderr)
	}
	if len(arguments) > 0 && arguments[0] == "preflight" {
		return runHostPreflight(ctx, arguments[1:], os.Stdout, os.Stderr)
	}
	flags := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	var configPath string
	var showVersion bool
	flags.StringVar(
		&configPath,
		"conf",
		"/etc/owndock/agent.yaml",
		"Agent configuration file or directory",
	)
	flags.BoolVar(&showVersion, "version", false, "print version and exit")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if showVersion {
		_, err := fmt.Fprintf(
			os.Stdout,
			"%s %s (%s, %s)\n",
			serviceName,
			version,
			commit,
			buildTime,
		)
		return err
	}

	config, err := agentconfig.Load(configPath)
	if err != nil {
		return err
	}
	bootID, err := agentconfig.ReadBootID(config.Control.BootIDFile)
	if err != nil {
		return err
	}
	handshakeTimeout, _ := config.Control.HandshakeTimeoutDuration()
	serverSilenceTimeout, _ :=
		config.Control.ServerSilenceTimeoutDuration()
	reconnectMinimum, _ := config.Control.ReconnectMinimumDuration()
	reconnectMaximum, _ := config.Control.ReconnectMaximumDuration()
	reconnectStableAfter, _ :=
		config.Control.ReconnectStableAfterDuration()

	cache, err := agentruntime.NewFileResultCache(
		config.Runtime.StateDirectory,
		config.Runtime.ResultCacheSize,
	)
	if err != nil {
		return fmt.Errorf("create Agent result cache: %w", err)
	}
	cutovers, err := agentruntime.NewFileCutoverStore(
		config.Runtime.StateDirectory,
		config.Runtime.CutoverWatermarkSize,
	)
	if err != nil {
		return fmt.Errorf("create Agent cutover store: %w", err)
	}
	terminalExecutions, err := agentruntime.NewFileTerminalExecutionStore(
		config.Runtime.StateDirectory,
	)
	if err != nil {
		return fmt.Errorf("create Agent terminal execution store: %w", err)
	}
	executor, err := agentruntime.NewDockerExecutor(
		config.Runtime.DockerSocket,
		cache,
		cutovers,
	)
	if err != nil {
		return fmt.Errorf("create Agent Docker runtime: %w", err)
	}
	var telemetryDockerProxy *agentruntime.TelemetryDockerProxy
	if config.TelemetryDockerProxy.Enabled {
		telemetryDockerProxy, err = agentruntime.NewTelemetryDockerProxy(
			agentruntime.TelemetryDockerProxyConfig{
				DockerSocket:   config.Runtime.DockerSocket,
				ListenSocket:   config.TelemetryDockerProxy.SocketPath,
				OrganizationID: config.Control.OrganizationID,
				ManagedHostID:  config.Control.ManagedHostID,
			},
		)
		if err != nil {
			return fmt.Errorf("create Agent telemetry Docker proxy: %w", err)
		}
	}
	if err := executor.WithTerminalExecutionStore(terminalExecutions); err != nil {
		return fmt.Errorf("configure Agent terminal recovery: %w", err)
	}
	if config.Ingress.Enabled {
		ingressFences, ingressErr := agentruntime.NewFileIngressFenceStore(
			config.Runtime.StateDirectory,
			config.Ingress.FenceSize,
		)
		if ingressErr != nil {
			return fmt.Errorf("create Agent ingress fence store: %w", ingressErr)
		}
		ingressTimeout, _ := config.Ingress.RequestTimeoutDuration()
		gateway, gatewayErr := agentruntime.NewCaddyGateway(agentruntime.CaddyGatewayConfig{
			AdminSocket: agentruntime.DefaultCaddyAdminSocket, RequestTimeout: ingressTimeout,
		})
		if gatewayErr != nil {
			return fmt.Errorf("create Agent ingress gateway: %w", gatewayErr)
		}
		ingressExecutor, ingressErr := agentruntime.NewIngressExecutor(ingressFences, gateway)
		if ingressErr != nil {
			return fmt.Errorf("create Agent ingress executor: %w", ingressErr)
		}
		if ingressErr := executor.WithIngress(ingressExecutor); ingressErr != nil {
			return fmt.Errorf("configure Agent ingress executor: %w", ingressErr)
		}
	}
	terminalRecoveryContext, cancelTerminalRecovery := context.WithTimeout(ctx, 10*time.Second)
	err = executor.RecoverContainerTerminals(terminalRecoveryContext)
	cancelTerminalRecovery()
	if err != nil {
		return fmt.Errorf("recover Agent container terminals: %w", err)
	}
	var hostTerminal *agentruntime.HostTerminalExecutor
	if config.HostTerminal.Enabled {
		terminationGrace, _ := config.HostTerminal.TerminationGraceDuration()
		hostTerminal, err = agentruntime.NewHostTerminalExecutor(
			agentruntime.HostTerminalConfig{
				User: config.HostTerminal.User, Shell: config.HostTerminal.Shell,
				TerminationGrace: terminationGrace,
			},
		)
		if err != nil {
			return fmt.Errorf("create Agent host terminal: %w", err)
		}
	}
	httpClient, err := agentcontrol.NewHTTPClient(
		agentcontrol.TLSFiles{
			CACertificateFile:     config.Control.CACertificateFile,
			ClientCertificateFile: config.Control.ClientCertificateFile,
			ClientPrivateKeyFile:  config.Control.ClientPrivateKeyFile,
		},
		handshakeTimeout,
	)
	if err != nil {
		return fmt.Errorf("create Agent control TLS client: %w", err)
	}
	client, err := agentcontrol.NewClient(
		httpClient,
		executor,
		agentcontrol.ClientConfig{
			Endpoint: config.Control.Endpoint,
			Identity: agentcontrol.Identity{
				OrganizationID: config.Control.OrganizationID,
				ManagedHostID:  config.Control.ManagedHostID,
				IdentityID:     config.Control.IdentityID,
				InstanceID:     config.Control.InstanceID,
				BootID:         bootID,
				AgentVersion:   version,
			},
			HandshakeTimeout:     handshakeTimeout,
			ServerSilenceTimeout: serverSilenceTimeout,
			MaxFrameBytes:        config.Control.MaxFrameBytes,
			MaxConcurrentCommands: config.Control.
				MaxConcurrentCommands,
			Capabilities: append(
				[]string(nil),
				config.Control.Capabilities...,
			),
		},
	)
	if err != nil {
		httpClient.CloseIdleConnections()
		return fmt.Errorf("create Agent control client: %w", err)
	}
	client.WithContainerTerminal(executor)
	if hostTerminal != nil {
		client.WithHostTerminal(hostTerminal)
	}
	defer client.CloseIdleConnections()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With(
		"service.name", serviceName,
		"service.version", version,
		"agent.managed_host_id", config.Control.ManagedHostID,
	)
	if err := executor.StartCPUScaling(ctx, config.Runtime.StateDirectory, config.Control.OrganizationID, config.Control.ManagedHostID, logger); err != nil {
		return fmt.Errorf("configure CPU scaling: %w", err)
	}
	var logTailer *agenttelemetry.LogTailer
	if config.LogCollection.Enabled {
		pollInterval, _ := config.LogCollection.PollIntervalDuration()
		initialBackfill, _ := config.LogCollection.InitialBackfillDuration()
		batchInterval, _ := config.LogCollection.BatchIntervalDuration()
		logTailer, err = agenttelemetry.NewLogTailer(
			agenttelemetry.LogTailerConfig{
				DockerSocket:    config.Runtime.DockerSocket,
				StateDirectory:  config.Runtime.StateDirectory,
				ControlEndpoint: config.Control.Endpoint,
				OrganizationID:  config.Control.OrganizationID,
				ManagedHostID:   config.Control.ManagedHostID,
				PollInterval:    pollInterval,
				InitialBackfill: initialBackfill,
				BatchInterval:   batchInterval,
				Logger:          logger,
			},
			httpClient,
		)
		if err != nil {
			return fmt.Errorf("create Agent Docker log tailer: %w", err)
		}
	}
	runner, err := agentcontrol.NewRunner(
		client,
		agentcontrol.RunnerConfig{
			MinimumDelay: reconnectMinimum,
			MaximumDelay: reconnectMaximum,
			StableAfter:  reconnectStableAfter,
		},
		func(event agentcontrol.ReconnectEvent) {
			logger.Warn(
				"Agent control reconnect scheduled",
				"error.category", event.Code,
				"attempt", event.Attempt,
				"delay", event.Delay.String(),
			)
		},
	)
	if err != nil {
		return fmt.Errorf("create Agent control runner: %w", err)
	}
	var certificateRotator *agentcontrol.CertificateRotator
	if config.CertificateRotation.Enabled {
		renewBefore, _ := config.CertificateRotation.RenewBeforeDuration()
		retryDelay, _ := config.CertificateRotation.RetryDelayDuration()
		requestTimeout, _ := config.CertificateRotation.RequestTimeoutDuration()
		certificateRotator, err = agentcontrol.NewCertificateRotator(
			httpClient,
			client,
			agentcontrol.CertificateRotatorConfig{
				ControlEndpoint: config.Control.Endpoint,
				IdentityBundle:  config.Control.ClientCertificateFile,
				CACertificate:   config.Control.CACertificateFile,
				Identity: agentcontrol.Identity{
					OrganizationID: config.Control.OrganizationID,
					ManagedHostID:  config.Control.ManagedHostID,
					IdentityID:     config.Control.IdentityID,
					InstanceID:     config.Control.InstanceID,
				},
				RenewBefore: renewBefore, RetryDelay: retryDelay,
				RequestTimeout: requestTimeout,
			},
		)
		if err != nil {
			return fmt.Errorf("create Agent certificate rotator: %w", err)
		}
	}
	logger.Info(
		"Agent started",
		"runtime", "docker",
		"protocol.version", agentprotocol.Version,
	)
	if certificateRotator != nil {
		if recoverErr := certificateRotator.RecoverPending(ctx); recoverErr != nil {
			return fmt.Errorf("recover pending Agent certificate rotation: %w", recoverErr)
		}
	}
	serviceCount := 1
	if certificateRotator != nil {
		serviceCount++
	}
	if telemetryDockerProxy != nil {
		serviceCount++
	}
	if logTailer != nil {
		serviceCount++
	}
	if serviceCount == 1 {
		err = runner.Run(ctx)
	} else {
		runContext, cancel := context.WithCancel(ctx)
		results := make(chan error, serviceCount)
		go func() { results <- runner.Run(runContext) }()
		if certificateRotator != nil {
			go func() { results <- certificateRotator.Run(runContext) }()
		}
		if telemetryDockerProxy != nil {
			go func() { results <- telemetryDockerProxy.Run(runContext) }()
		}
		if logTailer != nil {
			go func() { results <- logTailer.Run(runContext) }()
		}
		err = <-results
		cancel()
		for completed := 1; completed < serviceCount; completed++ {
			other := <-results
			if err == nil && other != nil {
				err = other
			}
		}
	}
	if err != nil {
		return err
	}
	logger.Info("Agent stopped")
	return nil
}
