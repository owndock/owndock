package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/go-kratos/kratos/v2/transport"

	serverapp "github.com/owndock/owndock/internal/app"
	alertingbiz "github.com/owndock/owndock/internal/modules/alerting/biz"
	alertingdata "github.com/owndock/owndock/internal/modules/alerting/data"
	alertingservice "github.com/owndock/owndock/internal/modules/alerting/service"
	alertingworker "github.com/owndock/owndock/internal/modules/alerting/worker"
	applicationroutebiz "github.com/owndock/owndock/internal/modules/applicationroute/biz"
	applicationroutedata "github.com/owndock/owndock/internal/modules/applicationroute/data"
	applicationrouteservice "github.com/owndock/owndock/internal/modules/applicationroute/service"
	applicationrouteworker "github.com/owndock/owndock/internal/modules/applicationroute/worker"
	buildbiz "github.com/owndock/owndock/internal/modules/build/biz"
	builddata "github.com/owndock/owndock/internal/modules/build/data"
	buildservice "github.com/owndock/owndock/internal/modules/build/service"
	buildworker "github.com/owndock/owndock/internal/modules/build/worker"
	controlplanebiz "github.com/owndock/owndock/internal/modules/controlplane/biz"
	controlplanedata "github.com/owndock/owndock/internal/modules/controlplane/data"
	controlplaneservice "github.com/owndock/owndock/internal/modules/controlplane/service"
	controlplaneworker "github.com/owndock/owndock/internal/modules/controlplane/worker"
	deploymentbiz "github.com/owndock/owndock/internal/modules/deployment/biz"
	deploymentdata "github.com/owndock/owndock/internal/modules/deployment/data"
	deploymentservice "github.com/owndock/owndock/internal/modules/deployment/service"
	deploymentworker "github.com/owndock/owndock/internal/modules/deployment/worker"
	diagnosticsbiz "github.com/owndock/owndock/internal/modules/diagnostics/biz"
	diagnosticsdata "github.com/owndock/owndock/internal/modules/diagnostics/data"
	diagnosticsservice "github.com/owndock/owndock/internal/modules/diagnostics/service"
	identitybiz "github.com/owndock/owndock/internal/modules/identity/biz"
	identitydata "github.com/owndock/owndock/internal/modules/identity/data"
	identityservice "github.com/owndock/owndock/internal/modules/identity/service"
	internalregistrybiz "github.com/owndock/owndock/internal/modules/internalregistry/biz"
	internalregistrydata "github.com/owndock/owndock/internal/modules/internalregistry/data"
	internalregistryservice "github.com/owndock/owndock/internal/modules/internalregistry/service"
	logsbiz "github.com/owndock/owndock/internal/modules/logs/biz"
	logsdata "github.com/owndock/owndock/internal/modules/logs/data"
	logsservice "github.com/owndock/owndock/internal/modules/logs/service"
	logsworker "github.com/owndock/owndock/internal/modules/logs/worker"
	managedhostbiz "github.com/owndock/owndock/internal/modules/managedhost/biz"
	managedhostdata "github.com/owndock/owndock/internal/modules/managedhost/data"
	managedhostservice "github.com/owndock/owndock/internal/modules/managedhost/service"
	"github.com/owndock/owndock/internal/modules/meta"
	monitoringbiz "github.com/owndock/owndock/internal/modules/monitoring/biz"
	monitoringdata "github.com/owndock/owndock/internal/modules/monitoring/data"
	monitoringservice "github.com/owndock/owndock/internal/modules/monitoring/service"
	runtimeinventorybiz "github.com/owndock/owndock/internal/modules/runtimeinventory/biz"
	runtimeinventorydata "github.com/owndock/owndock/internal/modules/runtimeinventory/data"
	runtimeinventoryservice "github.com/owndock/owndock/internal/modules/runtimeinventory/service"
	runtimeinventoryworker "github.com/owndock/owndock/internal/modules/runtimeinventory/worker"
	serviceviewservice "github.com/owndock/owndock/internal/modules/serviceview/service"
	slobiz "github.com/owndock/owndock/internal/modules/slo/biz"
	slodata "github.com/owndock/owndock/internal/modules/slo/data"
	sloservice "github.com/owndock/owndock/internal/modules/slo/service"
	supplychainbiz "github.com/owndock/owndock/internal/modules/supplychain/biz"
	supplychaindata "github.com/owndock/owndock/internal/modules/supplychain/data"
	supplychainservice "github.com/owndock/owndock/internal/modules/supplychain/service"
	supplychainworker "github.com/owndock/owndock/internal/modules/supplychain/worker"
	terminalbiz "github.com/owndock/owndock/internal/modules/terminal/biz"
	terminaldata "github.com/owndock/owndock/internal/modules/terminal/data"
	terminalservice "github.com/owndock/owndock/internal/modules/terminal/service"
	tracesbiz "github.com/owndock/owndock/internal/modules/traces/biz"
	tracesdata "github.com/owndock/owndock/internal/modules/traces/data"
	tracesservice "github.com/owndock/owndock/internal/modules/traces/service"
	platformaudit "github.com/owndock/owndock/internal/platform/audit"
	platformconfig "github.com/owndock/owndock/internal/platform/config"
	"github.com/owndock/owndock/internal/platform/health"
	"github.com/owndock/owndock/internal/platform/httpx"
	"github.com/owndock/owndock/internal/platform/id"
	"github.com/owndock/owndock/internal/platform/ingress"
	"github.com/owndock/owndock/internal/platform/installationsecret"
	"github.com/owndock/owndock/internal/platform/lifecycle"
	"github.com/owndock/owndock/internal/platform/migration"
	platformmongo "github.com/owndock/owndock/internal/platform/mongo"
	"github.com/owndock/owndock/internal/platform/observability"
	"github.com/owndock/owndock/internal/server"
	"github.com/owndock/owndock/internal/shared/runtimeaccess"
	"github.com/owndock/owndock/internal/shared/security"
)

const serviceName = "owndock"

var (
	version   = "dev"
	commit    = "unknown"
	buildTime = "unknown"
)

type internalRegistryArtifactImporter struct {
	builds *buildbiz.UseCase
}

func (i internalRegistryArtifactImporter) ImportInternalRegistryArtifact(ctx context.Context,
	principal security.Principal, request internalregistrybiz.ArtifactImportRequest) (string, error) {
	if i.builds == nil {
		return "", internalregistrybiz.ErrArtifactImportUnavailable
	}
	item, err := i.builds.RegisterInternalRegistryArtifact(
		ctx, principal, request.ProjectID, request.ApplicationID, request.ImageDigest,
		request.EventID, buildbiz.BuildPlatform(request.TargetPlatform), request.RuntimeSpec, request.RequestID,
	)
	if errors.Is(err, buildbiz.ErrInvalidArtifact) {
		return "", internalregistrybiz.ErrInvalidRequest
	}
	if errors.Is(err, buildbiz.ErrIdempotencyMismatch) {
		return "", internalregistrybiz.ErrImageAlreadyImported
	}
	if errors.Is(err, buildbiz.ErrNotFound) {
		return "", internalregistrybiz.ErrApplicationNotFound
	}
	if errors.Is(err, buildbiz.ErrArtifactRegistrationUnavailable) ||
		errors.Is(err, buildbiz.ErrArtifactRegistryAuthentication) ||
		errors.Is(err, buildbiz.ErrArtifactRegistryUnavailable) ||
		errors.Is(err, buildbiz.ErrArtifactRegistryIntegrity) {
		return "", internalregistrybiz.ErrArtifactImportUnavailable
	}
	if err != nil {
		return "", err
	}
	return item.ID, nil
}

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "recover-owner" {
		err = runOwnerRecovery(os.Args[2:], os.Stdout)
	} else {
		err = runServer(os.Args[1:])
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runServer(arguments []string) error {
	var configPath string
	flags := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	flags.StringVar(&configPath, "conf", "configs/config.yaml", "configuration file or directory")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected server arguments: %v", flags.Args())
	}

	cfg, err := platformconfig.Load(configPath)
	if err != nil {
		return err
	}
	// Temporary loopback listener for draining an existing control process.
	bridge := os.Getenv("OWNDOCK_UPGRADE_HTTP_ONLY") == "1"
	if bridge {
		if cfg.Server.HTTP.Address != "127.0.0.1:18000" || !cfg.Database.Mongo.Enabled {
			return errors.New("upgrade bridge requires the private pair configuration")
		}
		cfg.Server.HTTP.Address = "127.0.0.1:18081"
	}
	shutdownTimeout, err := cfg.Server.HTTP.ShutdownTimeoutDuration()
	if err != nil {
		return err
	}

	instanceID, err := os.Hostname()
	if err != nil || instanceID == "" {
		instanceID = "unknown"
	}
	logger := log.With(
		log.NewStdLogger(os.Stdout),
		"ts", log.DefaultTimestamp,
		"caller", log.DefaultCaller,
		"service.name", serviceName,
		"service.version", version,
		"instance.id", instanceID,
	)

	healthChecker := health.NewChecker()
	metaService := meta.NewService(meta.BuildInfo{
		Service:   serviceName,
		Version:   version,
		Commit:    commit,
		BuildTime: buildTime,
	})
	metrics := observability.NewMetrics()
	tracing, err := observability.NewTracing(context.Background(), cfg.Observability.Tracing, serviceName, version, instanceID)
	if err != nil {
		return fmt.Errorf("create tracing: %w", err)
	}
	var mongoClient *platformmongo.Client
	var productAPI *server.ProductAPI
	var watchServer *lifecycle.Server
	var deploymentWorkerServer *lifecycle.Server
	var applicationRouteReconciliationWorkerServer *lifecycle.Server
	var applicationRouteRetirementWorkerServer *lifecycle.Server
	var runtimeTargetRetirementWorkerServer *lifecycle.Server
	var productResourceRetirementWorkerServer *lifecycle.Server
	var inventoryWorkerServer *lifecycle.Server
	var inventoryEventWorkerServer *lifecycle.Server
	var vulnerabilityRescanWorkerServer *lifecycle.Server
	var alertEvaluatorWorkerServer *lifecycle.Server
	var alertNotifierWorkerServer *lifecycle.Server
	var scheduleServer *lifecycle.Server
	var registryCleanupServer, composeServer *lifecycle.Server
	var logExportWorkerServer *lifecycle.Server
	var agentControlServer *server.AgentServer
	cleanup := func(ctx context.Context) error {
		var mongoErr error
		if mongoClient != nil {
			mongoErr = mongoClient.Close(ctx)
		}
		return errors.Join(mongoErr, tracing.Shutdown(ctx))
	}
	defer func() {
		shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = cleanup(shutdownContext)
	}()
	if cfg.Database.Mongo.Enabled {
		mongoClient, err = platformmongo.Open(context.Background(), cfg.Database.Mongo)
		if err != nil {
			return fmt.Errorf("open MongoDB: %w", err)
		}
		healthChecker.AddReadinessCheck("mongo", mongoClient.Ping)
		runner := migration.NewRunner(mongoClient.Database(), instanceID)
		if bridge {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := runner.CheckCurrent(ctx, migration.Default()); err != nil {
				return err
			}
		} else if err := runner.Run(context.Background(), migration.Default()); err != nil {
			return fmt.Errorf("run MongoDB migrations: %w", err)
		}
	}
	if cfg.Product.Enabled {
		secretTimeout, err := cfg.Database.Mongo.OperationTimeoutDuration()
		if err != nil {
			return fmt.Errorf("resolve installation secret timeout: %w", err)
		}
		secretContext, cancelSecret := context.WithTimeout(context.Background(), secretTimeout)
		cursorSigningKey, err := installationsecret.Resolve(
			secretContext,
			mongoClient.Database(),
			"observability-cursor-hmac-v1",
		)
		cancelSecret()
		if err != nil {
			return fmt.Errorf("resolve observability cursor signing key: %w", err)
		}
		sessionTTL, err := cfg.Security.SessionTTLDuration()
		if err != nil {
			return err
		}
		loginAttemptWindow, err :=
			cfg.Security.LoginAttemptWindowDuration()
		if err != nil {
			return err
		}
		passwords, err := identitydata.NewPasswordHasher()
		if err != nil {
			return fmt.Errorf("create password hasher: %w", err)
		}
		auditStore := platformaudit.NewMongoStore(mongoClient.Database())
		identityRepository := identitydata.NewMongoRepository(
			mongoClient.Database(),
		)
		invitationTTL, err := cfg.Security.UserInvitationTTLDuration()
		if err != nil {
			return fmt.Errorf("parse user invitation TTL: %w", err)
		}
		passwordResetTTL, err := cfg.Security.PasswordResetTTLDuration()
		if err != nil {
			return fmt.Errorf("parse password reset TTL: %w", err)
		}
		identityUseCase := identitybiz.NewUseCase(
			identityRepository,
			mongoClient,
			auditStore,
			passwords,
			identitydata.SessionTokens{},
			id.New,
			time.Now,
			sessionTTL,
		).WithLoginProtection(
			identityRepository,
			cfg.Security.LoginAttemptLimitValue(),
			loginAttemptWindow,
		).WithSessionPolicy(
			cfg.Security.MaxActiveSessionsValue(),
		).WithInvitationPolicy(
			identityRepository, invitationTTL,
		).WithPasswordResetPolicy(
			identityRepository, passwordResetTTL,
		).WithAdministrativeSessions(
			identityRepository,
		)
		identityHTTP := identityservice.NewHTTP(identityUseCase, cfg.Security.BootstrapToken)
		if cfg.Security.OIDC.Enabled {
			identityUseCase.WithOIDC(identityRepository, 2*time.Minute)
			oidcProvider, providerErr := identitydata.NewOIDCProvider(
				cfg.Security.OIDC.Issuer,
				cfg.Security.OIDC.ClientID,
				cfg.Security.OIDC.ClientSecretFile,
				cfg.Security.OIDC.RedirectURL,
			)
			if providerErr != nil {
				return fmt.Errorf("create OIDC provider: %w", providerErr)
			}
			redirectURL, parseErr := url.Parse(cfg.Security.OIDC.RedirectURL)
			if parseErr != nil {
				return fmt.Errorf("parse OIDC redirect URL: %w", parseErr)
			}
			oidcHTTP, oidcErr := identityservice.NewOIDCHTTP(identityUseCase, oidcProvider, identityservice.OIDCSettings{
				ProviderName:    cfg.Security.OIDC.ProviderName,
				Issuer:          cfg.Security.OIDC.Issuer,
				WebLoginURL:     cfg.Security.OIDC.WebLoginURL,
				SecureCookie:    redirectURL.Scheme == "https",
				VerificationKey: cursorSigningKey,
			})
			if oidcErr != nil {
				return fmt.Errorf("create OIDC HTTP service: %w", oidcErr)
			}
			identityHTTP.WithOIDC(oidcHTTP)
		}
		controlPlaneStore := controlplanedata.NewMongoStore(mongoClient.Database())
		managedHostStore := managedhostdata.NewMongoRepository(mongoClient.Database())
		managedHostUseCase := managedhostbiz.NewUseCase(
			managedHostStore,
			mongoClient,
			auditStore,
			id.New,
			time.Now,
		)
		runtimeTargetProbers := map[runtimeaccess.Mode]controlplanebiz.RuntimeTargetProber{
			runtimeaccess.ModeDirectDocker: controlplanedata.
				NewDockerRuntimeTargetProber(),
		}
		var agentCommandDispatcher managedhostbiz.AgentCommandDispatcher
		var agentConnectionRegistry *managedhostdata.ConnectionRegistry
		var agentRoutes *http.ServeMux
		if cfg.Security.AgentPKI.Enabled {
			enrollmentTTL, err := cfg.Security.AgentPKI.EnrollmentTTLDuration()
			if err != nil {
				return err
			}
			certificateTTL, err := cfg.Security.AgentPKI.CertificateTTLDuration()
			if err != nil {
				return err
			}
			caCertificate, caPrivateKey, err := cfg.Security.AgentPKI.Materials()
			if err != nil {
				return fmt.Errorf("load Agent PKI material: %w", err)
			}
			issuer, issuerErr := managedhostdata.NewCertificateIssuer(
				caCertificate, caPrivateKey, certificateTTL,
			)
			for index := range caPrivateKey {
				caPrivateKey[index] = 0
			}
			if issuerErr != nil {
				return fmt.Errorf("create Agent certificate issuer: %w", issuerErr)
			}
			managedHostUseCase.WithEnrollment(
				managedHostStore,
				managedhostdata.EnrollmentTokens{},
				issuer,
				enrollmentTTL,
			)
			if cfg.Server.Agent.Enabled {
				handshakeTimeout, durationErr :=
					cfg.Server.Agent.HandshakeTimeoutDuration()
				if durationErr != nil {
					return durationErr
				}
				heartbeatInterval, durationErr :=
					cfg.Server.Agent.HeartbeatIntervalDuration()
				if durationErr != nil {
					return durationErr
				}
				heartbeatTimeout, durationErr :=
					cfg.Server.Agent.HeartbeatTimeoutDuration()
				if durationErr != nil {
					return durationErr
				}
				connectionRegistry, registryErr :=
					managedhostdata.NewConnectionRegistry(
						cfg.Server.Agent.OutboundBuffer,
						cfg.Server.Agent.CompletedCommandCache,
					)
				if registryErr != nil {
					return fmt.Errorf(
						"create Agent connection registry: %w",
						registryErr,
					)
				}
				agentCommandDispatcher = connectionRegistry
				agentConnectionRegistry = connectionRegistry
				managedHostUseCase.WithAgentControl(
					managedHostStore,
					connectionRegistry,
					cfg.Server.Agent.ProtocolVersions,
				)
				agentStream, streamErr := managedhostservice.NewAgentStream(
					managedHostUseCase,
					connectionRegistry,
					handshakeTimeout,
					heartbeatInterval,
					heartbeatTimeout,
					cfg.Server.Agent.MaxFrameBytes,
				)
				if streamErr != nil {
					return fmt.Errorf("create Agent stream: %w", streamErr)
				}
				agentRoutes = http.NewServeMux()
				agentRoutes.Handle("/api/v1/agent/connect", agentStream)
				agentRoutes.Handle(
					"/api/v1/agent/certificate:rotate",
					managedhostservice.NewAgentCertificateRotationHTTP(managedHostUseCase),
				)
				serverCertificate, serverPrivateKey, materialErr :=
					cfg.Server.Agent.Materials()
				if materialErr != nil {
					return fmt.Errorf("load Agent server material: %w", materialErr)
				}
				agentHandler := httpx.RequestID(id.New)(
					httpx.AccessLog(logger)(
						httpx.Recovery(logger)(agentRoutes),
					),
				)
				agentControlServer, materialErr = server.NewAgentServer(
					cfg.Server.Agent,
					agentHandler,
					caCertificate,
					serverCertificate,
					serverPrivateKey,
					connectionRegistry,
				)
				for index := range serverPrivateKey {
					serverPrivateKey[index] = 0
				}
				if materialErr != nil {
					return fmt.Errorf("create Agent server: %w", materialErr)
				}
				agentProber, proberErr :=
					controlplanedata.NewAgentRuntimeTargetProber(
						connectionRegistry,
						id.New,
						time.Now,
						min(heartbeatTimeout, time.Minute),
					)
				if proberErr != nil {
					return fmt.Errorf(
						"create Agent runtime target prober: %w",
						proberErr,
					)
				}
				runtimeTargetProbers[runtimeaccess.ModeAgent] =
					agentProber
			}
		}
		managedHostHTTP := managedhostservice.NewHTTP(managedHostUseCase).WithAdminTerminalCheck(terminaldata.AdminTargets{}.Configured)
		controlPlaneUseCase := controlplanebiz.NewUseCaseWithResources(
			controlPlaneStore,
			controlPlaneStore,
			controlPlaneStore,
			controlPlaneStore,
			controlPlaneStore,
			controlPlaneStore,
			mongoClient,
			auditStore,
			auditStore,
			id.New,
			time.Now,
		).WithManagedHosts(managedHostStore).
			WithProjectMembers(controlPlaneStore).
			WithSearch(controlPlaneStore).
			WithTemplates(controlPlaneStore).
			WithArtifactReleases(controlPlaneStore).
			WithRuntimeTargetProbe(
				controlPlaneStore,
				controlplanedata.NewRuntimeTargetProbeRouter(
					runtimeTargetProbers,
				),
			)
		controlPlaneHTTP := controlplaneservice.NewHTTP(controlPlaneUseCase)
		projectAccess := controlplaneservice.NewProjectAccess(controlPlaneStore)
		authenticateProject := func(next http.Handler) http.Handler {
			return identityHTTP.Authenticate(projectAccess.Authorize(next))
		}
		deploymentStore := deploymentdata.NewMongoRepository(mongoClient.Database())
		runtimeInventoryViewRepository := runtimeinventorydata.NewMongoViewRepository(mongoClient.Database())
		controlPlaneHTTP.WithOrganizationOverview(deploymentStore, managedHostStore, time.Now).
			WithOrganizationContainerOverview(runtimeInventoryViewRepository)
		deploymentReferences := deploymentdata.NewFormalReferenceLookup(controlPlaneStore)
		deploymentUseCase := deploymentbiz.NewUseCase(deploymentStore, id.New, time.Now).
			WithFormalReferences(deploymentReferences).
			WithAutomaticReferences(deploymentReferences).
			WithFormalSecurity(mongoClient, auditStore)
		deploymentHTTP := deploymentservice.NewHTTP(deploymentUseCase)
		productAPI, err = server.NewProductAPIWithDeploymentAndManagedHost(
			identityHTTP,
			controlPlaneHTTP,
			http.HandlerFunc(deploymentHTTP.HandleFormal),
			managedHostHTTP,
			authenticateProject,
		)
		if err != nil {
			return fmt.Errorf("create product API: %w", err)
		}
		registryCredentialTTL, err := cfg.Product.InternalRegistry.CredentialTTLDuration()
		if err != nil {
			return fmt.Errorf("parse internal Registry credential TTL: %w", err)
		}
		registryTokenTTL, err := cfg.Product.InternalRegistry.TokenTTLDuration()
		if err != nil {
			return fmt.Errorf("parse internal Registry token TTL: %w", err)
		}
		internalRegistryRepository := internalregistrydata.NewMongoRepository(mongoClient.Database())
		internalRegistryConfig := internalregistrybiz.Config{
			Enabled:       cfg.Product.InternalRegistry.Enabled,
			PublicURL:     cfg.Product.InternalRegistry.PublicURL,
			Service:       cfg.Product.InternalRegistry.Service,
			Issuer:        cfg.Product.InternalRegistry.Issuer,
			CredentialTTL: registryCredentialTTL,
			TokenTTL:      registryTokenTTL,
		}
		internalRegistryUseCase, err := internalregistrybiz.NewUseCase(
			internalRegistryConfig, internalRegistryRepository,
			passwords, auditStore, id.New, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create internal Registry use case: %w", err)
		}
		var registrySigner internalregistryservice.TokenSigner
		if cfg.Product.InternalRegistry.Enabled {
			registrySigner, err = internalregistrydata.LoadJWTSigner(
				cfg.Product.InternalRegistry.SigningCertificate,
				cfg.Product.InternalRegistry.SigningPrivateKey,
				id.New,
			)
			if err != nil {
				return fmt.Errorf("load internal Registry token signer: %w", err)
			}
		}
		registryNotificationToken := ""
		if cfg.Product.InternalRegistry.Enabled {
			registryNotificationToken, err = cfg.Product.InternalRegistry.NotificationToken()
			if err != nil {
				return fmt.Errorf("load internal Registry notification token: %w", err)
			}
		}
		internalRegistryHTTP, err := internalregistryservice.NewHTTP(internalRegistryUseCase, registrySigner)
		if err != nil {
			return fmt.Errorf("create internal Registry HTTP API: %w", err)
		}
		registryCABundle, err := supplychaindata.LoadRegistryCABundle(cfg.Product.RegistryCACertFile)
		if err != nil {
			return fmt.Errorf("load Registry CA bundle: %w", err)
		}
		if registrySigner != nil {
			internalRegistryHTTP.TagClient, err = internalregistrydata.NewTagClient(registrySigner, registryCABundle)
			if err != nil {
				return err
			}
		}
		resolveJobRole := func(ctx context.Context, org, project, actor string) (security.Role, error) {
			user, err := identityRepository.GetOrganizationUser(ctx, org, actor)
			if errors.Is(err, identitybiz.ErrNotFound) || (err == nil && user.Disabled) {
				return "", security.ErrForbidden
			}
			if err != nil {
				return "", err
			}
			if user.Role == security.RoleOwner {
				exists, err := controlPlaneStore.ProjectExists(ctx, org, project)
				if err != nil {
					return "", err
				}
				if !exists {
					return "", security.ErrForbidden
				}
				return user.Role, nil
			}
			role, err := controlPlaneStore.ResolveProjectRole(ctx, org, project, actor)
			if errors.Is(err, controlplanebiz.ErrNotFound) {
				return "", security.ErrForbidden
			}
			return role, err
		}
		if registrySigner != nil {
			scheduler := &internalregistrybiz.Scheduler{Registry: internalRegistryUseCase, Store: internalRegistryRepository, Client: internalRegistryHTTP.TagClient,
				Resolve: resolveJobRole,
				OnError: func(err error) { _ = logger.Log(log.LevelError, "component", "registry_cleanup", "error", err) },
			}
			internalRegistryHTTP.Scheduler = scheduler
			registryCleanupServer = lifecycle.NewServer(scheduler)
		}
		internalRegistryHTTP.WithNotificationToken(registryNotificationToken)
		if err := productAPI.WithInternalRegistry(internalRegistryHTTP, authenticateProject); err != nil {
			return fmt.Errorf("mount internal Registry API: %w", err)
		}
		metricsQueryTimeout, err := cfg.Observability.Metrics.QueryTimeoutDuration()
		if err != nil {
			return fmt.Errorf("resolve metrics query timeout: %w", err)
		}
		metricsRetention, err := cfg.Observability.Metrics.RetentionDuration()
		if err != nil {
			return fmt.Errorf("resolve metrics retention: %w", err)
		}
		telemetryResourceResolver := tracesdata.NewTraceResourceResolver(deploymentStore, controlPlaneStore, cursorSigningKey)
		var metricsReader monitoringbiz.Reader = monitoringdata.UnavailableReader{}
		if cfg.Observability.Metrics.Enabled {
			prometheusReader, readerErr := monitoringdata.NewPrometheusReader(
				cfg.Observability.Metrics.Endpoint,
				metricsQueryTimeout,
			)
			if readerErr != nil {
				return fmt.Errorf("create Prometheus metrics reader: %w", readerErr)
			}
			prometheusReader.WithRouteResolver(monitoringdata.NewMongoRouteResolver(mongoClient.Database()))
			metricsReader = prometheusReader
			if agentRoutes != nil {
				metricsExporter, exporterErr := monitoringservice.NewPrometheusOTLPExporter(
					cfg.Observability.Metrics.Endpoint,
					metricsQueryTimeout,
				)
				if exporterErr != nil {
					return fmt.Errorf("create Prometheus OTLP exporter: %w", exporterErr)
				}
				metricsIngestHTTP, ingestErr := monitoringservice.NewAgentMetricIngestHTTP(
					managedHostUseCase,
					metricsExporter,
					metricsRetention,
				)
				if ingestErr != nil {
					return fmt.Errorf("create Agent metric ingestion: %w", ingestErr)
				}
				metricsIngestHTTP.WithResourceResolver(monitoringservice.MetricResourceResolverFunc(func(ctx context.Context, identity monitoringservice.MetricResourceIdentity) error {
					err := telemetryResourceResolver.ValidateTraceResource(ctx, tracesservice.TraceResourceIdentity{
						OrganizationID: identity.OrganizationID, ProjectID: identity.ProjectID, ApplicationID: identity.ApplicationID,
						EnvironmentID: identity.EnvironmentID, ReleaseID: identity.ReleaseID, DeploymentID: identity.DeploymentID,
						RuntimeTargetID: identity.RuntimeTargetID, ManagedHostID: identity.ManagedHostID, TelemetryProof: identity.TelemetryProof,
					})
					if errors.Is(err, tracesservice.ErrTraceIdentityMismatch) {
						return monitoringservice.ErrMetricIdentityMismatch
					}
					return err
				}))
				agentRoutes.Handle("/api/v1/agent/metrics", metricsIngestHTTP)
			}
		}
		monitoringUseCase := monitoringbiz.NewUseCase(metricsReader, metricsRetention, time.Now)
		monitoringHTTP := monitoringservice.NewHTTP(
			monitoringUseCase,
			func(ctx context.Context, principal security.Principal) ([]string, error) {
				projects, listErr := controlPlaneUseCase.ListProjects(ctx, principal)
				if listErr != nil {
					return nil, listErr
				}
				projectIDs := make([]string, 0, len(projects))
				for _, project := range projects {
					projectIDs = append(projectIDs, project.ID)
				}
				return projectIDs, nil
			},
		)
		if err := productAPI.WithMonitoring(monitoringHTTP, identityHTTP.Authenticate); err != nil {
			return fmt.Errorf("mount monitoring API: %w", err)
		}
		sloRepository := slodata.NewMongoRepository(mongoClient.Database())
		sloMetricsReader := slodata.NewMetricsReader(metricsReader, metricsRetention)
		sloUseCase := slobiz.NewUseCase(sloRepository, sloMetricsReader, id.New, time.Now)
		sloHTTP := sloservice.NewHTTP(sloUseCase, func(ctx context.Context, organizationID, projectID, userID string) (security.Role, error) {
			return controlPlaneStore.ResolveProjectRole(ctx, organizationID, projectID, userID)
		})
		if err := productAPI.WithSLO(sloHTTP, identityHTTP.Authenticate); err != nil {
			return fmt.Errorf("mount SLO API: %w", err)
		}
		tracesRetention, err := cfg.Observability.Traces.RetentionDuration()
		if err != nil {
			return fmt.Errorf("resolve traces retention: %w", err)
		}
		tracesQueryTimeout, err := cfg.Observability.Traces.QueryTimeoutDuration()
		if err != nil {
			return fmt.Errorf("resolve traces query timeout: %w", err)
		}
		var tracesReader tracesbiz.Reader = tracesdata.UnavailableReader{}
		if cfg.Observability.Traces.Enabled {
			tracesReader, err = tracesdata.NewTempoReader(cfg.Observability.Traces.Endpoint, tracesQueryTimeout)
			if err != nil {
				return fmt.Errorf("create Tempo trace reader: %w", err)
			}
			if agentRoutes != nil {
				traceExporter, exporterErr := tracesservice.NewTempoOTLPExporter(cfg.Observability.Traces.Endpoint, tracesQueryTimeout)
				if exporterErr != nil {
					return fmt.Errorf("create Tempo OTLP exporter: %w", exporterErr)
				}
				traceIngestHTTP, ingestErr := tracesservice.NewAgentIngestHTTP(
					managedHostUseCase,
					telemetryResourceResolver,
					traceExporter,
					tracesRetention,
				)
				if ingestErr != nil {
					return fmt.Errorf("create Agent trace ingestion: %w", ingestErr)
				}
				agentRoutes.Handle("/api/v1/agent/traces", traceIngestHTTP)
			}
		}
		tracesUseCase := tracesbiz.NewUseCase(tracesReader, tracesRetention, time.Now)
		tracesHTTP := tracesservice.NewHTTP(
			tracesUseCase,
			func(ctx context.Context, principal security.Principal) ([]string, error) {
				projects, listErr := controlPlaneUseCase.ListProjects(ctx, principal)
				if listErr != nil {
					return nil, listErr
				}
				projectIDs := make([]string, 0, len(projects))
				for _, project := range projects {
					projectIDs = append(projectIDs, project.ID)
				}
				return projectIDs, nil
			},
			tracesRetention,
			tracesQueryTimeout,
		)
		if err := productAPI.WithTraces(tracesHTTP, identityHTTP.Authenticate); err != nil {
			return fmt.Errorf("mount traces API: %w", err)
		}
		alertRepository := alertingdata.NewMongoRepository(mongoClient.Database())
		alertUseCase := alertingbiz.NewUseCase(alertRepository, id.New, time.Now).
			WithAssigneeResolver(alertingdata.NewAssigneeResolver(mongoClient.Database())).
			WithSLOResolver(alertingdata.NewSLOResolver(sloRepository)).
			WithMaintenanceWindows(alertRepository)
		alertSender, err := alertingdata.NewWebhookSender(alertingdata.NewEnvironmentNotificationSecretResolver(), cursorSigningKey)
		if err != nil {
			return fmt.Errorf("create alert notification sender: %w", err)
		}
		alertNotificationUseCase := alertingbiz.NewNotificationUseCase(alertRepository, id.New, time.Now).
			WithVerifier(alertSender)
		alertHTTP, err := alertingservice.NewHTTP(
			alertUseCase,
			func(ctx context.Context, principal security.Principal) ([]string, error) {
				projects, listErr := controlPlaneUseCase.ListProjects(ctx, principal)
				if listErr != nil {
					return nil, listErr
				}
				projectIDs := make([]string, 0, len(projects))
				for _, project := range projects {
					projectIDs = append(projectIDs, project.ID)
				}
				return projectIDs, nil
			},
			func(ctx context.Context, organizationID, projectID, userID string) (security.Role, error) {
				role, resolveErr := controlPlaneStore.ResolveProjectRole(ctx, organizationID, projectID, userID)
				if errors.Is(resolveErr, controlplanebiz.ErrNotFound) {
					return "", security.ErrForbidden
				}
				return role, resolveErr
			},
			cursorSigningKey,
		)
		if err != nil {
			return fmt.Errorf("create alerts HTTP API: %w", err)
		}
		alertHTTP.WithNotifications(alertNotificationUseCase)
		if err := productAPI.WithAlerts(alertHTTP, identityHTTP.Authenticate); err != nil {
			return fmt.Errorf("mount alerts API: %w", err)
		}
		alertNotifier, err := alertingworker.NewNotifier(alertRepository, alertRepository, alertSender, instanceID, 30*time.Second, time.Now)
		if err != nil {
			return fmt.Errorf("create alert notifier: %w", err)
		}
		alertNotifierLoop, err := alertingworker.NewNotifierLoop(alertNotifier, 2*time.Second, 10*time.Second, func(workerErr error) {
			_ = logger.Log(log.LevelError, "component", "alert_notifier", "error", workerErr)
		})
		if err != nil {
			return fmt.Errorf("create alert notifier loop: %w", err)
		}
		alertNotifierWorkerServer = lifecycle.NewServer(alertNotifierLoop)
		if cfg.Observability.Metrics.Enabled {
			alertEvaluator, evaluatorErr := alertingworker.NewEvaluator(alertRepository, metricsReader, id.New, time.Now)
			if evaluatorErr != nil {
				return fmt.Errorf("create alert evaluator: %w", evaluatorErr)
			}
			alertEvaluator.WithSLOs(sloRepository, sloMetricsReader)
			alertEvaluator.WithMaintenanceWindows(alertRepository)
			alertEvaluator.WithLease(alertingdata.NewEvaluatorLease(mongoClient.Database()), instanceID, 55*time.Second)
			alertLoop, loopErr := alertingworker.NewLoop(alertEvaluator, time.Minute, 30*time.Second, func(workerErr error) {
				_ = logger.Log(log.LevelError, "component", "alert_evaluator", "error", workerErr)
			})
			if loopErr != nil {
				return fmt.Errorf("create alert evaluator loop: %w", loopErr)
			}
			alertEvaluatorWorkerServer = lifecycle.NewServer(alertLoop)
		}
		logsRetention, err := cfg.Observability.Logs.RetentionDuration()
		if err != nil {
			return fmt.Errorf("resolve logs retention: %w", err)
		}
		logsQueryTimeout, err := cfg.Observability.Logs.QueryTimeoutDuration()
		if err != nil {
			return fmt.Errorf("resolve logs query timeout: %w", err)
		}
		var logsReader logsbiz.Reader = logsdata.UnavailableReader{}
		if cfg.Observability.Logs.Enabled {
			logsReader, err = logsdata.NewLokiReader(cfg.Observability.Logs.Endpoint, logsQueryTimeout)
			if err != nil {
				return fmt.Errorf("create Loki log reader: %w", err)
			}
			if agentRoutes != nil {
				logsExporter, exporterErr := logsservice.NewLokiOTLPExporter(
					cfg.Observability.Logs.Endpoint,
					logsQueryTimeout,
				)
				if exporterErr != nil {
					return fmt.Errorf("create Loki OTLP exporter: %w", exporterErr)
				}
				ingestHTTP, ingestErr := logsservice.NewAgentIngestHTTP(
					managedHostUseCase,
					logsExporter,
					logsRetention,
				)
				if ingestErr != nil {
					return fmt.Errorf("create Agent log ingestion: %w", ingestErr)
				}
				agentRoutes.Handle("/api/v1/agent/logs", ingestHTTP)
			}
		}
		logsUseCase := logsbiz.NewUseCase(logsReader, logsRetention, time.Now)
		logExportRepository := logsdata.NewMongoExportRepository(mongoClient.Database())
		logExportUseCase, err := logsbiz.NewExportUseCase(logExportRepository, id.New, time.Now, logsRetention)
		if err != nil {
			return fmt.Errorf("create log export use case: %w", err)
		}
		logExportWorkerSuffix, err := id.New()
		if err != nil {
			return fmt.Errorf("create log export worker identity: %w", err)
		}
		logExporter, err := logsworker.NewExporter(logExportRepository, logsReader, instanceID+":"+logExportWorkerSuffix, 3*time.Minute, time.Now)
		if err != nil {
			return fmt.Errorf("create log export worker: %w", err)
		}
		logExportLoop, err := logsworker.NewExporterLoop(logExporter, 2*time.Second, 2*time.Minute, func(workerErr error) {
			_ = logger.Log(log.LevelError, "component", "log_exporter", "error", workerErr)
		})
		if err != nil {
			return fmt.Errorf("create log export loop: %w", err)
		}
		logExportWorkerServer = lifecycle.NewServer(logExportLoop)
		logsHTTP, err := logsservice.NewHTTP(
			logsUseCase,
			func(ctx context.Context, principal security.Principal) ([]string, error) {
				projects, listErr := controlPlaneUseCase.ListProjects(ctx, principal)
				if listErr != nil {
					return nil, listErr
				}
				projectIDs := make([]string, 0, len(projects))
				for _, project := range projects {
					projectIDs = append(projectIDs, project.ID)
				}
				return projectIDs, nil
			},
			logsRetention,
			logsQueryTimeout,
			cursorSigningKey,
		)
		if err != nil {
			return fmt.Errorf("create logs HTTP API: %w", err)
		}
		logsHTTP.WithExports(logExportUseCase)
		if cfg.Observability.Grafana.Enabled {
			logsHTTP.WithAdvancedAnalysis(cfg.Observability.Grafana.ExternalURL)
		}
		if err := productAPI.WithLogs(logsHTTP, identityHTTP.Authenticate); err != nil {
			return fmt.Errorf("mount logs API: %w", err)
		}
		applicationRouteRepository := applicationroutedata.NewMongoRepository(mongoClient.Database())
		diagnosticRepository := diagnosticsdata.NewMongoRepository(mongoClient.Database())
		diagnosticUseCase, err := diagnosticsbiz.NewUseCase(
			diagnosticRepository,
			diagnosticsdata.NewTargetResolver(applicationRouteRepository, controlPlaneStore),
			diagnosticsdata.NewAgentExecutor(agentCommandDispatcher),
			id.New,
			time.Now,
			15*time.Second,
		)
		if err != nil {
			return fmt.Errorf("create diagnostic use case: %w", err)
		}
		if err := productAPI.WithDiagnostics(diagnosticsservice.NewHTTP(diagnosticUseCase), authenticateProject); err != nil {
			return fmt.Errorf("mount diagnostics API: %w", err)
		}
		applicationRouteUseCase, err := applicationroutebiz.NewUseCase(
			applicationRouteRepository,
			applicationroutedata.NewReferenceResolver(controlPlaneStore),
			id.New,
			time.Now,
		)
		if err != nil {
			return fmt.Errorf("create application route use case: %w", err)
		}
		applicationRouteUseCase.WithAudit(mongoClient, auditStore)
		if err := productAPI.WithApplicationRoutes(
			applicationrouteservice.NewHTTP(applicationRouteUseCase), authenticateProject,
		); err != nil {
			return fmt.Errorf("mount application route API: %w", err)
		}
		terminalStore := terminaldata.NewMongoRepository(mongoClient.Database())
		runtimeTargetInventoryConvergence :=
			runtimeinventorydata.NewRuntimeTargetConvergence(
				mongoClient.Database(),
			)
		terminalUseCase, err := terminalbiz.NewUseCase(
			terminalStore,
			terminalStore,
			terminaldata.NewTargetResolver(controlPlaneStore, deploymentStore, managedHostStore),
			terminaldata.NewProjectRoleResolver(controlPlaneStore),
			mongoClient,
			auditStore,
			terminaldata.TicketTokens{},
			id.New,
			time.Now,
		)
		if err != nil {
			return fmt.Errorf("create terminal use case: %w", err)
		}
		directContainerGateway, err := terminaldata.NewDirectContainerGateway(
			runtimeinventorydata.NewEnvironmentDirectCredentialResolver(),
		)
		if err != nil {
			return fmt.Errorf("create direct container terminal gateway: %w", err)
		}
		containerGateways := map[runtimeaccess.Mode]terminalbiz.ContainerGateway{
			runtimeaccess.ModeDirectDocker: directContainerGateway,
		}
		directSSHGateway, err := terminaldata.NewDirectSSHGateway(
			terminaldata.NewEnvironmentSSHPrivateKeyResolver(),
		)
		if err != nil {
			return fmt.Errorf("create direct SSH terminal gateway: %w", err)
		}
		hostGateways := map[runtimeaccess.Mode]terminalbiz.HostGateway{
			runtimeaccess.ModeDirectDocker: directSSHGateway,
		}
		if agentConnectionRegistry != nil {
			agentContainerGateway, gatewayErr :=
				terminaldata.NewAgentContainerGateway(agentConnectionRegistry)
			if gatewayErr != nil {
				return fmt.Errorf("create Agent container terminal gateway: %w", gatewayErr)
			}
			containerGateways[runtimeaccess.ModeAgent] = agentContainerGateway
			agentHostGateway, gatewayErr :=
				terminaldata.NewAgentHostGateway(agentConnectionRegistry)
			if gatewayErr != nil {
				return fmt.Errorf("create Agent host terminal gateway: %w", gatewayErr)
			}
			hostGateways[runtimeaccess.ModeAgent] = agentHostGateway
		}
		terminalUseCase.WithContainerGateway(
			terminaldata.NewContainerGatewayRouter(containerGateways),
		).WithHostGateway(
			terminaldata.NewHostGatewayRouter(hostGateways),
		).WithPrincipalResolver(identityUseCase).WithAdminAccess(identityUseCase, terminaldata.AdminTargets{}, terminaldata.AdminOTP{DB: mongoClient.Database()})
		if err := productAPI.WithTerminal(
			terminalservice.NewHTTP(terminalUseCase, metrics), authenticateProject,
		); err != nil {
			return fmt.Errorf("mount terminal API: %w", err)
		}
		ingressWindow, err := cfg.Security.IngressRateWindowDuration()
		if err != nil {
			return fmt.Errorf("parse ingress rate window: %w", err)
		}
		clientIPs, err := ingress.NewClientIPResolver(cfg.Security.TrustedProxyCIDRs)
		if err != nil {
			return fmt.Errorf("create client IP resolver: %w", err)
		}
		ingressLimiter, err := ingress.NewLimiter(
			ingress.NewMongoGuard(mongoClient.Database()), clientIPs,
			cfg.Security.IngressSourceLimitValue(), cfg.Security.IngressGlobalLimitValue(),
			ingressWindow, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create ingress limiter: %w", err)
		}
		if err := productAPI.WithIngressProtection(ingressLimiter.Protect); err != nil {
			return fmt.Errorf("mount ingress protection: %w", err)
		}
		runtimeInventoryViewUseCase, err := runtimeinventorybiz.NewViewUseCase(
			runtimeInventoryViewRepository,
			auditStore,
			id.New,
			time.Now,
		)
		if err != nil {
			return fmt.Errorf("create runtime inventory view use case: %w", err)
		}
		if err := productAPI.WithRuntimeInventory(
			runtimeinventoryservice.NewHTTP(runtimeInventoryViewUseCase.WithTargets(controlPlaneStore).WithController(runtimeinventorydata.NewAgentControl(agentCommandDispatcher, id.New))),
			authenticateProject,
		); err != nil {
			return fmt.Errorf("mount runtime inventory API: %w", err)
		}
		deploymentHTTP.Composer = &deploymentbiz.Composer{Deploy: deploymentUseCase, Store: deploymentdata.NewComposeStore(mongoClient.Database()), Role: resolveJobRole, Resource: runtimeInventoryViewUseCase.ChangeResource, Log: func(err error) { _ = logger.Log(log.LevelError, "component", "compose", "error", err) }}
		composeServer = lifecycle.NewServer(deploymentHTTP.Composer)
		serviceOverviewHTTP, err := serviceviewservice.NewHTTP(
			controlPlaneUseCase, deploymentUseCase, applicationRouteUseCase,
			runtimeInventoryViewUseCase, monitoringUseCase, logsUseCase, metricsRetention, logsRetention, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create service overview API: %w", err)
		}
		if err := productAPI.WithServiceOverview(serviceOverviewHTTP, authenticateProject); err != nil {
			return fmt.Errorf("mount service overview API: %w", err)
		}
		buildLogRetention, err := cfg.Runtime.BuildWorker.BuildLogRetentionDuration()
		if err != nil {
			return fmt.Errorf("parse Build log retention: %w", err)
		}
		buildRepository := builddata.NewMongoRepository(mongoClient.Database()).WithBuildLogLimits(
			buildLogRetention, cfg.Runtime.BuildWorker.BuildLogMaxBytesValue(),
			cfg.Runtime.BuildWorker.BuildLogChunkBytesValue(),
		)
		buildReferences := builddata.NewConfigurationReferenceLookup(controlPlaneStore)
		sourceProbeTimeout, err := cfg.Product.SourceProbeTimeoutDuration()
		if err != nil {
			return fmt.Errorf("parse source repository probe timeout: %w", err)
		}
		gitSourceGateway, err := builddata.NewGitSourceProberWithNetwork(
			builddata.NewEnvironmentRepositorySecretResolver(),
			builddata.GitNetworkOptions{
				CACertFile: cfg.Product.SourceGitCACertFile, HTTPSProxyURL: cfg.Product.SourceGitHTTPSProxy,
			},
		)
		if err != nil {
			return fmt.Errorf("create Git source prober: %w", err)
		}
		gitSourceGateway.WithTimeout(sourceProbeTimeout)
		buildTriggerWindow, err := cfg.Product.BuildTriggerRateWindowDuration()
		if err != nil {
			return fmt.Errorf("parse build trigger rate window: %w", err)
		}
		buildWebhookWindow, err := cfg.Product.BuildWebhookRateWindowDuration()
		if err != nil {
			return fmt.Errorf("parse build webhook rate window: %w", err)
		}
		buildUseCase := buildbiz.NewUseCase(
			controlPlaneStore,
			buildRepository,
			mongoClient,
			auditStore,
			id.New,
			time.Now,
		).WithSourceProber(gitSourceGateway).
			WithSourceRevisionResolver(gitSourceGateway).
			WithWebhookVerifier(builddata.NewWebhookVerifier(
				builddata.NewEnvironmentWebhookSecretResolver(),
			)).WithWebhookAdmission(
			buildRepository, cfg.Product.BuildWebhookRateLimitValue(), buildWebhookWindow,
		).
			WithBuildTriggerAutomation(
				builddata.BuildTriggerTokens{}, buildRepository,
				cfg.Product.BuildTriggerRateLimitValue(), buildTriggerWindow,
			).WithConfigurationReferences(
			buildReferences,
			buildReferences,
		).WithAutomaticDeploymentReferences(buildReferences).
			WithArtifactReleases(buildRepository, builddata.NewArtifactReleaseAdapter(controlPlaneUseCase).
				WithAutomaticDeployments(deploymentUseCase)).
			WithBuildLogs(buildRepository)
		scheduleServer = lifecycle.NewServer(&buildworker.Scheduler{Once: buildUseCase.RunScheduled, OnError: func(error) {
			_ = logger.Log(log.LevelError, "component", "build_schedule", "msg", "scheduled Git build could not be queued")
		}})
		buildRetirement, err := buildbiz.NewProductResourceRetirement(
			buildRepository, mongoClient, auditStore, id.New, time.Now, 100,
		)
		if err != nil {
			return fmt.Errorf("create build retirement dependency: %w", err)
		}
		buildRetirement.WithArtifactReleaseResolver(
			builddata.NewArtifactReleaseRetirementResolver(controlPlaneStore),
		)
		if err := productAPI.WithBuild(
			buildservice.NewHTTP(buildUseCase).
				WithWebhookMaxBodyBytes(cfg.Product.BuildWebhookMaxBodyBytesValue()),
			authenticateProject,
		); err != nil {
			return fmt.Errorf("mount build API: %w", err)
		}
		supplyChainRepository := supplychaindata.NewMongoRepository(mongoClient.Database())
		registryCredentialProvider :=
			supplychaindata.NewEnvironmentRegistryCredentialProvider(controlPlaneStore)
		var artifactCredentialProvider supplychainbiz.RegistryCredentialProvider = registryCredentialProvider
		allowInternalRegistryPlainHTTP := false
		if cfg.Product.InternalRegistry.Enabled {
			serviceIssuer, issuerErr := internalregistrybiz.NewServiceCredentialIssuer(
				internalRegistryConfig, internalRegistryRepository, passwords, id.New, time.Now,
			)
			if issuerErr != nil {
				return fmt.Errorf("create internal Registry service credential issuer: %w", issuerErr)
			}
			publicURL, _ := url.Parse(cfg.Product.InternalRegistry.PublicURL)
			allowInternalRegistryPlainHTTP = publicURL.Scheme == "http"
			artifactCredentialProvider = supplychaindata.NewInternalRegistryCredentialProvider(
				registryCredentialProvider, publicURL.Host,
				func(ctx context.Context, projectID string) (string, string, []byte, error) {
					credential, issueErr := serviceIssuer.IssueProjectPull(ctx, projectID)
					return credential.Server, credential.Username, []byte(credential.Password), issueErr
				},
			)
		}
		artifactProber, err := supplychaindata.NewOCIArtifactProber(
			supplychaindata.OCIArtifactProberOptions{
				Credentials: artifactCredentialProvider, RegistryCABundle: registryCABundle,
				RegistryHTTPSProxy: cfg.Product.RegistryHTTPSProxy,
				AllowPlainHTTP:     allowInternalRegistryPlainHTTP,
			},
		)
		if err != nil {
			return fmt.Errorf("create OCI Artifact prober: %w", err)
		}
		buildUseCase.WithExternalArtifactRegistration(
			supplychaindata.NewArtifactEvidenceScheduler(
				supplyChainRepository, id.New, time.Now,
			).WithSignatureTrustPolicies(supplyChainRepository).
				WithVulnerabilityScanning(),
			artifactProber,
		)
		internalRegistryUseCase.WithArtifactImporter(internalRegistryArtifactImporter{builds: buildUseCase})
		supplyChainUseCase, err := supplychainbiz.NewUseCase(
			controlPlaneStore,
			supplychaindata.NewArtifactLookupAdapter(buildRepository),
			supplyChainRepository,
		)
		if err != nil {
			return fmt.Errorf("create supply-chain use case: %w", err)
		}
		evidenceContentReader, err := supplychaindata.NewOCIContentReader(
			supplychaindata.OCIContentReaderOptions{
				Credentials:        artifactCredentialProvider,
				AllowPlainHTTP:     allowInternalRegistryPlainHTTP,
				MaxDocumentBytes:   cfg.Runtime.EvidenceWorker.MaxDocumentBytesValue(),
				RegistryCABundle:   registryCABundle,
				RegistryHTTPSProxy: cfg.Product.RegistryHTTPSProxy,
			},
		)
		if err != nil {
			return fmt.Errorf("create OCI Evidence content reader: %w", err)
		}
		supplyChainUseCase.WithContentReader(evidenceContentReader)
		supplyChainUseCase.WithVerificationRepository(supplyChainRepository)
		supplyChainUseCase.WithVulnerabilityObservations(supplyChainRepository, time.Now)
		deploymentAdmission, err := supplychaindata.NewDeploymentAdmissionEvaluator(
			supplychaindata.DeploymentAdmissionOptions{
				Releases: controlPlaneStore, Artifacts: supplychaindata.NewArtifactLookupAdapter(buildRepository),
				Policies: supplyChainRepository, Evidence: supplyChainRepository, Content: evidenceContentReader,
				Verifications: supplyChainRepository, TrustPolicies: supplyChainRepository,
				Vulnerabilities: supplyChainRepository, Waivers: supplyChainRepository, Now: time.Now,
			},
		)
		if err != nil {
			return fmt.Errorf("create deployment admission evaluator: %w", err)
		}
		deploymentUseCase.WithAdmissionEvaluator(deploymentAdmission)
		signatureTrustPolicies, err := supplychainbiz.NewSignatureTrustPolicyUseCase(
			controlPlaneStore, supplyChainRepository, id.New, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create signature trust policy use case: %w", err)
		}
		signatureTrustPolicies.WithAudit(mongoClient, auditStore)
		signatureSigningProfiles, err := supplychainbiz.NewSignatureSigningProfileUseCase(
			controlPlaneStore, supplyChainRepository, supplyChainRepository, id.New, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create signature signing profile use case: %w", err)
		}
		signatureSigningProfiles.WithAudit(mongoClient, auditStore)
		signatureVerifications, err := supplychainbiz.NewSignatureVerificationUseCase(
			supplychaindata.NewArtifactLookupAdapter(buildRepository), supplyChainRepository,
			supplyChainRepository, id.New, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create signature verification use case: %w", err)
		}
		signatureVerifications.WithAudit(mongoClient, auditStore)
		vulnerabilityScans, err := supplychainbiz.NewVulnerabilityScanUseCase(
			supplychaindata.NewArtifactLookupAdapter(buildRepository), supplyChainRepository, id.New, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create vulnerability scan use case: %w", err)
		}
		vulnerabilityScans.WithAudit(mongoClient, auditStore)
		vulnerabilityWaivers, err := supplychainbiz.NewVulnerabilityWaiverUseCase(
			controlPlaneStore, supplychaindata.NewArtifactLookupAdapter(buildRepository),
			supplyChainRepository, id.New, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create vulnerability waiver use case: %w", err)
		}
		vulnerabilityWaivers.WithAudit(mongoClient, auditStore)
		deploymentPolicies, err := supplychainbiz.NewDeploymentPolicyUseCase(
			controlPlaneStore, controlPlaneStore, supplyChainRepository, id.New, time.Now,
		)
		if err != nil {
			return fmt.Errorf("create deployment policy use case: %w", err)
		}
		deploymentPolicies.WithAudit(mongoClient, auditStore)
		if err := productAPI.WithSupplyChain(
			supplychainservice.NewHTTP(supplyChainUseCase).
				WithSignatureTrustPolicies(signatureTrustPolicies).
				WithSignatureSigningProfiles(signatureSigningProfiles).
				WithSignatureVerifications(signatureVerifications).
				WithVulnerabilityScans(vulnerabilityScans).
				WithVulnerabilityWaivers(vulnerabilityWaivers).
				WithDeploymentPolicies(deploymentPolicies), authenticateProject,
		); err != nil {
			return fmt.Errorf("mount supply-chain API: %w", err)
		}
		if cfg.Product.VulnerabilityRescanEnabled {
			pollInterval, durationErr := cfg.Product.VulnerabilityRescanPollIntervalDuration()
			if durationErr != nil {
				return durationErr
			}
			retryInterval, durationErr := cfg.Product.VulnerabilityRescanRetryIntervalDuration()
			if durationErr != nil {
				return durationErr
			}
			operationTimeout, durationErr := cfg.Product.VulnerabilityRescanOperationTimeoutDuration()
			if durationErr != nil {
				return durationErr
			}
			scheduler, schedulerErr := supplychainbiz.NewVulnerabilityRescanScheduler(
				supplyChainRepository,
				supplychaindata.NewArtifactLookupAdapter(buildRepository),
				supplyChainRepository,
				time.Now,
				retryInterval,
				cfg.Product.VulnerabilityRescanCandidateLimitValue(),
			)
			if schedulerErr != nil {
				return fmt.Errorf("create vulnerability rescan scheduler: %w", schedulerErr)
			}
			rescanLoop, loopErr := supplychainworker.NewLoop(
				scheduler, pollInterval, operationTimeout,
				func(workerErr error) {
					_ = logger.Log(
						log.LevelError,
						"component", "vulnerability_rescan_worker",
						"error", workerErr,
					)
				},
			)
			if loopErr != nil {
				return fmt.Errorf("create vulnerability rescan worker loop: %w", loopErr)
			}
			rescanLoop.WithObservability(func(result string, duration time.Duration) {
				metrics.RecordWorkerPoll("vulnerability_rescan", result, duration)
			})
			vulnerabilityRescanWorkerServer = lifecycle.NewServer(rescanLoop)
		}
		if cfg.Runtime.DeploymentWorker.Enabled {
			pollInterval, err := cfg.Runtime.DeploymentWorker.PollIntervalDuration()
			if err != nil {
				return err
			}
			leaseDuration, err := cfg.Runtime.DeploymentWorker.LeaseDurationValue()
			if err != nil {
				return err
			}
			operationTimeout, err := cfg.Runtime.DeploymentWorker.OperationTimeoutDuration()
			if err != nil {
				return err
			}
			runtimeGateways := map[runtimeaccess.Mode]deploymentbiz.RuntimeGateway{
				runtimeaccess.ModeDirectDocker: deploymentdata.
					NewDockerGateway().
					WithFence(deploymentStore),
			}
			if agentCommandDispatcher != nil {
				agentGateway, gatewayErr :=
					deploymentdata.NewAgentDockerGateway(
						agentCommandDispatcher,
						deploymentStore,
						id.New,
						time.Now,
						operationTimeout,
						cursorSigningKey,
					)
				if gatewayErr != nil {
					return fmt.Errorf(
						"create Agent deployment gateway: %w",
						gatewayErr,
					)
				}
				runtimeGateways[runtimeaccess.ModeAgent] =
					agentGateway
			}
			runtimeGateway := deploymentdata.NewRuntimeGatewayRouter(
				runtimeGateways,
			)
			secretResolver := deploymentdata.NewEnvironmentSecretResolver()
			executionResolver := deploymentdata.NewExecutionResolver(controlPlaneStore)
			executor, err := deploymentworker.NewRuntimeExecutor(
				executionResolver,
				secretResolver,
				runtimeGateway,
			)
			if err != nil {
				return fmt.Errorf("create deployment executor: %w", err)
			}
			executor.WithRegistryCredentials(secretResolver).
				WithConfiguration(secretResolver).
				WithManagedIngressObservability(metrics.RecordManagedIngressOperation)
			managedIngressEnabled := false
			if agentCommandDispatcher != nil {
				// Ingress commands have a shorter deadline than the full image pull and rollout.
				routeGateway, gatewayErr := applicationroutedata.NewAgentGateway(
					agentCommandDispatcher, id.New, time.Now, min(operationTimeout, 5*time.Minute),
				)
				if gatewayErr != nil {
					return fmt.Errorf("create Agent application route gateway: %w", gatewayErr)
				}
				cutoverStore, storeErr := applicationroutedata.NewMongoCutoverStore(
					mongoClient.Database(), mongoClient, time.Now,
				)
				if storeErr != nil {
					return fmt.Errorf("create application route cutover store: %w", storeErr)
				}
				cutoverStore.WithAudit(auditStore, id.New)
				cutover, cutoverErr := applicationroutebiz.NewCutoverCoordinator(
					cutoverStore, routeGateway,
				)
				if cutoverErr != nil {
					return fmt.Errorf("create application route cutover coordinator: %w", cutoverErr)
				}
				if reader, ok := metricsReader.(applicationroutebiz.RolloutMetrics); ok {
					cutover.WithRolloutMetrics(reader)
					if metrics, ok := reader.(deploymentworker.WatchMetrics); ok {
						watchServer = lifecycle.NewServer(&deploymentworker.Watcher{Store: deploymentStore, Metrics: metrics, Actions: deploymentUseCase, OnError: func(error) {
							_ = logger.Log(log.LevelError, "component", "rollout_monitor", "msg", "monitoring check failed")
						}})
					}
				}
				if _, configureErr := executor.WithManagedIngress(cutover, 30*time.Second); configureErr != nil {
					return fmt.Errorf("configure managed application ingress: %w", configureErr)
				}
				routeBackendResolver, resolverErr :=
					deploymentdata.NewApplicationRouteBackendResolver(
						deploymentStore, controlPlaneStore,
					)
				if resolverErr != nil {
					return fmt.Errorf("create application route backend resolver: %w", resolverErr)
				}
				routeReconciliationStore, storeErr :=
					applicationroutedata.NewMongoReconciliationStore(
						mongoClient.Database(), mongoClient, time.Now,
					)
				if storeErr != nil {
					return fmt.Errorf("create application route reconciliation store: %w", storeErr)
				}
				routeReconciliationStore.WithAudit(auditStore, id.New)
				routeReconciliation, reconciliationErr :=
					applicationroutebiz.NewReconciliationCoordinator(
						routeBackendResolver, routeReconciliationStore, routeGateway,
					)
				if reconciliationErr != nil {
					return fmt.Errorf("create application route reconciliation coordinator: %w", reconciliationErr)
				}
				applicationRouteUseCase.WithReconciliation(
					applicationRouteRepository, routeReconciliation,
				)
				routeReconciliationLoop, reconciliationLoopErr :=
					applicationrouteworker.NewReconciliationLoop(
						applicationRouteUseCase, 16, pollInterval, operationTimeout,
						func(workerErr error) {
							_ = logger.Log(log.LevelError,
								"component", "application_route_reconciliation_worker",
								"error", workerErr)
						},
					)
				if reconciliationLoopErr != nil {
					return fmt.Errorf("create application route reconciliation worker loop: %w", reconciliationLoopErr)
				}
				routeReconciliationLoop.WithObservability(func(result string, duration time.Duration) {
					metrics.RecordWorkerPoll("application_route_reconciliation", result, duration)
				})
				applicationRouteReconciliationWorkerServer =
					lifecycle.NewServer(routeReconciliationLoop)
				routeRetirementStore, storeErr := applicationroutedata.NewMongoRetirementStore(
					mongoClient.Database(), mongoClient, time.Now,
				)
				if storeErr != nil {
					return fmt.Errorf("create application route retirement store: %w", storeErr)
				}
				routeRetirementStore.WithAudit(auditStore, id.New)
				routeRetirement, retirementErr := applicationroutebiz.NewRetirementCoordinator(
					routeRetirementStore, routeGateway,
				)
				if retirementErr != nil {
					return fmt.Errorf("create application route retirement coordinator: %w", retirementErr)
				}
				applicationRouteUseCase.WithRetirement(
					applicationRouteRepository, routeRetirement,
				)
				routeRetirementLoop, loopErr := applicationrouteworker.NewRetirementLoop(
					applicationRouteUseCase, 16, pollInterval, operationTimeout,
					func(workerErr error) {
						_ = logger.Log(log.LevelError,
							"component", "application_route_retirement_worker",
							"error", workerErr)
					},
				)
				if loopErr != nil {
					return fmt.Errorf("create application route retirement worker loop: %w", loopErr)
				}
				routeRetirementLoop.WithObservability(func(result string, duration time.Duration) {
					metrics.RecordWorkerPoll("application_route_retirement", result, duration)
				})
				applicationRouteRetirementWorkerServer = lifecycle.NewServer(routeRetirementLoop)
				managedIngressEnabled = true
			}
			retirement, retirementErr := deploymentbiz.NewRuntimeTargetRetirement(
				deploymentStore, secretResolver, runtimeGateway,
				mongoClient, auditStore, id.New, time.Now,
			)
			if retirementErr != nil {
				return fmt.Errorf("create runtime target retirement: %w", retirementErr)
			}
			retirement.WithConnectionResolver(
				deploymentdata.NewRetirementConnectionResolver(controlPlaneStore),
			)
			retirementAdapter := deploymentdata.NewRuntimeTargetRetirementAdapter(retirement)
			controlPlaneUseCase.WithRuntimeTargetRetirement(
				controlPlaneStore,
				retirementAdapter,
			).WithRuntimeTargetDependencies(
				terminalUseCase,
				runtimeTargetInventoryConvergence,
				applicationRouteUseCase,
			).WithProductResourceRetirement(controlPlaneStore, retirementAdapter).
				WithProductResourceDependencies(
					applicationRouteUseCase, buildRetirement, terminalUseCase,
				)
			retirementLoop, retirementLoopErr :=
				controlplaneworker.NewRuntimeTargetRetirementLoop(
					controlPlaneUseCase, 16, pollInterval, operationTimeout,
					func(workerErr error) {
						_ = logger.Log(
							log.LevelError,
							"component", "runtime_target_retirement_worker",
							"error", workerErr,
						)
					},
				)
			if retirementLoopErr != nil {
				return fmt.Errorf(
					"create runtime target retirement worker loop: %w",
					retirementLoopErr,
				)
			}
			retirementLoop.WithObservability(
				func(result string, duration time.Duration) {
					metrics.RecordWorkerPoll(
						"runtime_target_retirement", result, duration,
					)
				},
			)
			runtimeTargetRetirementWorkerServer = lifecycle.NewServer(retirementLoop)
			resourceRetirementLoop, resourceRetirementLoopErr :=
				controlplaneworker.NewProductResourceRetirementLoop(
					controlPlaneUseCase, 16, pollInterval, operationTimeout,
					func(workerErr error) {
						_ = logger.Log(
							log.LevelError,
							"component", "product_resource_retirement_worker",
							"error", workerErr,
						)
					},
				)
			if resourceRetirementLoopErr != nil {
				return fmt.Errorf("create product resource retirement worker loop: %w", resourceRetirementLoopErr)
			}
			resourceRetirementLoop.WithObservability(
				func(result string, duration time.Duration) {
					metrics.RecordWorkerPoll("product_resource_retirement", result, duration)
				},
			)
			productResourceRetirementWorkerServer = lifecycle.NewServer(resourceRetirementLoop)
			runner, err := deploymentworker.NewRunner(
				deploymentStore, executor, instanceID, leaseDuration, time.Now,
			)
			if err != nil {
				return fmt.Errorf("create deployment runner: %w", err)
			}
			runner.WithAudit(mongoClient, auditStore, id.New)
			runner.Recovery = deploymentUseCase
			if managedIngressEnabled {
				runner.WithControlPlaneCommitter(executor.MarkControlPlaneCommitted)
			}
			runner.WithObservability(tracing.Tracer(serviceName + ".deployment_worker"))
			loop, err := deploymentworker.NewLoop(
				runner, pollInterval, operationTimeout,
				func(workerErr error) {
					category := deploymentbiz.CategorizeExecutionError(
						workerErr, deploymentbiz.FailureUnknown,
					)
					_ = logger.Log(
						log.LevelError,
						"component", "deployment_worker",
						"failure.category", category,
					)
				},
			)
			if err != nil {
				return fmt.Errorf("create deployment worker loop: %w", err)
			}
			loop.WithObservability(func(result string, duration time.Duration) {
				metrics.RecordWorkerPoll("deployment", result, duration)
			})
			deploymentWorkerServer = lifecycle.NewServer(loop)
		}
		if cfg.Runtime.InventoryWorker.Enabled {
			pollInterval, durationErr :=
				cfg.Runtime.InventoryWorker.PollIntervalDuration()
			if durationErr != nil {
				return durationErr
			}
			syncInterval, durationErr :=
				cfg.Runtime.InventoryWorker.SyncIntervalDuration()
			if durationErr != nil {
				return durationErr
			}
			retryInterval, durationErr :=
				cfg.Runtime.InventoryWorker.RetryIntervalDuration()
			if durationErr != nil {
				return durationErr
			}
			leaseDuration, durationErr :=
				cfg.Runtime.InventoryWorker.LeaseDurationValue()
			if durationErr != nil {
				return durationErr
			}
			operationTimeout, durationErr :=
				cfg.Runtime.InventoryWorker.OperationTimeoutDuration()
			if durationErr != nil {
				return durationErr
			}
			commandTimeout, durationErr :=
				cfg.Runtime.InventoryWorker.CommandTimeoutDuration()
			if durationErr != nil {
				return durationErr
			}
			eventPollInterval, durationErr :=
				cfg.Runtime.InventoryWorker.EventPollIntervalDuration()
			if durationErr != nil {
				return durationErr
			}
			eventWait, durationErr :=
				cfg.Runtime.InventoryWorker.EventWaitDuration()
			if durationErr != nil {
				return durationErr
			}
			inventoryRepository := runtimeinventorydata.NewMongoRepository(
				mongoClient.Database(),
			).WithOwnershipVerifier(
				runtimeinventorydata.NewMongoOwnershipVerifier(mongoClient.Database()),
			)
			scheduleRepository :=
				runtimeinventorydata.NewMongoScheduleRepository(
					mongoClient.Database(),
				)
			directCredentials :=
				runtimeinventorydata.NewEnvironmentDirectCredentialResolver()
			directCollector, collectorErr :=
				runtimeinventorydata.NewDirectTargetCollector(
					directCredentials,
					inventoryRepository,
					id.New,
					time.Now,
					cfg.Runtime.InventoryWorker.MaxChunkBytesValue(),
				)
			if collectorErr != nil {
				return fmt.Errorf(
					"create direct runtime inventory collector: %w",
					collectorErr,
				)
			}
			directCollector.WithEventHints(scheduleRepository)
			collectors := map[runtimeaccess.Mode]runtimeinventorybiz.Collector{
				runtimeaccess.ModeDirectDocker: directCollector,
			}
			directEventCollector, eventCollectorErr :=
				runtimeinventorydata.NewDirectEventCollector(
					directCredentials,
					scheduleRepository,
					eventWait,
					time.Now,
				)
			if eventCollectorErr != nil {
				return fmt.Errorf(
					"create direct runtime inventory event collector: %w",
					eventCollectorErr,
				)
			}
			eventCollectors :=
				map[runtimeaccess.Mode]runtimeinventorybiz.EventCollector{
					runtimeaccess.ModeDirectDocker: directEventCollector,
				}
			if agentCommandDispatcher != nil {
				agentCollector, agentCollectorErr :=
					runtimeinventorydata.NewAgentCollector(
						agentCommandDispatcher,
						inventoryRepository,
						id.New,
						time.Now,
						commandTimeout,
						cfg.Runtime.InventoryWorker.MaxChunkBytesValue(),
					)
				if agentCollectorErr != nil {
					return fmt.Errorf(
						"create Agent runtime inventory collector: %w",
						agentCollectorErr,
					)
				}
				agentCollector.WithEventHints(scheduleRepository)
				collectors[runtimeaccess.ModeAgent] = agentCollector
				agentEventCollector, agentEventCollectorErr :=
					runtimeinventorydata.NewAgentEventCollector(
						agentCommandDispatcher,
						scheduleRepository,
						id.New,
						time.Now,
						commandTimeout,
						eventWait,
					)
				if agentEventCollectorErr != nil {
					return fmt.Errorf(
						"create Agent runtime inventory event collector: %w",
						agentEventCollectorErr,
					)
				}
				eventCollectors[runtimeaccess.ModeAgent] = agentEventCollector
			}
			inventoryRunner, runnerErr := runtimeinventoryworker.NewRunner(
				scheduleRepository,
				runtimeinventorydata.NewCollectorRouter(collectors),
				instanceID,
				leaseDuration,
				syncInterval,
				retryInterval,
				cfg.Runtime.InventoryWorker.CandidateLimitValue(),
				time.Now,
			)
			if runnerErr != nil {
				return fmt.Errorf("create runtime inventory runner: %w", runnerErr)
			}
			inventoryRunner.WithObservability(
				tracing.Tracer(serviceName + ".runtime_inventory_worker"),
			)
			inventoryLoop, loopErr := runtimeinventoryworker.NewLoop(
				inventoryRunner,
				pollInterval,
				operationTimeout,
				cfg.Runtime.InventoryWorker.ConcurrencyValue(),
				func(error) {
					_ = logger.Log(
						log.LevelError,
						"component", "runtime_inventory_worker",
						"failure.category", "collection_failed",
					)
				},
			)
			if loopErr != nil {
				return fmt.Errorf("create runtime inventory worker loop: %w", loopErr)
			}
			inventoryLoop.WithObservability(func(result string, duration time.Duration) {
				metrics.RecordWorkerPoll("runtime_inventory", result, duration)
			})
			inventoryWorkerServer = lifecycle.NewServer(inventoryLoop)
			inventoryEventRunner, eventRunnerErr :=
				runtimeinventoryworker.NewEventRunner(
					scheduleRepository,
					runtimeinventorydata.NewEventCollectorRouter(eventCollectors),
					instanceID+"-inventory-events",
					leaseDuration,
					eventPollInterval,
					retryInterval,
					cfg.Runtime.InventoryWorker.CandidateLimitValue(),
					time.Now,
				)
			if eventRunnerErr != nil {
				return fmt.Errorf(
					"create runtime inventory event runner: %w",
					eventRunnerErr,
				)
			}
			inventoryEventRunner.WithObservability(
				tracing.Tracer(serviceName + ".runtime_inventory_event_worker"),
			)
			inventoryEventLoop, eventLoopErr :=
				runtimeinventoryworker.NewLoop(
					inventoryEventRunner,
					eventPollInterval,
					operationTimeout,
					cfg.Runtime.InventoryWorker.EventConcurrencyValue(),
					func(error) {
						_ = logger.Log(
							log.LevelError,
							"component", "runtime_inventory_event_worker",
							"failure.category", "event_collection_failed",
						)
					},
				)
			if eventLoopErr != nil {
				return fmt.Errorf(
					"create runtime inventory event worker loop: %w",
					eventLoopErr,
				)
			}
			inventoryEventLoop.WithObservability(func(result string, duration time.Duration) {
				metrics.RecordWorkerPoll("runtime_inventory_events", result, duration)
			})
			inventoryEventWorkerServer = lifecycle.NewServer(inventoryEventLoop)
		}
	}
	httpServer, err := server.NewHTTPServer(
		cfg.Server.HTTP,
		healthChecker,
		metaService,
		productAPI,
		metrics,
		tracing,
		logger,
	)
	if err != nil {
		return fmt.Errorf("create HTTP server: %w", err)
	}

	managedServers := []transport.Server{httpServer}
	if watchServer != nil {
		managedServers = append(managedServers, watchServer)
	}
	if deploymentWorkerServer != nil {
		managedServers = append(managedServers, deploymentWorkerServer)
	}
	if applicationRouteReconciliationWorkerServer != nil {
		managedServers = append(managedServers, applicationRouteReconciliationWorkerServer)
	}
	if applicationRouteRetirementWorkerServer != nil {
		managedServers = append(managedServers, applicationRouteRetirementWorkerServer)
	}
	if runtimeTargetRetirementWorkerServer != nil {
		managedServers = append(managedServers, runtimeTargetRetirementWorkerServer)
	}
	if productResourceRetirementWorkerServer != nil {
		managedServers = append(managedServers, productResourceRetirementWorkerServer)
	}
	if inventoryWorkerServer != nil {
		managedServers = append(managedServers, inventoryWorkerServer)
	}
	if inventoryEventWorkerServer != nil {
		managedServers = append(managedServers, inventoryEventWorkerServer)
	}
	if vulnerabilityRescanWorkerServer != nil {
		managedServers = append(managedServers, vulnerabilityRescanWorkerServer)
	}
	if alertEvaluatorWorkerServer != nil {
		managedServers = append(managedServers, alertEvaluatorWorkerServer)
	}
	if alertNotifierWorkerServer != nil {
		managedServers = append(managedServers, alertNotifierWorkerServer)
	}
	if scheduleServer != nil {
		managedServers = append(managedServers, scheduleServer)
	}
	if composeServer != nil {
		managedServers = append(managedServers, composeServer)
	}
	if registryCleanupServer != nil {
		managedServers = append(managedServers, registryCleanupServer)
	}
	if logExportWorkerServer != nil {
		managedServers = append(managedServers, logExportWorkerServer)
	}
	if agentControlServer != nil {
		managedServers = append(managedServers, agentControlServer)
	}
	if bridge {
		// The original process exclusively owns mTLS streams, monitors and worker leases.
		managedServers = []transport.Server{httpServer}
	}
	application := serverapp.NewServer(
		serviceName,
		version,
		instanceID,
		healthChecker,
		shutdownTimeout,
		logger,
		cleanup,
		managedServers...,
	)
	return application.Run()
}
