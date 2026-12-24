.PHONY: fmt fmt-check mod-verify vet test workflow-validate test-integration test-alert-transition-integration test-prometheus-integration test-loki-integration test-tempo-integration test-observability-providers test-changed-coverage test-runtime-integration test-ingress-integration test-build-integration test-git-compatibility test-supply-chain-integration test-registry-replica-integration test-vulnerability-integration test-vulnerability-db-updater-image test-private-sigstore-integration test-build-security test-isolated-egress test-terminal-security test-terminal-process test-community-deployment test-community-integration test-release-candidate test-agent-package test-agent-release test-agent-systemd test-agent-enrollment-process test-agent-control-process test-agent-rotation-process test-agent-dual-process test-agent-dual-runtime-process verify-observability-images verify-registry-images build build-server build-agent build-build-worker build-egress-gateway build-evidence-worker build-vulnerability-db-updater package-agent package-agent-release docker-build-worker docker-egress-gateway docker-evidence-worker docker-vulnerability-db-updater observability-acceptance logs-acceptance alert-webhook-fixture alerts-acceptance registry-acceptance production-report production-manifest production-evidence api-validate api-breaking check vuln run run-agent run-build-worker run-egress-gateway run-evidence-worker run-vulnerability-db-updater

VERSION ?= dev
COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell git show -s --format=%cI HEAD 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)
GOVULNCHECK_VERSION := v1.6.0
OASDIFF_VERSION := v1.25.0
OASDIFF_BREAKING_ALLOWLIST ?= .github/oasdiff-breaking-allowlist.md
ACTIONLINT_VERSION := v1.7.12
AGENT_GOOS ?= linux
AGENT_GOARCH ?= amd64
ALLOW_DIRTY_RELEASE ?= 0
AGENT_RELEASE_BINARY := bin/owndock-agent-$(AGENT_GOOS)-$(AGENT_GOARCH)
CHANGED_COVERAGE_THRESHOLD ?= 80
CHANGED_COVERAGE_DIRECTORY ?= bin/coverage
CHANGED_COVERAGE_EXCLUSIONS ?= .github/changed-coverage-exclusions.txt

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

fmt-check:
	@test -z "$$(gofmt -l $$(find . -name '*.go' -not -path './vendor/*'))"

mod-verify:
	go mod verify

vet:
	go vet ./...

test:
	go test ./...

workflow-validate:
	go run github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION) .github/workflows/*.yml

test-integration:
	OWNDOCK_RUN_MONGO_INTEGRATION=1 go test ./internal/platform/mongo \
		-run 'TestMongo(ReplicaSet|PrimaryFailover|AuthenticatedReplicaSet|TLSReplicaSet)Integration' -count=1 -timeout=7m

test-alert-transition-integration:
	@test -n "$(OWNDOCK_ALERT_TRANSITION_MONGODB_URI)" || (echo "OWNDOCK_ALERT_TRANSITION_MONGODB_URI must name a disposable-compatible MongoDB Replica Set" >&2; exit 2)
	OWNDOCK_RUN_ALERT_TRANSITION_INTEGRATION=1 go test ./internal/platform/mongo \
		-run '^TestAlertIncidentTransitionIntegration$$' -count=1 -timeout=2m

test-prometheus-integration:
	OWNDOCK_RUN_PROMETHEUS_INTEGRATION=1 go test ./internal/modules/monitoring/data \
		-run '^TestPrometheusProviderIntegration$$' -count=1 -timeout=2m

test-loki-integration:
	OWNDOCK_RUN_LOKI_INTEGRATION=1 go test ./internal/modules/logs/data \
		-run '^TestLokiProviderIntegration$$' -count=1 -timeout=2m

test-tempo-integration:
	OWNDOCK_RUN_TEMPO_INTEGRATION=1 go test ./internal/modules/traces/data \
		-run '^TestTempoProviderIntegration$$' -count=1 -timeout=2m

test-observability-providers:
	$(MAKE) test-prometheus-integration
	$(MAKE) test-loki-integration
	$(MAKE) test-tempo-integration

test-changed-coverage:
	@test -n "$(COVERAGE_BASE)" || (echo "COVERAGE_BASE must be an immutable Git commit" && exit 2)
	@mkdir -p $(CHANGED_COVERAGE_DIRECTORY)
	go test -count=1 -covermode=atomic \
		-coverprofile=$(CHANGED_COVERAGE_DIRECTORY)/unit.out ./...
	go test -count=1 -covermode=atomic -coverpkg=./internal/modules/... \
		-coverprofile=$(CHANGED_COVERAGE_DIRECTORY)/http-contract.out \
		./internal/server -run TestHTTPImplementationMatchesOpenAPI
	OWNDOCK_RUN_MONGO_INTEGRATION=1 go test -count=1 -timeout=5m \
		-covermode=atomic -coverpkg=./internal/... \
		-coverprofile=$(CHANGED_COVERAGE_DIRECTORY)/mongo.out \
		./internal/platform/mongo -run TestMongoReplicaSetIntegration
	OWNDOCK_RUN_SUPPLY_CHAIN_INTEGRATION=1 go test -count=1 -timeout=3m \
		-covermode=atomic -coverpkg=./internal/modules/... \
		-coverprofile=$(CHANGED_COVERAGE_DIRECTORY)/supply-chain.out \
		./internal/modules/supplychain/data -run 'Test.*WithRealRegistry'
	OWNDOCK_RUN_MONGO_INTEGRATION=1 go test -count=1 -timeout=3m -covermode=atomic \
		-coverprofile=$(CHANGED_COVERAGE_DIRECTORY)/events.out ./cmd/owndock-event-reader
	go run ./internal/tools/changedcoverage \
		-base "$(COVERAGE_BASE)" \
		-profile $(CHANGED_COVERAGE_DIRECTORY)/events.out \
		-profile $(CHANGED_COVERAGE_DIRECTORY)/unit.out \
		-profile $(CHANGED_COVERAGE_DIRECTORY)/http-contract.out \
		-profile $(CHANGED_COVERAGE_DIRECTORY)/mongo.out \
		-profile $(CHANGED_COVERAGE_DIRECTORY)/supply-chain.out \
		-exclude-file $(CHANGED_COVERAGE_EXCLUSIONS) \
		-threshold $(CHANGED_COVERAGE_THRESHOLD)

test-runtime-integration:
	OWNDOCK_RUN_DOCKER_INTEGRATION=1 go test ./internal/modules/deployment/data -run 'TestDockerGateway(Engine|MTLSEnginePartitionAndRecovery|MTLSCutoverRenameFailureAndRecovery)Integration' -count=1 -timeout=5m
	OWNDOCK_RUN_DOCKER_INTEGRATION=1 go test ./internal/agent/runtime -run 'TestDockerExecutor(Integration|TwoIsolatedEnginesIntegration)' -count=1 -timeout=10m
	OWNDOCK_RUN_DOCKER_INTEGRATION=1 go test ./internal/agent/telemetry -run TestLogTailerDockerIntegration -count=1 -timeout=3m
	$(MAKE) test-agent-dual-runtime-process

test-ingress-integration:
	@test "$$(uname -s)" = "Linux" || (echo "test-ingress-integration requires a Linux Docker host" && exit 2)
	OWNDOCK_RUN_INGRESS_INTEGRATION=1 go test ./internal/agent/runtime \
		-run 'Test(CaddyGatewayRealTrafficCutoverRollbackAndResume|ManagedIngressDeploymentWorkerEngineAndGateway)Integration' \
		-count=1 -timeout=8m

test-build-integration:
	OWNDOCK_RUN_BUILDKIT_INTEGRATION=1 go test ./internal/modules/build/data \
		-run TestBuildKitRootlessMTLSRegistryIntegration -count=1 -timeout=5m

test-git-compatibility:
	go test ./internal/modules/build/data \
		-run 'TestGit(HTTPSProbeAndCheckoutUseExplicitCAAndProxy|SSHProberUsesPinnedHostAndDeployKeyAgainstRealService|CheckoutRejectsHighlyCompressedRepositoryExpansion|CheckoutRejectsLargeIncompressiblePackBeforeCheckout|CheckoutRejectsDeepAndHighFileCountRepositoriesBeforeMaterialization|TreeInspectionRejectsUntrustedExpansionBeforeCheckout)' \
		-count=1 -timeout=2m

test-supply-chain-integration:
	OWNDOCK_RUN_SUPPLY_CHAIN_INTEGRATION=1 go test ./internal/modules/supplychain/data \
		-run 'Test.*WithRealRegistry' -count=1 -timeout=3m

test-registry-replica-integration:
	OWNDOCK_RUN_SUPPLY_CHAIN_INTEGRATION=1 go test ./internal/modules/supplychain/data \
		-run '^TestRegistrySharedStorageReplicasWithRealRegistry$$' -count=1 -timeout=3m

test-vulnerability-integration:
	OWNDOCK_RUN_VULNERABILITY_INTEGRATION=1 go test ./internal/modules/supplychain/data \
		-run 'TestTrivy(VulnerabilityScanWithPinnedDatabaseAndRegistry|DatabaseSnapshotWithPrivateTLSRegistry)' \
		-count=1 -timeout=8m

test-vulnerability-db-updater-image:
	$(MAKE) docker-vulnerability-db-updater VERSION=integration
	@test "$$(docker image inspect owndock-vulnerability-db-updater:integration --format '{{.Config.User}}')" = "65532:65532"
	docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
		--pids-limit 64 --memory 2g --cpus 1 \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=268435456,mode=1777 \
		--volume /var/lib/owndock/trivy-db \
		owndock-vulnerability-db-updater:integration -timeout 8m

test-private-sigstore-integration:
	OWNDOCK_RUN_PRIVATE_SIGSTORE_INTEGRATION=1 go test ./internal/modules/supplychain/data \
		-run TestCosignKeylessVerificationWithPrivateSigstore -count=1 -timeout=5m

test-build-security:
	go test -race ./internal/modules/build/... -count=1
	$(MAKE) test-git-compatibility
	OWNDOCK_RUN_STORAGE_QUOTA_INTEGRATION=1 go test ./internal/modules/build/worker \
		-run TestWorkspaceHardQuotaDockerIntegration -count=1 -timeout=2m
	OWNDOCK_RUN_MONGO_INTEGRATION=1 go test ./internal/platform/mongo \
		-run TestMongoReplicaSetIntegration -count=1 -timeout=5m
	$(MAKE) test-supply-chain-integration
	$(MAKE) test-isolated-egress
	$(MAKE) test-vulnerability-integration
	$(MAKE) test-vulnerability-db-updater-image
	OWNDOCK_RUN_SERVER_INGRESS_INTEGRATION=1 go test ./cmd/server \
		-run TestServerProcessIngressDoesNotReflectSecrets -count=1 -timeout=3m
	OWNDOCK_RUN_BUILDKIT_INTEGRATION=1 go test ./internal/modules/build/data \
		-run TestBuildKitRootlessMTLSRegistryIntegration -count=1 -timeout=5m

test-isolated-egress:
	OWNDOCK_RUN_ISOLATED_EGRESS_INTEGRATION=1 go test ./cmd/egress-gateway \
		-run TestIsolatedEgressGatewayDockerIntegration -count=1 -timeout=2m

test-terminal-security:
	go test -race ./internal/modules/terminal/... ./internal/shared/terminalprotocol \
		./internal/shared/agentprotocol ./internal/agent/control ./internal/agent/runtime \
		./internal/modules/managedhost/data ./internal/modules/managedhost/service \
		./internal/platform/observability -count=1

test-terminal-process:
	OWNDOCK_RUN_TERMINAL_PROCESS_INTEGRATION=1 go test ./cmd/server \
		-run TestTwoServerProcessesObserveTerminalPolicyRevocationThroughReverseProxy \
		-count=1 -timeout=5m

# test-release-candidate is the repeatable repository-local gate for an
# immutable release tag. Customer-equivalent remote hosts, browser E2E and
# external KMS/Registry matrices remain explicit system acceptance gates.
test-community-deployment:
	go test ./deploy -count=1
	sh -n deploy/preflight-community.sh deploy/check-mongodb-kernel.sh deploy/prepare-community-secrets.sh deploy/backup-community.sh \
		deploy/restore-community.sh deploy/offsite-community.sh deploy/community_process_integration_test.sh \
		deploy/mongodb/init-replica-set.sh deploy/prepare-registry-signing-key.sh \
		deploy/prepare-registry-signing-rotation.sh
	@command -v docker >/dev/null 2>&1 || (echo "docker CLI is required to validate the community Compose file" >&2; exit 2)
	@docker compose version >/dev/null 2>&1 || (echo "docker compose is required to validate the community Compose file" >&2; exit 2)
	@OWNDOCK_SERVER_IMAGE=ghcr.io/owndock/owndock@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
		OWNDOCK_MONGODB_KEYFILE_PATH=/dev/null \
		OWNDOCK_MONGODB_ROOT_USERNAME_PATH=/dev/null \
		OWNDOCK_MONGODB_ROOT_PASSWORD_PATH=/dev/null \
		OWNDOCK_MONGODB_APP_PASSWORD_PATH=/dev/null \
		OWNDOCK_MONGODB_TOOLS_PASSWORD_PATH=/dev/null \
		OWNDOCK_BOOTSTRAP_TOKEN_PATH=/dev/null \
		OWNDOCK_MONGODB_URI_PATH=/dev/null \
		OWNDOCK_MONGODB_TOOLS_CONFIG_PATH=/dev/null \
		docker compose -f deploy/community.compose.yaml config --quiet
	@OWNDOCK_SERVER_IMAGE=ghcr.io/owndock/owndock@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
		OWNDOCK_MONGODB_KEYFILE_PATH=/dev/null \
		OWNDOCK_MONGODB_ROOT_USERNAME_PATH=/dev/null \
		OWNDOCK_MONGODB_ROOT_PASSWORD_PATH=/dev/null \
		OWNDOCK_MONGODB_APP_PASSWORD_PATH=/dev/null \
		OWNDOCK_MONGODB_TOOLS_PASSWORD_PATH=/dev/null \
		OWNDOCK_BOOTSTRAP_TOKEN_PATH=/dev/null \
		OWNDOCK_MONGODB_URI_PATH=/dev/null \
		OWNDOCK_MONGODB_TOOLS_CONFIG_PATH=/dev/null \
		docker compose -f deploy/community.compose.yaml -f deploy/observability.compose.yaml config --quiet
	@OWNDOCK_SERVER_IMAGE=ghcr.io/owndock/owndock@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
		OWNDOCK_MONGODB_KEYFILE_PATH=/dev/null \
		OWNDOCK_MONGODB_ROOT_USERNAME_PATH=/dev/null \
		OWNDOCK_MONGODB_ROOT_PASSWORD_PATH=/dev/null \
		OWNDOCK_MONGODB_APP_PASSWORD_PATH=/dev/null \
		OWNDOCK_MONGODB_TOOLS_PASSWORD_PATH=/dev/null \
		OWNDOCK_BOOTSTRAP_TOKEN_PATH=/dev/null \
		OWNDOCK_MONGODB_URI_PATH=/dev/null \
		OWNDOCK_MONGODB_TOOLS_CONFIG_PATH=/dev/null \
		OWNDOCK_REGISTRY_SIGNING_DIRECTORY=/dev/null \
		docker compose -f deploy/community.compose.yaml -f deploy/registry.compose.yaml \
		-f deploy/community.registry.override.yaml config --quiet
	@OWNDOCK_REGISTRY_S3_REGION=us-east-1 \
		OWNDOCK_REGISTRY_S3_BUCKET=owndock-registry \
		OWNDOCK_REGISTRY_DOMAIN=registry.example.com \
		OWNDOCK_REGISTRY_TLS_DIRECTORY=/dev/null \
		docker compose -f deploy/registry.compose.yaml \
		-f deploy/registry-tls.compose.yaml \
		-f deploy/registry-s3.compose.yaml config --quiet
	@OWNDOCK_REGISTRY_S3_REGION=us-east-1 \
		OWNDOCK_REGISTRY_S3_BUCKET=owndock-registry \
		OWNDOCK_REGISTRY_S3_CREDENTIAL_DIRECTORY=/dev/null \
		OWNDOCK_REGISTRY_DOMAIN=registry.example.com \
		OWNDOCK_REGISTRY_TLS_DIRECTORY=/dev/null \
		docker compose -f deploy/registry.compose.yaml \
		-f deploy/registry-tls.compose.yaml \
		-f deploy/registry-s3.compose.yaml \
		-f deploy/registry-s3-static-credentials.compose.yaml config --quiet
	@OWNDOCK_SERVER_IMAGE=ghcr.io/owndock/owndock@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
		OWNDOCK_MONGODB_KEYFILE_PATH=/dev/null \
		OWNDOCK_MONGODB_ROOT_USERNAME_PATH=/dev/null \
		OWNDOCK_MONGODB_ROOT_PASSWORD_PATH=/dev/null \
		OWNDOCK_MONGODB_APP_PASSWORD_PATH=/dev/null \
		OWNDOCK_MONGODB_TOOLS_PASSWORD_PATH=/dev/null \
		OWNDOCK_BOOTSTRAP_TOKEN_PATH=/dev/null \
		OWNDOCK_MONGODB_URI_PATH=/dev/null \
		OWNDOCK_MONGODB_TOOLS_CONFIG_PATH=/dev/null \
		OWNDOCK_LOKI_AWS_CREDENTIALS_PATH=/dev/null \
		OWNDOCK_TEMPO_AWS_CREDENTIALS_PATH=/dev/null \
		OWNDOCK_LOKI_S3_BUCKET=owndock-loki \
		OWNDOCK_TEMPO_S3_BUCKET=owndock-tempo \
		OWNDOCK_S3_ENDPOINT=s3.us-east-1.amazonaws.com \
		OWNDOCK_S3_REGION=us-east-1 \
		docker compose -f deploy/community.compose.yaml -f deploy/observability.compose.yaml \
		-f deploy/observability-s3.compose.yaml \
		-f deploy/observability-s3-static-credentials.compose.yaml config --quiet
	@OWNDOCK_EGRESS_GATEWAY_IMAGE=ghcr.io/owndock/owndock-egress-gateway@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
		OWNDOCK_EVIDENCE_WORKER_IMAGE=ghcr.io/owndock/owndock-evidence-worker@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc \
		OWNDOCK_MONGODB_URI=mongodb://owndock-app:placeholder@mongodb:27017/owndock \
		OWNDOCK_DATA_NETWORK_NAME=owndock-data \
		OWNDOCK_EVIDENCE_SECRET_ENV_FILE=/dev/null \
		OWNDOCK_CONFIG_FILE=/dev/null \
		OWNDOCK_TRUSTED_ROOTS_DIRECTORY=/dev/null \
		OWNDOCK_TRIVY_DATABASE_ROOT=/dev/null \
		docker compose -f deploy/evidence-worker.compose.yaml config --quiet
	@OWNDOCK_EGRESS_GATEWAY_IMAGE=ghcr.io/owndock/owndock-egress-gateway@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
		OWNDOCK_VULNERABILITY_DB_UPDATER_IMAGE=ghcr.io/owndock/owndock-vulnerability-db-updater@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd \
		OWNDOCK_CONFIG_FILE=/dev/null \
		OWNDOCK_TRIVY_DATABASE_ROOT=/dev/null \
		docker compose -f deploy/vulnerability-db-updater.compose.yaml config --quiet
	@OWNDOCK_EGRESS_GATEWAY_IMAGE=ghcr.io/owndock/owndock-egress-gateway@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
		OWNDOCK_VULNERABILITY_DB_UPDATER_IMAGE=ghcr.io/owndock/owndock-vulnerability-db-updater@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd \
		OWNDOCK_CONFIG_FILE=/dev/null \
		OWNDOCK_TRIVY_DATABASE_ROOT=/dev/null \
		OWNDOCK_TRIVY_DB_CA_CERT_FILE_HOST=/dev/null \
		docker compose -f deploy/vulnerability-db-updater.compose.yaml \
		-f deploy/vulnerability-db-private-ca.override.yaml config --quiet

test-community-integration:
	docker build \
		--build-arg VERSION=0.0.0-community-baseline \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		--tag owndock-community-integration:$(COMMIT)-baseline .
	docker build \
		--build-arg VERSION=0.0.1-community-candidate \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		--tag owndock-community-integration:$(COMMIT)-candidate .
	sh deploy/community_process_integration_test.sh \
		owndock-community-integration:$(COMMIT)-baseline 0.0.0-community-baseline \
		owndock-community-integration:$(COMMIT)-candidate 0.0.1-community-candidate

test-release-candidate: check test-community-deployment
	$(MAKE) vuln
	$(MAKE) verify-observability-images
	$(MAKE) verify-registry-images
	$(MAKE) test-observability-providers
	go test -race ./... -count=1
	$(MAKE) test-integration
	$(MAKE) test-runtime-integration
	$(MAKE) test-registry-replica-integration
	$(MAKE) test-community-integration
	$(MAKE) test-agent-package
	$(MAKE) test-agent-release
	$(MAKE) test-agent-control-process
	$(MAKE) test-agent-rotation-process
	$(MAKE) test-agent-dual-process
	$(MAKE) test-terminal-security
	$(MAKE) test-terminal-process

test-agent-package:
	go test ./packaging/agent ./internal/tools/agentpackage -count=1
	sh -n packaging/agent/owndock-agentctl
	sh -n packaging/agent/systemd_integration_test.sh
	sh -n packaging/agent/enrollment_process_integration_test.sh
	sh -n packaging/agent/rotation_process_integration_test.sh
	sh -n packaging/agent/dual_control_process_integration_test.sh
	@command -v docker >/dev/null 2>&1 || (echo "docker CLI is required to validate managed ingress packaging" >&2; exit 2)
	@docker compose version >/dev/null 2>&1 || (echo "docker compose v2 is required to validate managed ingress packaging" >&2; exit 2)
	@OWNDOCK_INGRESS_UID=10001 OWNDOCK_INGRESS_GID=10001 \
		docker compose -f packaging/agent/owndock-ingress.compose.yaml config --quiet
	@OWNDOCK_AGENT_METRICS_ENDPOINT=https://control.example.com:8443/api/v1/agent/metrics \
		OWNDOCK_AGENT_TRACES_ENDPOINT=https://control.example.com:8443/api/v1/agent/traces \
		OWNDOCK_ORGANIZATION_ID=organization-1 OWNDOCK_MANAGED_HOST_ID=host-1 \
		docker compose -f packaging/agent/owndock-collector.compose.yaml config --quiet

test-agent-release:
	go test ./packaging/release ./internal/tools/releasemanifest ./internal/tools/communitymanifest ./internal/tools/containermanifest ./internal/tools/communitypackage -count=1
	sh -n packaging/release/verify-agent-release
	sh -n packaging/release/verify-community-release

verify-observability-images:
	sh deploy/verify-observability-images.sh

verify-registry-images:
	sh deploy/verify-registry-images.sh

test-agent-systemd:
	@test "$$(uname -s)" = "Linux" || (echo "test-agent-systemd requires Linux" && exit 2)
	go build -trimpath -o bin/owndock-agent-systemd-fixture ./packaging/agent/testdata/fakeagent
	sudo packaging/agent/systemd_integration_test.sh bin/owndock-agent-systemd-fixture

test-agent-enrollment-process:
	@test "$$(uname -s)" = "Linux" || (echo "test-agent-enrollment-process requires Linux" && exit 2)
	go build -trimpath -ldflags "-X main.version=0.0.0-system -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)" \
		-o bin/owndock-agent-enrollment-client ./cmd/agent
	go build -trimpath -o bin/owndock-agent-enrollment-fixture ./internal/tools/agentenrollmentfixture
	sudo packaging/agent/enrollment_process_integration_test.sh \
		bin/owndock-agent-enrollment-client bin/owndock-agent-enrollment-fixture

test-agent-control-process:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-agent-conformance-client ./cmd/agent
	go build -trimpath -o bin/owndock-agent-conformance-server ./internal/tools/agentconformance
	packaging/agent/control_process_integration_test.sh \
		bin/owndock-agent-conformance-client \
		bin/owndock-agent-conformance-server \
		bin/owndock-agent-conformance-server

test-agent-rotation-process:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-agent-rotation-client ./cmd/agent
	go build -trimpath -o bin/owndock-agent-rotation-server ./internal/tools/agentconformance
	packaging/agent/rotation_process_integration_test.sh \
		bin/owndock-agent-rotation-client bin/owndock-agent-rotation-server

test-agent-dual-process:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-agent-dual-client ./cmd/agent
	go build -trimpath -o bin/owndock-agent-dual-server ./internal/tools/agentconformance
	packaging/agent/dual_control_process_integration_test.sh \
		bin/owndock-agent-dual-client bin/owndock-agent-dual-server

test-agent-dual-runtime-process:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-agent-dual-client ./cmd/agent
	go build -trimpath -o bin/owndock-agent-dual-server ./internal/tools/agentconformance
	OWNDOCK_DUAL_AGENT_RUNTIME=1 packaging/agent/dual_control_process_integration_test.sh \
		bin/owndock-agent-dual-client bin/owndock-agent-dual-server

build: build-server build-agent build-build-worker build-egress-gateway build-evidence-worker build-vulnerability-db-updater

build-server:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock ./cmd/server

build-agent:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-agent ./cmd/agent

package-agent:
	@test "$(VERSION)" != "dev" || (echo "VERSION must be an immutable release version" && exit 2)
	@test "$(ALLOW_DIRTY_RELEASE)" = "1" || test -z "$$(git status --porcelain --untracked-files=normal)" || \
		(echo "refusing to package a dirty worktree; commit first or use ALLOW_DIRTY_RELEASE=1 for local validation only" && exit 2)
	@mkdir -p bin dist
	CGO_ENABLED=0 GOOS=$(AGENT_GOOS) GOARCH=$(AGENT_GOARCH) go build \
		-trimpath -ldflags "$(LDFLAGS)" -o $(AGENT_RELEASE_BINARY) ./cmd/agent
	go run ./internal/tools/agentpackage \
		-binary $(AGENT_RELEASE_BINARY) -version $(VERSION) \
		-os $(AGENT_GOOS) -arch $(AGENT_GOARCH) -output dist

package-agent-release:
	@test "$(VERSION)" != "dev" || (echo "VERSION must be an immutable release version" && exit 2)
	$(MAKE) package-agent VERSION=$(VERSION) COMMIT=$(COMMIT) AGENT_GOOS=linux AGENT_GOARCH=amd64
	$(MAKE) package-agent VERSION=$(VERSION) COMMIT=$(COMMIT) AGENT_GOOS=linux AGENT_GOARCH=arm64
	go run ./internal/tools/releasemanifest \
		-version $(VERSION) -commit $(COMMIT) -output dist \
		-verifier packaging/release/verify-agent-release

build-build-worker:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-build-worker ./cmd/build-worker

build-egress-gateway:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-egress-gateway ./cmd/egress-gateway

build-evidence-worker:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-evidence-worker ./cmd/evidence-worker

build-vulnerability-db-updater:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/owndock-vulnerability-db-updater ./cmd/vulnerability-db-updater

docker-build-worker:
	docker build --file Dockerfile.build-worker \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		--tag owndock-build-worker:$(VERSION) .

docker-egress-gateway:
	docker build --file Dockerfile.egress-gateway \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		--tag owndock-egress-gateway:$(VERSION) .

docker-evidence-worker:
	docker build --file Dockerfile.evidence-worker \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		--tag owndock-evidence-worker:$(VERSION) .

docker-vulnerability-db-updater:
	docker build --file Dockerfile.vulnerability-db-updater \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		--tag owndock-vulnerability-db-updater:$(VERSION) .

observability-acceptance:
	go run ./internal/tools/observabilityacceptance $(ARGS)

logs-acceptance:
	go run ./internal/tools/logsacceptance $(ARGS)

alert-webhook-fixture:
	go run ./internal/tools/alertwebhookfixture $(ARGS)

alerts-acceptance:
	go run ./internal/tools/alertsacceptance $(ARGS)

registry-acceptance:
	go run ./internal/tools/registryacceptance $(ARGS)

production-report:
	go run ./internal/tools/productionreport $(ARGS)

production-manifest:
	go run ./internal/tools/productionmanifest $(ARGS)

production-evidence:
	go run ./internal/tools/productionevidence $(ARGS)

api-validate:
	go run github.com/oasdiff/oasdiff@$(OASDIFF_VERSION) validate --allow-external-refs=false --fail-on WARN api/openapi.yaml

api-breaking:
	@test -n "$(BASE_SPEC)" || (echo "BASE_SPEC is required, for example main:api/openapi.yaml" && exit 2)
	go run github.com/oasdiff/oasdiff@$(OASDIFF_VERSION) breaking --allow-external-refs=false --fail-on ERR \
		--err-ignore $(OASDIFF_BREAKING_ALLOWLIST) "$(BASE_SPEC)" api/openapi.yaml

check: fmt-check mod-verify vet test workflow-validate api-validate build

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

run:
	go run ./cmd/server -conf configs/config.yaml

run-agent:
	go run ./cmd/agent -conf configs/agent.yaml

run-build-worker:
	go run ./cmd/build-worker -conf configs/config.yaml

run-egress-gateway:
	go run ./cmd/egress-gateway -scope build -conf configs/config.yaml

run-evidence-worker:
	go run ./cmd/evidence-worker -conf configs/config.yaml

run-vulnerability-db-updater:
	go run ./cmd/vulnerability-db-updater
