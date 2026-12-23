# Product observability stack

Status: accepted architecture decision, 2026-10-02.

This document defines the storage and collection stack behind OwnDock's browser-facing Monitoring, Logs, Trace correlation and Alerts experiences. It does not turn infrastructure administration tools into product APIs.

## Decision

OwnDock uses the following signal pipeline:

| Signal | Collection and transport | Storage/query engine | Product access |
| --- | --- | --- | --- |
| Metrics | Prometheus scrape and OpenTelemetry where push transport is required | Prometheus initially; a compatible remote store may be added later | OwnDock bounded metrics API |
| Logs | Agent-native bounded Docker tailer using OTLP/HTTP protobuf over Agent mTLS | Grafana Loki 3.7.8 native OTLP ingestion | OwnDock log query/detail/stream/export APIs |
| Traces | OpenTelemetry SDK/Collector using OTLP | Grafana Tempo 2.10.8 when trace search is enabled | OwnDock trace and correlation APIs |
| Visualization | Grafana | Reads Prometheus, Loki and Tempo | Installation administrators only |

Prometheus is a numeric time-series system and is not the log store. Loki's native OTLP endpoint is used instead of the deprecated Loki exporter. Grafana is optional for installation diagnostics and is never the authorization boundary for an OwnDock user.

References:

- [Prometheus overview](https://prometheus.io/docs/introduction/overview/)
- [Loki native OpenTelemetry ingestion](https://grafana.com/docs/loki/latest/send-data/otel/)
- [Loki HTTP API](https://grafana.com/docs/loki/latest/reference/loki-http-api/)
- [Loki multi-tenancy](https://grafana.com/docs/loki/latest/operations/multi-tenancy/)
- [OpenTelemetry Collector redaction processor](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/processor/redactionprocessor/README.md)
- [Tempo architecture](https://grafana.com/docs/tempo/latest/introduction/architecture/)

## Trust boundaries

```text
container stdout/stderr
  → host-local Agent Docker API boundary
  → identity verification + bounded parsing + body redaction
  → authenticated OTLP gateway
  → organization tenant header assigned by trusted infrastructure
  → Loki
  → OwnDock Server safe query adapter
  → browser-facing Logs API
```

Container resource metrics follow the parallel path `Docker stats → host-local Collector → Agent mTLS metrics gateway → private Prometheus → OwnDock bounded query adapter → Web`. Application HTTP metrics use the same path from the application SDK through the host Collector. Prometheus' OTLP receiver is private; the Agent gateway accepts only the reviewed CPU, memory, network and block-I/O metrics plus the standard cumulative `http.server.request.duration` histogram. It verifies Organization/Managed Host identity against the current Agent certificate and revalidates application metrics against the succeeded Deployment, Agent Runtime Target and signed telemetry identity before forwarding.

Applications cannot choose `organization_id`, `project_id`, `application_id`, `environment_id`, `release_id`, `runtime_target_id`, `managed_host_id` or `instance_id` for logs and metrics. The Agent derives those values from OwnDock-managed container identity and the gateway overwrites them. Managed trace identity is bound differently: the control plane signs the immutable deployment identity with an installation-wide HMAC key, the Agent injects that opaque proof together with the authoritative resource attributes, and trace ingest rejects any changed identity. The proof is removed before forwarding to Tempo. A client-supplied `X-Scope-OrgID` is never forwarded.

Loki, Prometheus, Tempo and Collector administration endpoints remain on private networks. The browser cannot send LogQL, PromQL or TraceQL and cannot reach their APIs directly.

## Required log resource attributes

Every accepted runtime log record carries trusted resource attributes:

- `owndock.organization.id`
- `owndock.project.id`
- `service.name` and `service.instance.id`
- `deployment.environment.name`
- `owndock.release.id`
- `owndock.runtime_target.id`
- `owndock.managed_host.id`
- `container.id` using the verified runtime identity

Optional correlation attributes are `trace_id`, `span_id`, `owndock.deployment.id`, route ID and endpoint identity. High-cardinality values remain structured metadata; only bounded tenant and resource selectors may become Loki index labels.

## Redaction and data minimization

Redaction happens before durable storage and uses two layers:

1. OwnDock's reviewed deterministic redactor removes known credentials and structured secret patterns at the Agent/gateway boundary. The existing Build-log redaction behavior becomes the shared baseline.
2. The Agent exporter emits only reviewed resource attributes; the authenticated Server gateway applies the same redactor again and rejects unknown identity before forwarding.

Authorization headers, cookies, bearer/basic tokens, passwords, API keys, private keys, registry/repository credentials, secret environment values and terminal bytes are never accepted as searchable fields. Redaction diagnostics expose counts only, never redacted key names or values. Collector remains responsible for Docker resource metrics and OTLP traces; it receives neither the Engine Socket nor the host-wide Docker log directory.

Malformed records, missing trusted identity, oversized lines and timestamps outside the accepted skew window are dropped with bounded counters. Raw rejected content is not logged.

## Product API contract

The OwnDock Monitoring API provides bounded `from`/`to`/`step` queries, an authorized Project allowlist, optional Application/Environment/Release/Runtime Target/Managed Host/instance filters, at most 2,000 points per series and at most 200 series. PromQL is generated only by the Server. A configured Prometheus provider returns real per-instance CPU, memory, network and disk series. Host-scoped queries still intersect the caller's authorized Project set and return managed-container telemetry rather than pretending to represent total host OS utilization. Managed Caddy ingress also exposes a private per-host metrics listener; the host Collector forwards only request-duration, request-size and response-size histograms through the Agent mTLS allowlist gateway. The Server joins each result back to a current registered Route, Runtime Target and readable Application before assigning Project/Application/Environment identity. Trend charts use bounded rate/quantile series, while Overview and Monitoring service rows use exact counter increases and merged histogram buckets over the requested window for request/error counts, P50/P95/P99 and traffic totals. A service without a matching current Route is now still discoverable from its deployment-authenticated application HTTP Histogram: the Server intersects samples with the caller's authorized active Application set, resolves the readable name in one bounded query and returns exact request/error/P95 aggregates with zero ingress/egress bytes. When a matching Route exists, managed-ingress evidence takes precedence and application-native aggregation is excluded for that service to prevent double counting. The global summary uses managed-ingress evidence when present and otherwise uses application-native evidence. Both service and series lists are capped at 200 with explicit truncation. Availability SLOs use exact request/5xx counter increases; latency SLOs count requests above one of the fixed exported 100/250/500/1000/2500/5000 ms histogram boundaries instead of estimating from a percentile. Prometheus storage and the API/SLO query boundary read the same installation retention setting; a window outside that boundary fails explicitly rather than calculating from partial data. Unregistered Host/hostname pairs are discarded; route/Application truncation or malformed counters/histograms cannot produce an apparently complete aggregate.

`make test-observability-providers` starts the digest-pinned Prometheus, Loki and Tempo baselines and exercises the production adapters against real Providers rather than HTTP fixtures. Prometheus receives cumulative application HTTP histograms and verifies request/error rates, P50/P95/P99, exact availability and latency SLO event counts, trusted identity projections and cross-Project isolation. Loki receives OTLP Logs and verifies LogQL filters, resource/Trace identity recovery, minimum field disclosure and cross-Project isolation. Tempo receives OTLP Traces and verifies TraceQL search, detail normalization, resource identity, attribute allowlisting and cross-Project search/detail rejection. Agent mTLS ingestion and customer-equivalent load/failure/recovery remain separate acceptance gates.

The Web disposable-stack gate also applies the community observability Overlay to a fresh MongoDB Replica Set and candidate Server. Its one-time volume initializer assigns the persistent Loki/Tempo directories to UID 10001 and the Prometheus directory to UID 65534 while retaining only `CAP_CHOWN`; all three Providers then run as their image-default non-root users. The browser fixture sends OTLP Protobuf only to a loopback-published Prometheus test port, verifies the resulting series and bounded API aggregate, and opens Monitoring → Service Overview. Production Compose does not publish Provider ports, and Agent ingestion remains protected by mTLS.

The OwnDock Logs API provides:

- a mandatory bounded `from`/`to` range with a maximum retention window;
- Project/Application/Environment/Host/Runtime Target/instance/level/Trace/deployment filters;
- full-text search converted by the server into an escaped LogQL filter;
- a maximum page size of 200 and an opaque, integrity-protected cursor;
- stable event IDs derived from tenant, timestamp, stream fingerprint and entry position;
- event detail containing only allowlisted structured fields;
- live streaming with bounded buffers, heartbeat, pause/reconnect cursor and disconnect-on-backpressure;
- asynchronous export jobs with size/time limits, expiry and audit;
- explicit `available`, `no_data`, `truncated` and `retention` metadata.

The adapter constructs an exact tenant and resource selector before adding any escaped text/field predicates. It uses Loki `query_range` for historical queries and does not expose Loki `tail` directly to the browser. Live streaming is mediated by OwnDock so permission changes, output caps and redaction guarantees remain enforceable.

The Alerts API stores versioned Project-scoped rules and bounded incident evidence. The evaluator opens incidents only after the configured condition remains breached for the complete `for` window, preserves active state when telemetry is unavailable, automatically records recovery, and reopens an expired silence when the condition is still breached. Human acknowledge, assign, silence and resolve actions require the current incident version, re-resolve the current Project role and atomically append an audit event with the state mutation. The browser never submits PromQL.

Project notification channels support signed Webhooks, native Slack Incoming Webhooks, TLS SMTP email, PagerDuty Events API v2 and Microsoft Teams Workflows Webhooks for incident `opened` and `recovered` events. MongoDB stores only `secret://` references: `secret://primary` resolves the destination from `OWNDOCK_ALERT_PRIMARY_ENDPOINT`, while a signed Webhook may also resolve an HMAC key from `OWNDOCK_ALERT_PRIMARY_SIGNING_SECRET`. Webhook Endpoints must use public HTTPS domains. Slack channels additionally require the exact official `hooks.slack.com` or `hooks.slack-gov.com` Incoming Webhook form. Microsoft Teams channels accept only port-443 Workflow URLs on official `*.logic.azure.com` or `*.environment.api.powerplatform.com` hosts with the signed Workflow path/query structure and receive bounded Adaptive Cards. Email destinations are one exact mailbox and use an installation-configured STARTTLS or implicit-TLS SMTP relay whose optional password comes from a bounded Secret file. PagerDuty destinations are 32-character Events API v2 routing keys sent only to the fixed official enqueue endpoint; stable Project/Incident-derived deduplication keys make `recovered` resolve the matching `opened` event. Slack, Teams, email and PagerDuty reject unused HMAC references. HTTP delivery disables ambient proxies and redirects, rejects IP literals and non-public DNS answers, signs generic Webhook JSON with `X-OwnDock-Signature: sha256=...` when configured, and never persists response bodies or secret values.

A new channel is always disabled. Before it can be enabled, an Owner or Maintainer must call the verification action with the current channel version. For a signed Webhook, OwnDock sends a fresh 256-bit challenge over the same SSRF-safe HTTPS transport and the receiver must return the exact JSON challenge within 4 KiB. Slack and Microsoft Teams verification each post one clearly labeled visible test message and succeed only when the official destination accepts it. Email verification sends one clearly labeled test email and succeeds only after the TLS SMTP relay accepts it. PagerDuty verification sends one clearly labeled `info` trigger and immediately sends a resolve with the same random deduplication key. Successful verification is audited and stores only the verifier identity, timestamp and a provider-specific, installation-keyed HMAC binding of the resolved destination and transport identity. Changing the channel kind or either reference invalidates verification. Changing the externally resolved value or email SMTP address/from/username also causes delivery to fail closed with `endpoint_verification_required` until reverification. Only enabled channels with a current verification binding subscribe to incidents.

## Initial deployment profile

Community installations start with single-binary Loki, Prometheus and Tempo using local persistent volumes for evaluation. For a fresh production installation, the repository provides a TLS-only, SSE-S3 Loki/Tempo Overlay with workload identity by default and separate secret-file credentials as an explicit fallback; see [Loki and Tempo production object storage](observability-object-storage.md). Production support still requires tested retention/compaction, backups, capacity limits and customer-equivalent isolated recovery evidence. Grafana is optional and must bind to an administrator-only interface or identity-aware proxy. Set `observability.grafana.enabled` and a canonical HTTPS `external_url` only after that boundary exists. OwnDock exposes this credential-free destination through `GET /api/v1/logs/advanced-analysis` to Organization Owners only; it never appends an OwnDock token, Loki endpoint, or LogQL. Product log access remains on the bounded OwnDock API.

Image references in deployment artifacts must be digest-pinned through OwnDock's release lock process. Floating `latest` tags are forbidden.

## Delivery sequence

1. Extract a shared streaming redactor and add Agent container-log identity/envelope contracts.
2. Add the authenticated OTLP gateway and reviewed Collector configuration.
3. Add the Loki adapter plus bounded query and event-detail APIs.
4. Connect the Web Logs explorer and replace all demo rows.
5. Add mediated live stream and backpressure tests.
6. Add export jobs, retention reporting and immutable audit records. (Implemented.)
7. Add Tempo correlation, then alert evaluation and incident evidence snapshots.

## Current implementation state

Implemented:

- managed containers receive Server-authored Organization, Project, Application, Environment, Release, Deployment, Runtime Target and Managed Host labels on both direct Docker and Agent execution paths;
- the Agent mTLS listener exposes `POST /api/v1/agent/logs` for OTLP/HTTP protobuf only when product logs are enabled;
- the ingestion handler authenticates the Agent certificate against current database identity, verifies every record's Organization and Managed Host, requires the complete resource identity, drops non-allowlisted fields, applies the shared deterministic redactor again and assigns `X-Scope-OrgID` itself;
- Loki ingestion and queries use fixed configured origins, disable ambient proxies and redirects, and never expose the Loki endpoint or query language to Web;
- `GET /api/v1/logs` provides authorized bounded historical queries, signed cursor pagination, retention/truncation metadata and allowlisted event details;
- log and alert cursors use one installation-wide 256-bit HMAC secret that is created once in MongoDB with an atomic `_id` race fence, so cursors survive Server restarts and remain valid across replicas;
- OwnDock Web uses the real Logs API and displays provider unavailability instead of sample rows;
- `POST /api/v1/log-exports` creates a Project-scoped, Owner/Maintainer-only asynchronous job. A leased worker pages only the reviewed Loki adapter, emits already-redacted gzip NDJSON, fails closed above 10,000 records or 16 MiB, stores a SHA-256 digest, and expires job metadata and chunks after 24 hours. List/status/download recheck current Project access; creation and download are audited, and download verifies stored length and digest before returning bytes;
- reviewed deployment templates exist for a private single-binary Loki and a host-side Collector Contrib pipeline with persistent offsets, bounded batches, fail-closed attribute redaction and Agent-certificate mTLS.
- `GET /api/v1/monitoring/query` uses a fixed-origin Prometheus adapter that generates only bounded Organization/Project-scoped PromQL and exposes no provider endpoint or query language;
- the Agent mTLS listener exposes `POST /api/v1/agent/metrics` when product metrics are enabled, verifies the current Agent certificate, rejects cross-Organization/Host identity, accepts five reviewed Docker resource metrics, three managed-ingress histograms and the standard application `http.server.request.duration` histogram, and strips unknown dimensions;
- the community overlay includes a private Prometheus OTLP receiver whose retention is configured through `OWNDOCK_METRICS_RETENTION` (30 days by default), promoted trusted identity labels and stable no-suffix metric translation; the Agent Collector collects Docker CPU, memory, network and block-I/O every 15 seconds;
- OwnDock Web renders trusted ingress request/error/latency/traffic and aggregate/per-instance runtime-resource series while preserving explicit unavailable/no-data states. Managed Host detail uses the same bounded API with a trusted Host selector to show the last hour of authorized managed-container CPU, memory, network and disk series; it does not label those values as whole-host utilization.
- versioned alert rules, evaluator-driven open/recovery, evidence snapshots, bounded signed incident pagination, RBAC, optimistic concurrency, transactional audit and real Web acknowledge/assign/silence/resolve flows are implemented. Each rule explicitly chooses how missing telemetry behaves: `keep_state` preserves the current incident without claiming health, while `alerting` opens a distinct `no_data` or `unavailable` incident. Missing-data evidence omits the numeric observed value instead of inventing zero, and recovery occurs only after usable metric data returns. If that first usable window is already breached, the evaluator atomically recovers the missing-data incident and opens the numeric threshold or SLO burn-rate incident with both audit and notification outbox records; replica takeover cannot observe a false no-incident gap.
- alert open/recovery writes a notification Outbox event in the same transaction as the incident and audit event; only enabled signed Webhook, Slack, email, PagerDuty or Microsoft Teams channels with a current provider-specific verification binding subscribe, and a leased worker performs idempotent per-channel delivery with exponential backoff, eight-attempt dead-lettering and 90-day secret-safe evidence exposed in the incident view.
- `GET /api/v1/projects/{project_id}/services/{application_id}` provides one bounded, Project-authorized service view across versions, related environments/targets, deployment markers, managed endpoints, verified instances, product metrics and recent correlated logs.
- Project route diagnostics accept only a registered Application Route ID. The Server resolves its fixed hostname, TLS mode, Runtime Target and Managed Host, then dispatches a typed `diagnostic.route` Agent command with a 15-second deadline. DNS, TCP, TLS and HTTP evidence is bounded, persisted for 30 days, and audited at start and completion; arbitrary URLs, IP literals, ports, headers, credentials and shell input are not part of the API.
- the community overlay includes private Tempo storage and the Server exposes bounded Project-required trace search and detail APIs. Web never receives TraceQL or the Tempo origin; searches span at most 24 hours/100 summaries, details expose at most 1,000 spans, and only reviewed attributes are returned;
- managed Agent deployments replace untrusted `OTEL_RESOURCE_ATTRIBUTES` with the authoritative Organization, Project, Application, Environment, Release, Deployment, Runtime Target and Managed Host identity plus a domain-separated control-plane HMAC proof. Managed-ingress deployments also receive default OTLP/HTTP endpoint and protocol values for the host Collector unless the Release explicitly supplies them. The Collector accepts application OTLP/HTTP metrics and traces and forwards them over Agent-certificate mTLS. The Server verifies the current Agent certificate, succeeded Deployment, Agent Runtime Target and exact signed identity, removes the proof, and only then forwards to Prometheus or Tempo. Application metrics accept only cumulative `http.server.request.duration` histograms; only a fixed HTTP method set and integer status code survive, while routes, exemplars and other high-cardinality dimensions are removed. A container can therefore emit telemetry for its own signed deployment identity but cannot relabel it as another deployment on the same Host;
- Monitoring charts and Alert rules expose application request rate, error rate and p50/p95/p99 latency series. Availability and latency SLOs continue to use managed Caddy telemetry whenever an authorized route exists; when no route matches, they fall back to exact application histogram counter increases instead of sampled chart integration, avoiding both gaps and double counting;
- OwnDock Web includes Trace search, a bounded span waterfall, and direct Logs/Service/Alert correlation links.
- a fresh-deployment production Overlay configures Loki TSDB and Tempo blocks on separate S3-compatible Buckets with TLS verification, SSE-S3 encryption, installation-configured retention (30 days by default), workload identity by default and separate shared-credentials Secret files only as an explicit fallback. Native Loki/Tempo config validation and Compose validation are release gates; this does not migrate existing local data or replace isolated restore evidence.

Still open:

- production load/failure evidence for mediated live streaming (the bounded SSE implementation, permission rechecks, signed resume cursor, write deadline and forced reauthentication are implemented);
- customer-equivalent object-storage backup/restore and load/failure evidence; the production S3 deployment templates and operating procedure are implemented;
- production-equivalent ingress and application telemetry load/failure evidence;
- production-equivalent alert evaluator and notification load/failure evidence; cross-replica leases, equivalent-query reuse, transactional Outbox delivery and bounded retry/history are implemented;
- production-equivalent trace ingestion/search load/failure evidence and durable object-storage/restore validation;
- customer-equivalent failure/load evidence for the Agent-native Docker log tailer, including daemon reconnect, disk-full cursor failure, export backpressure and certificate rotation while exporting.

Production evidence must follow the repeatable three-phase load/failure/recovery protocol in [Observability production acceptance](observability-acceptance.md). Evidence schema `1.1.0` embeds one validated run manifest containing the candidate SemVer/commit, topology digest and digest-pinned Server, Agent, Collector, Prometheus, Loki and Tempo images. The repository verifier requires exactly one healthy, outage and recovery result with identical metadata and thresholds before it emits a non-overwriting summary. This bounded machine-readable API evidence deliberately does not claim that a local single-node run certifies customer infrastructure or replace a vendor-specific object-storage restore.

## Community deployment

The community observability overlay is optional and never publishes Loki, Prometheus or Tempo on a host port. The repository supplies a reviewed multi-architecture tag-plus-OCI-index-digest baseline in `deploy/observability-images.lock.yaml`; Compose defaults are tested against that lock. Operators may override an image only with another reviewed tag-plus-digest reference. Validate the lock, image availability and all four native component configurations before deployment:

```bash
export OWNDOCK_LOGS_RETENTION='720h'
export OWNDOCK_METRICS_RETENTION='720h'
export OWNDOCK_TRACES_RETENTION='720h'

make verify-observability-images
docker compose -f deploy/community.compose.yaml -f deploy/observability.compose.yaml up -d
```

The overlay selects `deploy/community.observability.config.yaml`, which enables bounded product Logs, Monitoring and Traces APIs against the private `loki:3100`, `prometheus:9090` and `tempo:3200` origins. `OWNDOCK_LOGS_RETENTION`, `OWNDOCK_METRICS_RETENTION` and `OWNDOCK_TRACES_RETENTION` are bounded to `1h`–`2160h` and feed both the Provider storage policy and the matching Server query/ingestion boundary; all default to `720h`. A metric query or SLO window outside the configured metric retention fails explicitly rather than calculating from a partial window. The baseline currently locks Loki 3.7.8, Prometheus 3.13.3 LTS and Tempo 2.10.8. Tempo 2.10 is intentionally retained because its single-binary ingester/compactor configuration is compatible with this evaluation topology and remains maintained through April 2027; Tempo 3.x requires an explicit architecture and migration review rather than an in-place image change. New production deployments may add `deploy/observability-s3.compose.yaml`; existing filesystem-backed environments require a reviewed migration instead of an in-place Overlay switch.

On each Agent-managed Docker host, install the managed ingress first so its private `owndock-ingress` network exists. Then install the Collector after the Agent certificate bundle is present and the Server Agent TLS listener is enabled:

```bash
export OWNDOCK_AGENT_METRICS_ENDPOINT='https://control.example.com:8443/api/v1/agent/metrics'
export OWNDOCK_AGENT_TRACES_ENDPOINT='https://control.example.com:8443/api/v1/agent/traces'
export OWNDOCK_ORGANIZATION_ID='<enrolled-organization-id>'
export OWNDOCK_MANAGED_HOST_ID='<enrolled-managed-host-id>'
docker compose -f packaging/agent/owndock-collector.compose.yaml up -d
```

The Collector Compose defaults to the locked OpenTelemetry Collector Contrib 0.161.0 image. The upstream 0.162.0 source release existed at review time but its official container image was not yet available, so it was not recorded as deployable. The Agent owns the privileged Docker Engine socket and exposes `/run/owndock-agent/telemetry-docker.sock` as a default-deny proxy. It permits only read-only ping/version, current Organization/Managed Host-filtered container list/events, identity-checked inspect and bounded one-shot stats; create, exec, logs, archive, image and all mutation APIs are unavailable. The Collector mounts only this proxy socket and cannot use the Engine API for host takeover.

Container logs no longer flow through Collector filelog and the Collector no longer mounts `/var/lib/docker/containers`. The Agent-native tailer performs label-filtered discovery plus authoritative inspect validation, parses bounded TTY/multiplexed Docker streams, redacts each line before export, sends bounded OTLP protobuf batches through the Agent's reloadable mTLS client, and advances a durable per-container cursor only after Server acknowledgement. The read/export channel is bounded, export retries apply backpressure, old cursors are capped by the configured initial backfill, and cursor persistence failure terminates the Agent instead of silently weakening at-least-once behavior. This removes Collector access to unrelated host logs; production-equivalent reconnect/backpressure/disk-failure evidence is still required.
