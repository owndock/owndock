# OwnDock internal OCI Registry

OwnDock can pair with CNCF Distribution 3 to provide an installation-owned OCI Registry. Distribution is the image data plane; OwnDock remains the authorization and audit control plane. Image manifests and layers travel directly between the OCI client and Distribution, never through the OwnDock REST API. The bundled loopback Caddy edge forwards only the token-exchange path to OwnDock and `/v2/` traffic to Distribution, so Docker Desktop never needs direct access to a host-only API port.

## Tag cleanup

Maintainers and Owners can preview the most recent 100 push events with `POST /api/v1/projects/{project_id}/internal-registry/cleanup`. Send `keep` (1–100 recent tags per repository) and `days` (0–3650 minimum age). To remove tags, submit the same rules with up to 20 eligible `event_ids`. The API checks eligibility again, records the request and outcome, and uses a short-lived server-side token scoped to each repository. Check each returned status even on HTTP 200.

Keep manifest deletion disabled. Distribution 3 supports removing tags independently. The client checks the current digest and verifies the tag has disappeared. Pause concurrent pushes to the same tags during cleanup because conditional deletion may not be atomic. Digest pulls remain possible. Offline garbage collection is a separate operation.

### Daily cleanup

Read or replace the project schedule with GET or PUT at `/api/v1/projects/{project_id}/internal-registry/cleanup-schedule`. Send all five fields, for example `{"enabled":true,"hour_utc":19,"keep":5,"days":30,"version":0}`. Use the version returned by GET. The initial policy is disabled. A stale version or an active lease returns 409. To disable, submit the current rules with enabled set to false.

An API process with the built-in registry enabled polls every minute and on startup. A MongoDB claim leases a due project for seven minutes with a five-minute execution timeout. A missed run is picked up once. An interrupted run can resume after lease expiry using a fresh candidate list. A completed run schedules the next UTC occurrence. Results include the latest run time, state and counts. Inspect the project audit trail for individual tag outcomes.

The scheduler checks the configuring user's current project access on each run. Permission loss pauses cleanup. The oldest 20 eligible tags within the latest 100 push events are selected and revalidated. Older events outside that window are not scanned. Keep the job outside push windows. Scheduled cleanup does not run garbage collection or delete external registry tags.

## Security boundary

- Every repository is under `projects/<project-id>/...`.
- Developer, Maintainer, and Owner may request a short-lived credential for one exact repository. Viewer cannot.
- OwnDock returns the random password once and stores only its Argon2id hash. Grant documents expire through a MongoDB TTL index.
- The Distribution token endpoint intersects the requested scope with the grant. It never issues `delete` or Registry catalog access.
- Bearer tokens are RS256 JWTs with `iss`, `aud`, `sub`, `exp`, `nbf`, `iat`, `jti`, and bounded `access` claims. Distribution validates them offline using the configured certificate.
- The signing key must be installation-specific, mounted read-only into the API, and excluded from backups that are available to Registry operators. Rotate it as a coordinated API/Distribution change.
- The setup script also creates a stable private Distribution upload secret. Every Registry replica must share it so resumable upload state remains valid across requests and restarts.
- Distribution push notifications enter only through the edge's un-published callback listener. That listener reads the callback token from a mounted file and injects it upstream; the token is not present in Distribution configuration, startup logs, browser traffic, or the public Registry listener.
- Manifest notifications are accepted only when the actor still identifies the exact short-lived push grant for that Project and repository. Duplicate events are idempotent; conflicting reuse of an event ID fails closed.
- Evidence workers do not reuse an uploader's password. Each internal Artifact operation receives a fresh pull-only Project-scoped service grant, while the resulting Registry bearer token remains limited to the one repository requested by the client.

## Local installation

Generate signing material once:

```sh
./deploy/prepare-registry-signing-key.sh
```

The bundled `deploy/community.registry.config.yaml` enables the default loopback data plane. Its relevant settings are:

```yaml
product:
  internal_registry:
    enabled: true
    public_url: http://127.0.0.1:5000
    service: owndock-registry
    issuer: owndock
    signing_certificate_file: /run/owndock-registry/token-signing.crt
    signing_private_key_file: /run/owndock-registry/token-signing.key
    credential_ttl: 15m
    token_ttl: 5m
```

Mount `deploy/registry/secrets` at `/run/owndock-registry` in the Server and start the Registry beside the community stack:

```sh
docker compose -f deploy/community.compose.yaml -f deploy/registry.compose.yaml -f deploy/community.registry.override.yaml up -d
```

The Web Registry page issues the credential and shows `docker login`, `docker tag`, and `docker push` commands without embedding the password in command history. After a manifest push, the authenticated event appears as an image candidate. A Developer, Maintainer, or Owner must explicitly choose an Application and target platform before import. OwnDock then re-fetches the exact digest, creates an `internal_registry` Artifact with a verified first-party producer, and queues the standard SBOM, vulnerability, signature-verification and provenance-applicability lifecycle. Repository naming never silently assigns Application ownership.

`deploy/registry-images.lock.yaml` records the reviewed multi-architecture Distribution and Caddy references by immutable digest. `make verify-registry-images` pulls those exact images, validates both Caddy edge configurations with the real pinned binary and an ephemeral TLS certificate, and makes the pinned Distribution binary parse and dry-run the deletion-disabled local storage configuration against disposable in-memory storage. `go test ./deploy` and `make test-community-deployment` additionally verify the image pins, loopback-only public edge, private callback edge, least-privilege container settings, persistent deletion-disabled storage, signing material mounts, S3/TLS overlays, and the combined community Compose model. The complete Registry deployment set is included in the signed community Release archive. Local acceptance has completed isolated Docker login, push and pull with the same manifest digest, authenticated push-event ingestion, explicit Application assignment, exact-digest re-fetch, verified `internal_registry` Artifact creation, and durable SBOM/vulnerability job scheduling.

## Production requirements

Publish the Registry only through HTTPS. Loopback HTTP is accepted solely for local development. The production edge expects an installation-controlled certificate and key named `tls.crt` and `tls.key` in a mode-`0500` directory; the private key must be mode `0400` and neither file may be a symlink. Set the exact DNS name and validate the merged topology before startup:

```sh
export OWNDOCK_REGISTRY_DOMAIN=registry.example.com
export OWNDOCK_REGISTRY_TLS_DIRECTORY=/srv/owndock/registry-tls
export OWNDOCK_REGISTRY_TOKEN_REALM=https://registry.example.com/api/v1/registry/token
docker compose \
  -f deploy/registry.compose.yaml \
  -f deploy/registry-tls.compose.yaml \
  config --quiet
```

Also set `product.internal_registry.public_url` to `https://registry.example.com`. The TLS overlay replaces the Caddy configuration with a listener on private container port `5443`, published as host port `443`; the inherited development port maps to a port with no listener. It enforces the configured Host, permits TLS 1.2/1.3, keeps the token realm on the same trusted HTTPS origin, and does not publish the private `:5002` event listener or Distribution debug port. Monitor `/debug/health` from the private network together with storage capacity, HTTP error rate, upload age, notification failures, and token-exchange failures.

### Shared S3-compatible storage

The filesystem volume in `registry.compose.yaml` is a single-replica development baseline. A fresh production namespace can use the shared-storage override:

```sh
export OWNDOCK_REGISTRY_S3_REGION=us-east-1
export OWNDOCK_REGISTRY_S3_BUCKET=owndock-registry-production
export OWNDOCK_REGISTRY_S3_ROOTDIRECTORY=/owndock-registry
docker compose \
  -f deploy/registry.compose.yaml \
  -f deploy/registry-tls.compose.yaml \
  -f deploy/registry-s3.compose.yaml \
  config --quiet
```

Create the dedicated bucket first, enable bucket versioning, encryption and a recovery retention policy, and grant the Registry identity access only to that bucket and prefix. Workload identity is the default; `deploy/registry-s3.compose.yaml` deliberately contains no static access key. TLS certificate verification, Signature Version 4, server-side encryption and private object ACLs stay enabled. An S3-compatible endpoint can be supplied with `OWNDOCK_REGISTRY_S3_ENDPOINT`; path-style addressing is opt-in for providers that require it.

If the platform cannot provide workload identity, store the access-key ID and secret access key in separate administrator-owned files named `access-key-id` and `secret-access-key`, each mode `0400`, then add `deploy/registry-s3-static-credentials.compose.yaml` and set `OWNDOCK_REGISTRY_S3_CREDENTIAL_DIRECTORY`. The fallback reads the files inside the container and never puts credential values in Compose environment files or committed YAML.

Do not apply the S3 override to a populated filesystem Registry as an in-place migration. Stop writers, copy every object with metadata preserved, verify the complete digest inventory against the source, start against the copied prefix in read-only mode, and prove known manifest and blob pulls before switching clients. Keep the source immutable until the restore drill and rollback window have closed.

### Signing-key rotation

Registry token signing is a coordinated two-party rotation: the API signs and Distribution verifies. Prepare the next key without changing the active key:

```sh
sh deploy/prepare-registry-signing-rotation.sh \
  /srv/owndock/registry-signing/current \
  /srv/owndock/registry-signing/rotation-2026-10
```

The script validates that the current certificate matches its key, refuses symlinks and existing output, and creates `token-signing-next.crt`, `token-signing-next.key`, plus `token-root-bundle.crt` containing both certificates. Perform the rotation in three controlled phases:

1. Mount the overlap bundle read-only in every Registry replica and point `REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE` to it. Keep the API on the current key. Restart replicas gradually and prove that current tokens still authorize an exact-repository pull.
2. Point the API `signing_certificate_file` and `signing_private_key_file` at the next pair, restart the API gradually, then prove login, push-event ingestion and exact-digest pull. Distribution continues to trust both signers during this phase.
3. Wait longer than the configured `token_ttl` plus the installation's maximum accepted clock skew and allow in-flight uploads to settle. Replace the bundle with the next certificate only, restart Registry replicas gradually, and archive the old private key under the installation's key-retention policy.

Rollback to the old API key is safe only while every Registry replica still trusts the overlap bundle. Record the before/after certificate fingerprints and deployment revisions in the audit change. Never replace the active key files in place.

### Consistent backup and restore

Registry storage and OwnDock MongoDB form one logical recovery point: blobs/manifests live in Registry storage while candidates, Artifacts, evidence state and audit records live in MongoDB. For a consistent checkpoint:

1. Pause API mutations plus Build and Evidence workers, enable Distribution read-only maintenance mode, and wait until active uploads and notification retries have drained.
2. Record the exact bucket, root prefix and object-version checkpoint (or snapshot the stopped filesystem volume). Create the MongoDB backup in the same maintenance window.
3. Produce one signed manifest containing the MongoDB archive checksum, storage inventory checksum/version marker, OwnDock version, Registry image digest, configuration checksum and UTC timestamps.
4. Resume writers only after both halves and the manifest are durable. A storage-only or database-only copy is not a supported recovery point.

Restore into an empty MongoDB database and an empty Registry prefix. Restore both halves from the same manifest, keep mutation paths paused, and verify a recorded image by digest, candidate-to-Project ownership, imported Artifact digest/producer, evidence download and one pull-only token. Enable writes only after these checks pass. Run this drill on the target S3 provider and failure domain before treating the installation as production-ready.

### Machine-readable acceptance evidence

`internal/tools/registryacceptance` exercises both halves of the production path: it uses an authorized OwnDock account to obtain one short-lived, pull-only credential, performs the same-origin Distribution Bearer exchange, repeatedly reads one known manifest by exact digest, and concurrently verifies that the Project image-event control plane remains readable. It disables environment proxies and redirects, requires HTTPS outside loopback, limits every response, accepts the OwnDock bearer only from a mode-`0600` regular file, and never writes the bearer, Registry password, repository or digest into evidence. The repository/digest pair is represented by a domain-separated SHA-256 identity.

`-output` is mandatory and must be a clean path naming a new file in an existing non-symlink directory. The runner validates that destination before token exchange, credential issuance, or load generation, opens the directory as a stable root, and creates the evidence relative to that verified handle. It rechecks that both paths retain their original inode before accepting the result, and uses exclusive creation plus file/directory `fsync` for the final mode-`0600` file. A write, durability, or directory-replacement failure removes only the incomplete file through the original directory handle. This prevents an expensive customer acceptance phase from running when its immutable evidence cannot be archived or leaves a partial result that blocks a safe retry.

Before every phase, run the exact command once with `-preflight`. It validates both HTTPS origins, Project/repository/digest identity, bounded load settings, the private OwnDock token, the reviewed multi-replica metadata and the unused output destination without contacting OwnDock or Distribution, issuing a credential, exchanging a Registry bearer, creating evidence, or generating load. Remove `-preflight` only after it reports `preflight passed`; it is intentionally incompatible with `-verify-evidence`.

Token, topology metadata, and phase evidence are read twice through one fixed descriptor and accepted only when the path still resolves to the same inode with unchanged size, modification time, and permissions. Symlink swaps, path replacement, permission widening, and observable in-place changes fail closed before credentials or evidence summaries are produced.

Prepare a mode-`0600` metadata file binding the run to the reviewed topology. A production acceptance run must declare at least two Registry replicas and exactly three digest-pinned images:

```json
{
  "schema_version": "1.0.0",
  "run_id": "v0.1.0-customer-a-20261003",
  "candidate_version": "v0.1.0",
  "candidate_commit": "0123456789abcdef0123456789abcdef01234567",
  "topology_id": "customer-a-registry-v1",
  "topology_sha256": "sha256:<64 lowercase hex>",
  "storage_provider_id": "customer-a-s3",
  "registry_replicas": 2,
  "component_images": {
    "server": "ghcr.io/owndock/owndock:v0.1.0@sha256:<64 lowercase hex>",
    "distribution": "docker.io/library/registry:3.0.0@sha256:<64 lowercase hex>",
    "edge": "docker.io/library/caddy:2.11.4-alpine@sha256:<64 lowercase hex>"
  }
}
```

Run the same load parameters against the same Project and known digest in three phases. `repository` is the path below `projects/<project-id>/`, not the complete reserved namespace:

```sh
make registry-acceptance ARGS='\
  -base-url https://owndock.customer.example \
  -registry-url https://registry.customer.example \
  -token-file /secure/evidence/owndock.token \
  -metadata-file /secure/evidence/registry-metadata.json \
  -project-id <project-id> \
  -repository platform/api \
  -digest sha256:<64-lowercase-hex> \
  -phase healthy \
  -duration 10m -concurrency 32 -minimum-samples 1000 \
  -maximum-p95 2s -maximum-error-rate 0.01 \
  -output /secure/evidence/registry-healthy.json'
```

For `outage`, isolate the selected object-storage path from every Registry replica while keeping OwnDock, the edge and token exchange available. The manifest path must become unavailable within the request deadline while the control-plane list stays readable. For `recovery`, restore storage access and readiness without restarting OwnDock, then repeat the healthy expectations. Cross-check the immutable metadata, origins, Project, image identity, thresholds and file hashes:

```sh
make registry-acceptance ARGS='\
  -verify-evidence /secure/evidence/registry-healthy.json,/secure/evidence/registry-outage.json,/secure/evidence/registry-recovery.json \
  -output /secure/evidence/registry-three-phase.json'
```

After restoring the coupled Registry/MongoDB recovery point into isolated empty targets, run the tool once more with `-phase restore`. Archive that result with the signed backup manifest, object-version checkpoint, RPO/RTO, provider audit trail, known Artifact/evidence checks and proof that the production bucket was not modified. The repository-local `make test-registry-replica-integration` gate starts two pinned Distribution processes on shared storage, performs twelve concurrent uploads split across both replicas, reads every blob through the opposite replica, writes while one replica is stopped, restarts it with a freshly resolved endpoint, and verifies availability/data visibility while the other replica is stopped. This same-host filesystem gate catches process and routing regressions but does not replace push-event, rolling-replica and concurrent-upload execution on the selected customer S3 provider and multi-host topology.

Do not enable blob deletion until retention, Artifact references, garbage-collection fencing and recovery tests are in place; both bundled configurations keep deletion disabled. Use an installation-controlled mirror of the pinned Distribution image where the environment requires an allowlisted supply chain.

The authentication contract follows the official CNCF Distribution token-auth and JWT specifications. The storage override follows Distribution's S3 driver model; provider-specific behavior and multi-replica failure recovery still require customer-equivalent acceptance testing.
