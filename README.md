![OwnDock — Build. Deploy. Observe.](docs/assets/banner.png)

# OwnDock

[English](README.md) · [简体中文](README_CN.md) · [Guides](docs/README.md) · [Community RC](https://github.com/owndock/owndock/releases) · [Web Console](https://github.com/owndock/owndock-web)

[![CI](https://github.com/owndock/owndock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/owndock/owndock/actions/workflows/ci.yml)
[![Release](https://github.com/owndock/owndock/actions/workflows/release.yml/badge.svg)](https://github.com/owndock/owndock/actions/workflows/release.yml)

Self-hosted delivery and operations for Docker. Connect a Git repository, build an image, deploy to your own hosts, and track the release through metrics and logs.

![Operations overview and service topology](docs/assets/overview.png)

**UI 2.5** opens failed deployments and instances needing review from the application workspace. Follow build logs, scroll up to pause, and filter container issues on the current page.

*All screenshots show the actual console with synthetic data.*

## Get started

1. Check the [host requirements](docs/support-matrix.md) and choose matching Server and Web release tags.
2. Follow the [single-node installation guide](docs/community-installation.md) to verify signatures, prepare secrets and create the first owner. Confirm access to both GHCR images before installing.
3. [Deploy from Git](docs/start/git-to-deploy-quickstart.md). Connect GitHub or GitLab, configure a Dockerfile build, then select a registry and a target.
4. [Connect a host](docs/operations/agent-installation.md), [enable monitoring](docs/product-observability-stack.md) or [test recovery](docs/community-installation.md).

Community RC is a prerelease. Review the [release criteria](docs/release-readiness.md) before a production rollout.

## Architecture

```mermaid
flowchart LR
  UI[Web Console] --> API[OwnDock API]
  Git[GitHub / GitLab] -->|Webhook| API
  API --> DB[(MongoDB)]
  API -->|Build job| Worker[Build Worker]
  Git -->|Source| Worker
  Worker -->|Push| Registry[OCI Registry]
  API -->|Deploy| Agent[Host Agent]
  Agent --> Docker[Docker Engine]
  Registry -->|Image| Docker
  Docker -.->|Telemetry| Obs[Prometheus / Loki]
  API -->|Query| Obs
  classDef control fill:#13375c,stroke:#4acfff,color:#fff
  classDef runtime fill:#0b4049,stroke:#47dfc7,color:#fff
  class UI,API,Worker control
  class Agent,Docker,Obs runtime
```

<details>
<summary>Explore the console · 8 screenshots</summary>

### Quick Git deployment

For a monorepo, enter a path such as `services/api/Dockerfile`. Use `services/api` as the build context, or keep `.` if COPY needs shared files. Review the branch and destinations before starting.

On the Pipelines page, maintainers select an application, connected Git repository, branch, Dockerfile, image repository and one or two distinct ready Agent hosts. Confirm to save the pipeline and start a build. Each successful build updates the selected development environment. Organization owners can review node capacity and failures under System checks.

![Quick Git deployment wizard](docs/assets/quick.png)

### Pipelines

Review the Git ref, checks, image repository and automatic deployment targets.

![Pipelines](docs/assets/pipeline.png)

### Build details

Track stage progress and jump to the active or failed stage to filter its logs.

![Build details](docs/assets/delivery.png)

### Application workspace

Switch environments to check the latest deployment update, compare latency with CPU, memory and network trends, and open related logs.

![Application workspace](docs/assets/applications.png)

### Containers

Filter containers by state, then narrow the current page by name, ID or image. Open the last hour of metrics on demand or enable a 30-second refresh.

![Container health](docs/assets/containers.png)

### Global search

Press Ctrl+K or ⌘K to find a menu, or enter at least two characters to search projects, applications, environments, runtime targets and hosts. Use the arrow keys and Enter to open a result.

![Global search](docs/assets/search.png)

### Disaster recovery

Check platform and node health. Manage backups and traffic in separate views.

![Disaster recovery](docs/assets/monitoring.png)

### Diagnostics

Check images, deployment targets and application endpoints, then review previous results.

![Diagnostics](docs/assets/tools.png)

</details>

[Local development](docs/engineering/development.md) · [OpenAPI](api/openapi.yaml) · [Security](SECURITY.md) · [Apache 2.0](LICENSE)
