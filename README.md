![OwnDock — Build. Deploy. Observe.](docs/assets/banner.png)

# OwnDock

[English](README.md) · [简体中文](README_CN.md) · [Guides](docs/README.md) · [Community RC](https://github.com/owndock/owndock/releases) · [Web Console](https://github.com/owndock/owndock-web)

[![CI](https://github.com/owndock/owndock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/owndock/owndock/actions/workflows/ci.yml)
[![Release](https://github.com/owndock/owndock/actions/workflows/release.yml/badge.svg)](https://github.com/owndock/owndock/actions/workflows/release.yml)

Self-hosted delivery and operations for Docker. Connect a Git repository, build an image, deploy to your own hosts, and track the release through metrics and logs.

![Delivery overview](docs/assets/overview.png)

*Captured in the Web console with synthetic demo data.*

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
<summary>Explore the console · 5 screenshots</summary>

### CI/CD

![CI/CD](docs/assets/delivery.png)

### Pipeline settings

![Pipeline settings](docs/assets/pipeline.png)

### Applications

![Applications](docs/assets/applications.png)

### Monitoring

![Monitoring](docs/assets/monitoring.png)

### Diagnostics

![Diagnostics](docs/assets/tools.png)

</details>

[Local development](docs/engineering/development.md) · [OpenAPI](api/openapi.yaml) · [Security](SECURITY.md) · [Apache 2.0](LICENSE)
