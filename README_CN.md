![OwnDock — Build. Deploy. Observe.](docs/assets/banner.png)

# OwnDock

[English](README.md) · [简体中文](README_CN.md) · [文档](docs/README.md) · [Community RC](https://github.com/owndock/owndock/releases) · [Web Console](https://github.com/owndock/owndock-web)

[![CI](https://github.com/owndock/owndock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/owndock/owndock/actions/workflows/ci.yml)
[![Release](https://github.com/owndock/owndock/actions/workflows/release.yml/badge.svg)](https://github.com/owndock/owndock/actions/workflows/release.yml)

在自己的服务器上交付和运维 Docker 应用。连接 Git 仓库，构建镜像，部署到主机，再通过指标和日志跟踪新版本。

![交付总览](docs/assets/overview.png)

*截图来自实际 Web 控制台，使用模拟演示数据。*

## 快速开始

1. 检查[主机要求](docs/support-matrix.md)，选择标签相同的后端和 Web 版本。
2. 确认能拉取两个 GHCR 镜像后，按[单节点安装指南](docs/community-installation.md)验签、配置密钥并创建首位管理员。
3. [从 Git 发布应用](docs/start/git-to-deploy-quickstart.md)。连接 GitHub 或 GitLab，配置 Dockerfile 构建，选择镜像仓库和运行目标。
4. [接入主机](docs/operations/agent-installation.md)、[启用监控](docs/product-observability-stack.md)或[演练恢复](docs/community-installation.md)。

Community RC 为预发布版本。用于生产前请先核对[发布验收条件](docs/release-readiness.md)。

## 系统架构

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
<summary>浏览控制台 · 5 张截图</summary>

### 交付流程

![交付流程](docs/assets/delivery.png)

### 流水线配置

![流水线配置](docs/assets/pipeline.png)

### 应用管理

![应用管理](docs/assets/applications.png)

### 服务监控

![服务监控](docs/assets/monitoring.png)

### 诊断工具

![诊断工具](docs/assets/tools.png)

</details>

[后端开发](docs/engineering/development.md) · [OpenAPI](api/openapi.yaml) · [安全](SECURITY.md) · [Apache 2.0](LICENSE)
