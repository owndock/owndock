![OwnDock — Build. Deploy. Observe.](docs/assets/banner.png)

# OwnDock

[English](README.md) · [简体中文](README_CN.md) · [文档](docs/README.md) · [Community RC](https://github.com/owndock/owndock/releases) · [Web Console](https://github.com/owndock/owndock-web)

[![CI](https://github.com/owndock/owndock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/owndock/owndock/actions/workflows/ci.yml)
[![Release](https://github.com/owndock/owndock/actions/workflows/release.yml/badge.svg)](https://github.com/owndock/owndock/actions/workflows/release.yml)

在自己的服务器上交付和运维 Docker 应用。连接 Git 仓库，构建镜像，部署到主机，再通过指标和日志跟踪新版本。

![运行总览与服务拓扑](docs/assets/overview.png)

**UI 2.5** 在应用工作台直接查看失败部署和待检查实例。构建日志可自动跟随，向上滚动即可暂停。容器页可筛选本页异常并重置筛选条件。

*截图均来自实际控制台，使用模拟数据。*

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
<summary>浏览控制台 · 8 张截图</summary>

### Git 快速部署

多服务仓库可填写 `services/api/Dockerfile`，并选择 `services/api` 作为构建目录。如果 COPY 需要读取公共文件，请保留根目录 `.`。构建前请核对分支和部署目标。

维护者在流水线页选择应用，指定已接入的 Git 仓库、分支、Dockerfile、镜像地址和一台或两台不同的就绪 Agent 主机。确认后保存流水线并立即构建。之后该流水线每次构建成功都会更新所选开发环境。组织所有者可在「系统巡检」查看节点余量和异常项。

![Git 快速部署向导](docs/assets/quick.png)

### 流水线

查看 Git 分支、检查步骤、镜像地址和自动部署目标数。

![流水线](docs/assets/pipeline.png)

### 构建详情

查看阶段进度，点击当前或失败阶段筛选日志。

![构建详情](docs/assets/delivery.png)

### 应用工作台

切换环境，查看最近更新的部署，对照请求延迟、CPU、内存和网络趋势，打开相关日志。

![应用工作台](docs/assets/applications.png)

### 容器管理

按状态筛选容器，再按名称、ID 或镜像查找当前页的容器。按需查看近一小时的指标，或开启每 30 秒刷新。

![容器与健康](docs/assets/containers.png)

### 全局搜索

按 Ctrl+K 或 ⌘K 搜索菜单，或输入至少两个字符，按项目、应用、环境、运行目标和主机筛选。用方向键选择，按回车打开。

![全局搜索](docs/assets/search.png)

### 灾备中心

查看平台和双节点状态。备份与恢复、流量与负载均衡各有独立入口。

![灾备中心](docs/assets/monitoring.png)

### 诊断工具

检查镜像、运行目标和应用地址，查看历史诊断结果。

![诊断工具](docs/assets/tools.png)

</details>

[后端开发](docs/engineering/development.md) · [OpenAPI](api/openapi.yaml) · [安全](SECURITY.md) · [Apache 2.0](LICENSE)
