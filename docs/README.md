# OwnDock 使用指南

首次体验请先[检查主机环境](support-matrix.md)，再[安装社区版](community-installation.md)，最后[从 Git 部署第一个应用](start/git-to-deploy-quickstart.md)。

| 我要做什么 | 从这里开始 |
| --- | --- |
| 自动构建和部署 | [添加仓库](delivery/source-repositories.md) → [接收推送](delivery/webhooks.md) → [自动部署](delivery/automatic-deployments.md) |
| 接入主机 | [安装 Agent](operations/agent-installation.md) → [注册主机](agent-enrollment.md) |
| 排查故障 | [构建日志](delivery/build-logs.md) · [监控和日志](product-observability-stack.md) · [终端](operations/terminal-user-journey.md) |
| 升级和恢复 | [单节点恢复](community-installation.md) · [升级验证](local-ops-validation.md) · [发布条件](release-readiness.md) · [RC.10 验收记录](validation/rc10-acceptance.md) |
| 参与开发 | [开发环境](engineering/development.md) · [运行测试](engineering/testing.md) · [API](../api/openapi.yaml) |

## 全部主题

按任务展开。生产环境支持范围以兼容性矩阵和对应版本的验收记录为准。

<details>
<summary>安装与首次部署</summary>

- [社区版单节点安装与恢复](community-installation.md)
- [OwnDock 支持与认证矩阵](support-matrix.md)
- [从 Git 到开发环境：完整用户旅程](start/git-to-deploy-quickstart.md)
- [Template 库与 Application 快照](start/templates.md)
- [本地用户邀请](start/users-and-invitations.md)
- [Project 成员与权限](start/project-members.md)

</details>

<details>
<summary>构建与发布</summary>

- [Source Repository 与读取凭据](delivery/source-repositories.md)
- [Build Configuration 使用说明](delivery/build-configurations.md)
- [Git 平台 Webhook](delivery/webhooks.md)
- [用 Trigger Token 从任意 Git 平台触发 Build](delivery/build-triggers.md)
- [触发与查询 Build](delivery/builds.md)
- [Build 日志与排障](delivery/build-logs.md)
- [Artifact 与 Release 交接](delivery/artifacts.md)
- [Registry 连接与认证](delivery/registry-connections.md)
- [OwnDock internal OCI Registry](internal-registry.md)
- [自动部署规则](delivery/automatic-deployments.md)
- [Deployment Policy：部署前先检查镜像证据](delivery/deployment-policies.md)
- [Application ingress](delivery/application-ingress.md)
- [Application 与 Environment 退役](delivery/resource-retirement.md)

</details>

<details>
<summary>主机与运维</summary>

- [Agent 安装、升级与回滚](operations/agent-installation.md)
- [Agent 安全接入](agent-enrollment.md)
- [Agent 与 Server 版本兼容策略](operations/agent-compatibility.md)
- [Agent 运行与配置](operations/agent.md)
- [本地与阿里云双节点调度](operations/cross-host-placement.md)
- [容器文件与配额](operations/container-workspace.md)
- [Docker Runtime Inventory](operations/runtime-inventory.md)
- [容器与主机终端用户旅程](operations/terminal-user-journey.md)
- [安全终端会话](operations/terminal-sessions.md)
- [Product observability stack](product-observability-stack.md)
- [Loki 与 Tempo 生产对象存储](observability-object-storage.md)
- [MongoDB 运行基线](operations/mongodb.md)
- [本地运维功能与验收范围](local-ops-validation.md)

</details>

<details>
<summary>安全与供应链</summary>

- [浏览器接入 API：Origin、Token 与安全响应头](security/browser-api-security.md)
- [产品 API 入口保护](ingress-protection.md)
- [Artifact Evidence：镜像证据索引](security/artifact-evidence.md)
- [OwnDock Dockerfile Build Provenance v1](security/provenance-build-type.md)
- [Trivy 漏洞库快照运维](security/vulnerability-database.md)
- [漏洞豁免：如何临时接受一个已知风险](security/vulnerability-waivers.md)
- [Agent 正式发布与制品验签](security/release-security.md)

</details>

<details>
<summary>架构与开发</summary>

- [产品定义](engineering/product.md)
- [目标架构](engineering/architecture.md)
- [产品领域模型与工程差距](engineering/domain-model.md)
- [核心流程时序](engineering/flows.md)
- [Git-to-Deploy 产品与安全边界](engineering/git-to-deploy.md)
- [Browser API error-code catalog](engineering/api-errors.md)
- [多语言与本地化](engineering/localization.md)
- [Deployment Worker](engineering/worker.md)
- [Build Worker 运行与安全边界](engineering/build-worker.md)
- [Worker 可观测性与告警](engineering/worker-observability.md)
- [Go 测试与变更覆盖率门禁](engineering/testing.md)

</details>

<details>
<summary>验收与兼容性</summary>

- [社区版发布候选门禁](release-readiness.md)
- [生产证据封包](production-evidence.md)
- [Git-to-Deploy 安全验收](validation/build-security-acceptance.md)
- [Runtime Inventory 验收手册](validation/runtime-inventory-acceptance.md)
- [终端威胁模型、安全指标与验收](validation/terminal-security-acceptance.md)
- [可观测性生产验收证据](observability-acceptance.md)

</details>
