# 本地开发

## 本地运行

```bash
go mod download
make check
make run
```

默认监听 `0.0.0.0:8000`。配置见 `configs/config.yaml`。

```bash
curl http://127.0.0.1:8000/livez
curl http://127.0.0.1:8000/readyz
curl http://127.0.0.1:8000/metrics
curl http://127.0.0.1:8000/api/v1/meta/version
```

MongoDB 启用时从 `database.mongo.uri_env` 指定的环境变量或 `uri_file` 指定的受限 Secret 文件二选一读取连接串，默认开发变量名为 `OWNDOCK_MONGODB_URI`。启动会连接并 Ping，运行期 `/readyz` 会检查主节点可用性，停止时关闭连接池。开发与 CI 使用固定的 MongoDB 8.3.18 单节点 Replica Set，详见 [docs/mongodb.md](../operations/mongodb.md)。

本地启用正式产品切片时，使用仓库提供的 loopback-only 开发配置，并通过环境变量提供 MongoDB URI 与一次性 bootstrap token：

```bash
export OWNDOCK_MONGODB_URI='mongodb://...'
export OWNDOCK_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"
go run ./cmd/server -conf configs/local-dev.yaml
```

`configs/local-dev.yaml` 只启用浏览器产品 API；Deployment、Inventory、Build 和 Evidence Worker 仍保持关闭。它允许 `http://127.0.0.1:5173` 与 `http://localhost:5173` 两个 Vite 开发来源，但 API 自身只监听 loopback，不能作为生产配置使用。默认 `configs/config.yaml` 继续用于不依赖 MongoDB 的健康检查和组件开发。

随后调用 `POST /api/v1/auth/bootstrap` 创建首个 Organization 和 Owner。Bootstrap、登录、资源写入和部署流程见 [docs/flows.md](flows.md)，部署前的镜像证据门禁见 [docs/deployment-policies.md](../delivery/deployment-policies.md)，Agent 首次安全接入见 [docs/agent-enrollment.md](../agent-enrollment.md)，完整请求契约见 [api/openapi.yaml](../../api/openapi.yaml)。

`make build` 会同时生成 `bin/owndock`、`bin/owndock-agent`、`bin/owndock-build-worker`、`bin/owndock-egress-gateway`、`bin/owndock-evidence-worker` 和一次性 `bin/owndock-vulnerability-db-updater`。Agent 构建、证书文件、配置与当前开放边界见 [docs/agent.md](../operations/agent.md)，正式发布身份与客户离线验签见 [docs/release-security.md](../security/release-security.md)；Build Worker 见 [docs/build-worker.md](build-worker.md)，Evidence Worker 见 [docs/artifact-evidence.md](../security/artifact-evidence.md)，漏洞库更新与恢复见 [docs/vulnerability-database.md](../security/vulnerability-database.md)，限时风险接受见 [docs/vulnerability-waivers.md](../security/vulnerability-waivers.md)。提交的配置文件只是非敏感模板，不能直接用于生产。

如需启用链路追踪，将 `observability.tracing.enabled` 设为 `true`，并将 `endpoint` 配置为 OTLP/HTTP Collector 的 `host:port`（通常为 `localhost:4318`）。`sample_ratio` 取值为 `0` 到 `1`，默认配置为 `1`；设为 `0` 时不采样新的根 Span，无需追踪时应直接关闭 tracing。生产环境建议由应用发送至 OpenTelemetry Collector，再由 Collector 转发到后端。

## 目录约定

```text
api/                 对外契约；后续放置 proto/OpenAPI 源文件
cmd/server/          API 服务进程 composition root
cmd/agent/           主机侧 Agent composition root
cmd/vulnerability-db-updater/  一次性 Trivy DB 快照发布工具
configs/             可提交的非敏感配置模板
docs/                项目架构和工程约束
internal/agent/      Agent 控制客户端、配置与本机运行时
internal/app/        Kratos 应用生命周期
internal/modules/    按领域垂直切分的业务模块
internal/platform/   配置、数据库、可观测性等平台能力
internal/server/     HTTP/gRPC transport 装配
internal/shared/     Server 与 Agent 的仓内共享纯 Go 契约
```

文档入口见 [docs/README.md](../README.md)，单节点安装与恢复见 [docs/community-installation.md](../community-installation.md)，本地用户接入见 [docs/users-and-invitations.md](../start/users-and-invitations.md)，Project 授权见 [docs/project-members.md](../start/project-members.md)，第一次从 Git 部署见 [docs/git-to-deploy-quickstart.md](../start/git-to-deploy-quickstart.md)，产品定义见 [docs/product.md](product.md)，架构约束见 [docs/architecture.md](architecture.md)，Git 仓库连接见 [docs/source-repositories.md](../delivery/source-repositories.md)，构建配方见 [docs/build-configurations.md](../delivery/build-configurations.md)，手动构建见 [docs/builds.md](../delivery/builds.md)，自动部署见 [docs/automatic-deployments.md](../delivery/automatic-deployments.md)，Docker 资源清单见 [docs/runtime-inventory.md](../operations/runtime-inventory.md)，可观测性生产验收见 [docs/observability-acceptance.md](../observability-acceptance.md)，生产证据归档见 [docs/production-evidence.md](../production-evidence.md)，核心时序见 [docs/flows.md](flows.md)，发布候选门禁见 [docs/release-readiness.md](../release-readiness.md)，发布前契约见 [api/openapi.yaml](../../api/openapi.yaml)。`make check` 会执行格式、依赖完整性、架构边界、单元/契约测试、GitHub Actions 静态校验、OpenAPI 校验、静态检查和构建验证；`make test-community-deployment` 校验单节点 Secret 和 Compose 配置，`make test-community-integration` 通过真实容器验证启动、Bootstrap、候选升级、基线回滚、持久化及备份恢复；`make test-integration` 使用 Docker 验证固定 MongoDB Replica Set；`make test-observability-providers` 通过固定版本真实 Prometheus、Loki 和 Tempo 验证 OTLP、PromQL/LogQL/TraceQL、查询结果与租户隔离；`make test-runtime-integration` 验证本机 Docker 切换，并让两个真实 Agent 进程分别连接两个固定 digest 的隔离 Engine，覆盖路由隔离、单 Host 故障、不重启 Agent 的恢复、双 Host `prepare → stage → activate` 同名容器部署不串线，以及各 Host `runtime.inventory.prepare → chunk → release` 快照归属隔离；`make test-terminal-process` 启动共享 MongoDB、两个真实 Server 进程、反向代理和固定 Host Key 的 SSH PTY，验证 WSS 分流及跨实例策略撤权；`make observability-acceptance ARGS='...'` 生成不含凭据的可观测性健康/中断/恢复证据，`make logs-acceptance ARGS='...'` 生成不含日志正文的 SSE、撤权、overflow 与导出边界证据，`make alert-webhook-fixture ARGS='...'` 运行公网 TLS challenge/HMAC/重试/死信/静默窗验收接收器，`make alerts-acceptance ARGS='...'` 将接收端结果与 Rule/Incident/Delivery 的六阶段控制面状态交叉校验，`make registry-acceptance ARGS='...'` 生成内置 Registry 数据面和控制面的三阶段证据，`make production-report ARGS='...'` 从原始材料生成单类结构化报告，`make production-manifest ARGS='...'` 自动复验十类报告并生成脱敏审阅附件清单，`make production-evidence ARGS='...'` 将所有外部证据绑定为不可覆盖的同候选封包；`make test-release-candidate` 组合正式 Tag 前可重复执行的仓库内门禁；`make vuln` 使用固定版本的 Govulncheck 检查可达漏洞。漏洞报告方式见 [SECURITY.md](../../SECURITY.md)。

入口限流与反向代理信任配置见 [docs/ingress-protection.md](../ingress-protection.md)。
