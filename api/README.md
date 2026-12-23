# API 契约

本目录只存放 API 契约源文件和生成配置，不放业务实现。[`openapi.yaml`](openapi.yaml) 是 OpenAPI 3.0.3 发布前契约。当前所有正式 operation 都是 pre-release：可以用于前后端联调，但在首个稳定版本前仍可能通过受控迁移调整。

## 契约规则

1. 先定义资源、用例、权限和错误语义，再修改 OpenAPI；
2. transport DTO、领域模型和 MongoDB BSON 模型保持独立；
3. 不兼容变更进入新的路径主版本，兼容字段扩展经过契约测试；
4. `make api-validate` 使用固定版本 oasdiff 严格校验；
5. `internal/server` 契约测试用真实 Handler 响应对照 OpenAPI；
6. CI 使用目标分支契约执行 breaking-change 检测。

当前使用手写 HTTP DTO，不从 OpenAPI 生成服务代码。只有出现正式 SDK、多语言客户端或 gRPC 契约需求时才评估生成工具，避免生成层反向控制领域模型。

Agent 长连接使用独立 mTLS 端口和 NDJSON full-duplex 协议，不属于浏览器 REST API；协议见 [Agent Control Protocol v1](agent-control.md)，产品版本与协议版本的兼容/升级边界见[Agent 与 Server 版本兼容策略](../docs/operations/agent-compatibility.md)。

## 通用行为

- 业务路径使用 `/api/v1`；`/livez`、`/readyz` 和 `/metrics` 是运维端点；
- 每个请求接受或生成 `X-Request-ID`，响应会返回该 header；
- JSON 写接口使用 `application/json`，请求体最大 1 MiB，拒绝未知字段和多个连续 JSON 值；
- 错误 `code` 供客户端稳定分支判断，`message` 只包含可安全公开的信息；
- 除明确标注的 bootstrap、login 和 Agent enrollment exchange 外，正式业务接口使用 Bearer session；
- Organization、Project 和资源所有权在后端校验，客户端提供的 ID 不能绕过范围限制。
- 正式产品路由统一经过 MongoDB 共享的来源/实例两级入口限流；超过阈值返回 `429 rate_limited` 和 `Retry-After`，保护存储不可用时返回 `503 ingress_protection_unavailable`。反向代理来源识别规则见[产品 API 入口保护](../docs/ingress-protection.md)。
- `/api/` 响应统一使用 `Cache-Control: no-store`。REST 身份只接受显式 Bearer Header，不读取用户 Session Cookie，也不启用 credentialed CORS；跨域浏览器只允许配置中的精确 HTTPS Origin。本地开发允许 loopback HTTP，详细规则见[浏览器接入 API](../docs/security/browser-api-security.md)。
- API 的稳定 `error.code` 是多语言客户端的分支契约。后端按 `Accept-Language` 生成 `zh-CN` 或 `en-US` 安全文案，并通过 `Content-Language` 标明实际语言；缺失、无效或不支持的语言回退到 `en-US`。Web、CLI 和 SDK 都不应按 `message` 文本分支，详见[多语言与本地化](../docs/engineering/localization.md)。

统一错误结构：

```json
{
  "error": {
    "code": "invalid_json",
    "message": "request body must be valid JSON",
    "request_id": "a1b2c3"
  }
}
```

## 当前正式产品 API

正式路由由 `product.enabled` 控制，并要求 MongoDB 同时启用。

| 领域 | 方法与路径 | 当前能力 |
| --- | --- | --- |
| Meta | `GET /api/v1/meta/version` | 查询服务版本、提交、构建时间与浏览器 API contract 版本；Web 对不支持的 major fail-closed |
| Search | `GET /api/v1/search` | 后端聚合搜索当前用户有权访问的 Project、Application、Environment、Runtime Target 和 Managed Host；最多 50 条，不返回 Endpoint、凭据或 Secret 引用 |
| Identity | `POST /api/v1/auth/bootstrap` | 使用安装配置的 bootstrap token 创建首个 Organization、Owner 和 Session |
| Identity | `POST /api/v1/auth/login` | 创建本地 Bearer Session；账号尝试超过共享阈值时返回 `429` 与 `Retry-After` |
| Identity | `GET /api/v1/auth/oidc`、`GET .../oidc/start`、`GET .../oidc/callback` | 发现并完成安装级 OIDC Authorization Code + PKCE/nonce 登录；只允许绑定已存在且邮箱已验证的 OwnDock 用户 |
| Identity | `POST /api/v1/auth/oidc/exchange` | 原子消费 2 分钟有效的一次性回调结果并创建普通 Session；Bearer Token 不进入 URL |
| Identity | `PUT /api/v1/auth/password` | 校验当前密码并原子更新密码；保留当前 Session，立即撤销其他 Session |
| Identity | `GET /api/v1/auth/me`、`POST /api/v1/auth/logout` | 查询当前身份或注销 Session |
| Identity | `GET /api/v1/auth/sessions`、`DELETE /api/v1/auth/sessions/{session_id}` | 查询当前用户的活跃 Session，或撤销一个属于自己的 Session |
| Identity | `GET/DELETE /api/v1/auth/users/{user_id}/sessions` | Owner 查询同 Organization 用户的安全会话摘要，或紧急撤销该用户全部 Session |
| Identity | `DELETE /api/v1/auth/users/{user_id}/sessions/{session_id}` | Owner 撤销同 Organization 用户的一个 Session；不能撤销当前 Owner Session |
| Identity | `GET/POST /api/v1/auth/invitations`、`POST /api/v1/auth/invitations:accept` | Owner 签发一次性本地用户邀请，受邀者设置姓名和密码后创建 Viewer 身份；明文 Token 只返回一次 |
| Identity | `POST /api/v1/auth/users/{user_id}/password-resets` | Owner 为同 Organization 用户签发 30 分钟内有效的一次性密码重置 Token；新签发会撤销旧 Token |
| Identity | `POST /api/v1/auth/password-resets:complete` | 原子消费重置 Token、更新 Argon2id 密码并撤销该用户全部 Session；无效、过期和重放使用相同安全错误 |
| Managed Host | `GET/POST /api/v1/managed-hosts` | 查询或登记 Organization 主机 |
| Managed Host | `GET /api/v1/managed-hosts/{managed_host_id}` | 查询 Host、连接模式和当前 Agent 身份摘要 |
| Managed Host | `POST /api/v1/managed-hosts/{managed_host_id}:disable` | 禁用 Host、吊销数据库身份并使未用 enrollment 失效 |
| Agent enrollment | `POST /api/v1/managed-hosts/{managed_host_id}/enrollments` | Owner 创建只显示一次的短时 enrollment token |
| Agent enrollment | `POST /api/v1/agent/enrollments:exchange` | Agent 使用 token 和本地 CSR 兑换 mTLS 客户端证书；不使用用户 Session |
| Project | `GET/POST /api/v1/projects` | 查询或创建 Organization 下的 Project |
| Template | `GET /api/v1/templates`、`GET /api/v1/templates/{template_id}` | 查询无秘密、不可变版本的社区内置 Application 预设 |
| Application | `GET/POST /api/v1/projects/{project_id}/applications` | 查询或创建 Project Application；可选复制 Template 快照 |
| Release | `GET/POST /api/v1/projects/{project_id}/applications/{application_id}/releases` | 查询或创建固定 OCI digest 与运行规格的不可变 Release |
| Registry | `GET/POST /api/v1/projects/{project_id}/registry-credentials` | 管理显式 `anonymous/basic` Registry 连接；Basic 只保存外部秘密引用，响应只返回 `password_configured` |
| Source Repository | `GET/POST /api/v1/projects/{project_id}/repository-credentials` | 管理 Git 读取凭据元数据；响应不回读 `secret_ref` |
| Source Repository | `GET/POST /api/v1/projects/{project_id}/source-repositories` | 管理不含凭据的 HTTPS/SSH 仓库连接；创建不触发 Git 或 Build |
| Source Repository | `GET /api/v1/projects/{project_id}/source-repositories/{source_repository_id}` | 查询仓库协议、默认分支、Host Key 和安全连接状态 |
| Source Repository | `POST /api/v1/projects/{project_id}/source-repositories/{source_repository_id}/probe` | 单次解析外部凭据，只读验证远端仓库、默认分支和 TLS/SSH 主机身份 |
| Build Configuration | `GET/POST /api/v1/projects/{project_id}/applications/{application_id}/build-configurations` | 查询或创建受约束、版本化的 Dockerfile 构建配方；可由 Maintainer/Owner 配置 development 自动部署，但不立即启动 Build |
| Build Configuration | `GET/PATCH /api/v1/projects/{project_id}/applications/{application_id}/build-configurations/{build_configuration_id}` | 查询或按 `expected_version` 修改配方，防止并发覆盖 |
| Build | `GET/POST /api/v1/projects/{project_id}/builds`、`POST .../builds/{build_id}:cancel|:retry` | 查询或幂等创建 Build，协作取消非终态 Build，或从 failed Build 的不可变快照创建重试 |
| Build | `GET /api/v1/projects/{project_id}/builds/{build_id}` | 查询不可变源码身份、触发来源和构建配置快照 |
| Build | `GET /api/v1/projects/{project_id}/builds/{build_id}/logs` | 使用 Build 绑定的 opaque cursor 增量读取有界、TTL、已脱敏日志；响应明确 complete/truncated |
| Artifact | `GET /api/v1/projects/{project_id}/artifacts`、`GET .../artifacts/{artifact_id}` | 查询按 OCI digest 固定的 OwnDock Build 或外部 CI 镜像、生产者信任标记和 Release 交接状态 |
| Artifact | `POST /api/v1/projects/{project_id}/artifacts` | Developer 以上用 `Idempotency-Key` 登记外部 CI 的精确 digest；Server 先验证 Registry manifest，再原子创建 Evidence Jobs 与审计 |
| Artifact Evidence | `GET .../artifacts/{artifact_id}/evidence`、`GET .../evidence/{evidence_id}` | 查询绑定镜像 digest 的 SBOM、Provenance、签名或漏洞报告有界索引 |
| Artifact Evidence | `GET .../evidence/{evidence_id}:download` | 授权读取 OCI 证据正文；返回前校验 manifest、subject、媒体类型、大小、layer digest 和已支持的文档结构 |
| Artifact | `POST /api/v1/projects/{project_id}/artifacts/{artifact_id}:create-release` | 从 Artifact 幂等创建不可变 Release；可提供运行规格 |
| Build Trigger | `GET/POST /api/v1/projects/{project_id}/applications/{application_id}/build-configurations/{build_configuration_id}/triggers` | Owner/Maintainer 查询安全元数据或创建一次显示、只存哈希的自动化 Token |
| Build Trigger | `POST /api/v1/projects/{project_id}/applications/{application_id}/build-configurations/{build_configuration_id}/triggers/{build_trigger_id}:revoke` | 永久撤销自动化 Token |
| Build Trigger | `POST /api/v1/build-triggers/{build_trigger_id}` | 任意 Git 平台以专用 Bearer Token、完整 ref/Commit 和 `Idempotency-Key` 触发 queued Build |
| Build Hook | `GET/POST /api/v1/projects/{project_id}/applications/{application_id}/build-configurations/{build_configuration_id}/hooks` | Owner/Maintainer 查询安全元数据或创建 GitHub/GitLab/Gitea/Forgejo 签名 Webhook |
| Build Hook | `POST /api/v1/projects/{project_id}/applications/{application_id}/build-configurations/{build_configuration_id}/hooks/{build_hook_id}:revoke` | 永久撤销平台 Webhook |
| Build Hook | `POST /api/v1/build-hooks/{provider}/{build_hook_id}` | 先验签后解析平台 Push，按 delivery 去重并返回 `202 accepted/ignored` |
| Environment | `GET/POST /api/v1/projects/{project_id}/environments` | 写入逻辑环境的普通配置或 `secret://` 引用；响应只返回 `variable_keys` |
| Runtime Target | `GET/POST /api/v1/projects/{project_id}/runtime-targets` | 管理绑定同 Organization Host 的 `direct/agent` 运行目标 |
| Runtime Target | `POST /api/v1/projects/{project_id}/runtime-targets/{runtime_target_id}/probe` | 显式探测 direct Docker 目标并保存安全状态 |
| Runtime Target | `DELETE /api/v1/projects/{project_id}/runtime-targets/{runtime_target_id}` | 持久化进入 retiring 后由 Server 自动关闭容器终端、清除 Inventory、排空 Deployment、删除精确运行资源并回收 Agent 水位；后台执行期间返回 202，客户端无需驱动重试 |
| Application Route | `GET/POST /api/v1/projects/{project_id}/application-routes` | 查询或创建 Agent managed ingress desired state；创建先进入 `pending`，已有成功 Deployment 时由后台主动调和，否则等待首次部署；只有 `ready` 表示入口已验证 |
| Application Route | `GET/PATCH/DELETE /api/v1/projects/{project_id}/application-routes/{application_route_id}` | 查询、按 `expected_version` 修改或退役公网路由；PATCH 可在不重新部署应用的情况下主动调和当前稳定 backend，DELETE 先关闭准入再通过可恢复网关事务移除入口；Application/Environment/Target 绑定不可变 |
| Runtime Inventory | `GET /api/v1/projects/{project_id}/runtime-inventory` | 查询经成功 Deployment 核验的 Project 受管容器安全视图 |
| Runtime Inventory | `GET /api/v1/managed-hosts/{managed_host_id}/runtime-inventory` | Owner/Maintainer 查询 Host 的四类安全资源，包括未受管资源 |
| Terminal Policy | `GET/PUT /api/v1/terminal-policy` | Owner 查询或保存 Organization 主机终端策略 |
| Terminal Policy | `GET/PUT /api/v1/projects/{project_id}/terminal-policy` | 查询或保存 Project 容器终端策略 |
| Terminal Session | `POST /api/v1/projects/{project_id}/terminal-sessions/container` | 只用 Deployment ID 请求当前受管容器会话 |
| Terminal Session | `POST /api/v1/managed-hosts/{managed_host_id}/terminal-sessions` | 请求固定 Managed Host 会话 |
| Terminal Session | `GET /api/v1/terminal-sessions/{session_id}`、`POST .../{session_id}:terminate` | 查询安全元数据或幂等终止会话 |
| Deployment | `GET/POST /api/v1/projects/{project_id}/deployments` | 查询或手动创建不可变 Deployment；响应以 `trigger_source` 和来源字段区分自动交付链路 |
| Deployment | `GET /api/v1/projects/{project_id}/deployments/{deployment_id}` | 查询 Deployment 状态 |
| Deployment | `POST /api/v1/projects/{project_id}/deployments/{deployment_id}/cancel` | 请求取消进行中的 Deployment |
| Deployment | `POST /api/v1/projects/{project_id}/deployments/{deployment_id}/retry` | 将失败 Deployment 重试为一个新操作 |
| Deployment | `POST /api/v1/projects/{project_id}/deployments/{deployment_id}/rollback` | 使用此前成功 Release 创建一个新回滚操作 |
| Monitoring | `GET /api/v1/monitoring/query` | 按授权 Organization/Project/Application/Environment/Release/Runtime Target/Managed Host/实例范围查询有界指标；响应返回安装配置的真实保留期，超出保留期的窗口会被拒绝 |
| Logs | `GET /api/v1/logs`、`GET /api/v1/logs/{event_id}` | 查询已脱敏的集中日志、稳定事件详情和签名游标页；响应返回安装配置的 Loki 保留期 |
| Traces | `GET /api/v1/traces`、`GET /api/v1/traces/{trace_id}` | 查询 Project 范围内的有界 Trace 摘要和 Span 瀑布；响应返回安装配置的 Tempo 保留期 |
| SLO | `GET/POST /api/v1/projects/{project_id}/slos` | 查询或创建 Application/可选 Environment 范围的 1/7/30 日可用性或响应时间目标；创建和修改仅限 Owner/Project Maintainer 并写入审计 |
| SLO | `GET/PATCH /api/v1/projects/{project_id}/slos/{slo_id}` | 查询或按 `expected_version` 修改版本化服务目标 |
| SLO | `GET /api/v1/projects/{project_id}/slos/{slo_id}/status` | 通过租户安全指标适配器，对可用性目标计算请求/5xx 精确增量，对响应时间目标计算固定直方图边界内外的精确请求数，再返回达标率、错误预算和 burn rate；无数据、路由截断或 Provider 不可用时明确返回对应状态 |
| Alert | `GET/POST /api/v1/projects/{project_id}/alert-rules` | 普通指标阈值与 SLO 多窗口预算消耗告警；SLO 规则仅在短、长窗口同时超阈值时触发，并保留双窗口证据 |
| Alert | `GET/POST/PATCH /api/v1/projects/{project_id}/alert-maintenance-windows` | 安排、查询或停用项目级维护窗口；可缩小到 Application、Environment 和 Runtime Target，只抑制匹配的新建/重新打开事件，已有事件与证据保持不变 |
| Audit | `GET /api/v1/audit-events` | 按 Project、操作人、动作、资源、请求 ID 和时间范围查询审计事件；返回稳定的新到旧游标页 |
| Audit | `GET /api/v1/audit-events/export` | 导出同一筛选范围内最多 1,000 条 NDJSON；导出行为本身写入审计，超限时要求缩小范围 |
| Organization Settings | `GET/PATCH /api/v1/organization-settings` | 查询组织资料，或由 Owner 通过版本校验修改组织名称；修改与审计在同一事务提交 |

该切片已具备内置 RBAC、范围校验、MongoDB Repository、事务审计和契约测试。社区版 Template 是无秘密的只读内置目录，Application 创建时只复制快照，不产生继承或自动同步；详见[Template 使用说明](../docs/start/templates.md)。Source Repository 支持受限 probe，但 API Server 不 checkout 源码；Build Configuration 保存受约束的版本化配方、Release 运行规格和可选 development 自动部署目标，路径、精确 ref、Registry 域名、平台、资源上限、环境阶段和 Project 所有权都在服务端验证。自动规则只有 Maintainer/Owner 可修改，staging/production 首版强制人工触发。手动、通用 Trigger Token 与平台 Webhook 都只读验证允许 ref、固定完整 Commit SHA、复制配置快照并创建 queued 记录。Trigger Token 固定配置范围，只显示一次且只存哈希；平台 Webhook 先对原始 body 验签，再按 delivery 长期去重。两类外部入口都不能覆盖仓库或构建目标。Build 状态机、取消/重试 API、Mongo 原子 claim、heartbeat、generation fence 和失联接管已经完成；lease 内部信息不回读。独立 Build Worker 已实现固定 Git 的 HTTPS/SSH 精确 Commit 检出、rootless BuildKit 构建和认证 Registry push；真实 digest 只在 fence 有效时形成 Artifact，Build 与 Artifact 原子提交，Release/自动 Deployment 失败只重试幂等交接而不重新构建。Build 日志已按序号、TTL 和容量上限保存，并在写入前流式脱敏；Viewer 以上可用 Build 绑定 cursor 增量读取。其客户规则见 [仓库说明](../docs/delivery/source-repositories.md)、[构建配方说明](../docs/delivery/build-configurations.md)、[Build 状态与重试](../docs/delivery/builds.md)、[Build 日志](../docs/delivery/build-logs.md)、[Artifact 与 Release](../docs/delivery/artifacts.md)、[自动部署规则](../docs/delivery/automatic-deployments.md)、[Build Worker](../docs/engineering/build-worker.md)、[Trigger Token](../docs/delivery/build-triggers.md)与[平台 Webhook](../docs/delivery/webhooks.md)。Runtime Inventory 只接受固定 Kind、Runtime Target、absent 开关、最大 200 条的页大小和不透明游标；未知或重复参数会被拒绝，不能提交 Docker endpoint、对象 ID 或任意 filter。direct/agent Docker Gateway 和受管 Worker 已实现但默认关闭；Agent 自动首次身份接入、双端 mTLS 连接/版本/心跳、类型化 probe/部署/Inventory 传输、抖动退避重连、本机 Docker 执行、secret-safe 结果缓存、持久切换水位和可恢复证书轮换已实现。Agent Server 与 Worker 同时启用时，Agent probe 和 Gateway 会配套注册；enrollment 与证书轮换已有真实进程响应丢失/重启恢复证据，多主机生产系统验收仍未完成。告警通知渠道只能先以禁用状态创建，并完成提供方对应的审计验证后才能启用；引用或实际目的地、Webhook HMAC、邮件 SMTP 传输身份变化都会使旧验证失效并阻止投递。Owner 辅助的本地密码恢复和安装级 OIDC 已进入公开契约。OIDC 不做 JIT 建号：Owner 必须先创建用户，首次登录才把已验证邮箱对应的用户绑定到稳定 issuer/subject；本地密码入口继续保留。邮件自助找回仍未加入。

告警通知支持签名 Webhook、Slack Incoming Webhook、TLS SMTP 邮件、PagerDuty Events API v2 与 Microsoft Teams Workflows Webhook。所有渠道只保存 `secret://` 引用、默认停用，并在启用前执行提供方对应的验证；Slack 仅接受官方 Hook 主机，Teams 仅接受微软官方 Workflow 域名及其签名 URL 结构并发送 Adaptive Card，邮件仅接受单个邮箱并要求安装级 TLS SMTP，PagerDuty 只向官方固定入口发送 Secret 中的 32 位路由密钥并用稳定 `dedup_key` 联动打开/恢复事件；Slack、Teams、邮件与 PagerDuty 验证都会产生一条可见测试消息或测试事件，PagerDuty 测试事件会立即恢复；通用 Webhook 继续使用精确 challenge echo 与可选 HMAC。

告警规则通过 `no_data_state` 明确处理指标缺失。`keep_state` 是兼容默认值：不新建事件，也不会把未知状态误判为恢复；`alerting` 会为评估窗口无样本或指标数据源不可用打开带 `data_status=no_data|unavailable` 的独立事件。此类证据不返回伪造的 `observed=0`，指标恢复后才自动恢复事件。若恢复的首批可用数据已经持续越过普通阈值或 SLO 双窗口阈值，Evaluator 会在同一 MongoDB 事务中恢复缺数事件、打开带真实数值证据的新事件，并同时写入两条审计和通知 Outbox，避免跨副本接管时出现无活动事件的间隙。

TerminalSession 控制面、同域 WSS、direct/Agent 容器 Docker exec 和主机 PTY/SSH Gateway 已加入公开契约。终端票据只通过短时、限定 connect path 的 Secure HttpOnly Cookie 下发，不进入 JSON 或 URL；真实远程主机与浏览器验收完成前仍按 pre-release 管理，详见[安全终端会话](../docs/operations/terminal-sessions.md)和[容器与主机终端用户旅程](../docs/operations/terminal-user-journey.md)。

凭据正文不通过资源 API 保存：Git、Runtime、Registry、Environment Secret 与 Agent CA 都由受约束的外部秘密来源提供。公开响应也不回传 `secret://` 引用：Registry/Runtime Target 只显示是否配置，Environment 只显示变量名。

早期未认证、进程内存实现的顶层 Application、Environment 和 Deployment 样例已经删除。新增功能必须直接进入有所有权、授权、持久化和审计的正式 Project 范围领域契约。
