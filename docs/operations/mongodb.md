# MongoDB 运行基线

OwnDock 使用官方 MongoDB Go Driver v2.8.0。开发和 CI 的服务端基线固定为 MongoDB 8.3.18，测试镜像为：

```text
mongo:8.3.18-noble@sha256:ac2c450993fad94bef1f29ce542544177aa677d7d3aae2301060f08a533eb52f
```

禁止使用 `mongo:latest`、`mongo:8` 或 `mongo:8.3` 等浮动 tag。版本升级必须同时更新镜像 digest、集成测试和发布说明。

MongoDB 8.3.18 的 Feature Compatibility Version（FCV）固定为 `8.3`。社区版初始化会在 Replica Set 选出 Primary 后幂等执行 `setFeatureCompatibilityVersion`，随后回读并核对精确值；集成测试也会从固定镜像读取同一 FCV。修改 Server 镜像或 FCV 属于独立数据库升级操作，不能依赖新镜像默认值，也不能与普通应用发布隐式绑定。

此前从 MongoDB 8.3.7 升至 8.3.13，FCV 保持 8.3。旧二进制在 Docker 内核 7.0.14-linuxkit 上主动退出。新版在相同内核上通过了三节点切换、认证和 TLS 验证。参阅 [MongoDB 8.3 发布说明](https://www.mongodb.com/docs/manual/release-notes/8.3/) 和 [内核兼容性说明](https://www.mongodb.com/docs/v8.3/administration/production-notes/)。

安装前运行 `sh deploy/check-mongodb-kernel.sh "$(docker info --format '{{.KernelVersion}}')"`。预检拒绝 Linux 6.19 至 7.0.13。Ubuntu 7.0 内核与本机 Docker 内核一致时，从 /proc/version_signature 读取上游补丁版本。缺少有效签名时按原始内核版本检查。升级现有数据库前请先备份并在隔离环境验证恢复。不要将 MongoDB 7 的数据卷直接挂载给 8.3。Docker Desktop 验证不代表生产主机认证。

OwnDock 的 BSON 存储契约由自身领域模型决定：资源 `_id` 使用不透明字符串，不使用 MongoDB ObjectID；时间统一按 UTC 解释，并接受 BSON DateTime 的毫秒精度；有符号和无符号计数都落为 BSON int64，因此持久化的 `uint64` 必须不超过 int64 上限，越界由编码器失败关闭；`nil` slice/map 保存为 null，已初始化但为空的 slice/map 保存为空 array/document；只有明确声明 `omitempty` 的可选字段才允许缺失。生产文档禁止 BSON `inline`，嵌套结构必须有显式字段名，避免新增字段静默碰撞。固定镜像集成测试直接核验这些类型、空值和往返行为，架构测试阻止生产模型引入 `inline`。

所有通过平台事务管理器提交的产品写入，以及 Build 日志、Deployment、Runtime Inventory 和 Artifact Evidence Repository 自己维护的内部原子操作，都从同一个 `mongotx` 契约显式取得 `snapshot` read concern、`primary` read preference 和 `majority` write concern。架构测试会扫描生产代码中的每个 `WithTransaction`，阻止新事务退回 Driver 默认值。Go Driver 负责按 MongoDB 错误标签重试 transient transaction 或不确定的 commit；业务回调因此必须保持数据库内幂等，任何外部网络或运行时副作用都不能放进事务回调。单节点 Replica Set 验证完整产品持久化路径；独立三成员门禁会在 Runtime Inventory observation 已开始、尚未提交资源时停止当前 Primary，确认 Driver 发现新 Primary，再追加资源、原子切换 current view，并完成切换后的 majority 事务。认证门禁使用 root 身份仅创建用户，再由仅有目标数据库 `readWrite` 的应用身份执行事务，并确认其不能写 `admin`。TLS 门禁使用临时私有 CA、服务端证书和同一最小权限应用身份，把 MongoDB 从初始化期 `allowTLS` 单向提升到 `requireTLS`，确认加密事务可用、明文连接和错误 CA 都被拒绝。仓库内证据仍不能替代客户证书签发/轮换、Secret 挂载和等价存储上的生产故障演练。

## 配置

社区版新安装采用每个服务进程最多 32 个池连接、空闲 90 秒回收的配置。已有安装保留原值。以下为配置示例。

```yaml
database:
  mongo:
    enabled: true
    uri_env: OWNDOCK_MONGODB_URI
    uri_file: ""
    database: owndock
    connect_timeout: 10s
    operation_timeout: 5s
    max_idle_time: 90s
    min_pool_size: 0
    max_pool_size: 32
```

连接串从 `uri_env` 指定的环境变量，或从 `uri_file` 指定的绝对路径二选一读取；同时配置或都不配置会拒绝启动。文件必须是最多 8 KiB 的普通文件，不能是符号链接或允许 group/world 写入，且只能包含一个非空行。连接串不写入配置模板、日志或版本库；回归测试还会分别制造连接串解析失败、错误密码、错误 CA 和目标不可达，确保向上传递的启动错误不包含完整 URI、用户名或密码。Compose 基线使用文件型 Secret，并分离 root 初始化身份、仅可读写 `owndock` 数据库的应用身份，以及只挂载到 Mongo 容器的 `backup`/`restore` 操作身份。生产连接必须校验服务端证书并要求 TLS；证书和 CA 的签发、轮换与挂载仍由部署环境负责。生产环境还需要经过容量与故障转移验证的 Replica Set。

单节点安装、备份和恢复边界见[社区版单节点安装与恢复](../community-installation.md)。

## 生命周期

- 启动时创建连接池并 Ping Primary；失败时服务不启动；
- 启动时获取带租约的全局锁并按版本执行 migration；已记录的同名版本会跳过，版本名称漂移会拒绝启动；
- 首个正式版本使用 `initial_owndock_schema` v1：只接受空的 OwnDock 数据库并直接建立当前索引；非空旧开发库失败关闭，不运行回填或自动导入，也不会删除其内容；
- 每次操作受 Client operation timeout 和调用方 context 共同约束；
- `/readyz` 会 Ping Primary，失败时返回通用 `not_ready`，不暴露数据库错误；
- Kratos 停止接收请求后关闭连接池；
- 业务模块不能直接创建 Client，也不能从 `internal/platform/mongo` 推导业务 schema。

正式资源创建与对应审计事件在同一 MongoDB 事务中提交。Bootstrap 的 Organization、Owner、Session 与审计同样保持原子性。当前 collection 包括 `organizations`、`users`、`user_invitations`、`sessions`、`login_attempts`、`managed_hosts`、`agent_enrollments`、`agent_identities`、`projects`、`project_members`、`product_applications`、`application_routes`、`releases`、`registry_credentials`、`repository_credentials`、`source_repositories`、`build_configurations`、`build_triggers`、`build_trigger_rate_limits`、`build_hooks`、`webhook_deliveries`、`builds`、`artifacts`、`artifact_evidence`、`environments`、`runtime_targets`、`deployments`、`deployment_cutover_sequences`、`runtime_inventory_observations`、`runtime_inventory_chunks`、`runtime_inventory_resources`、`runtime_inventory_heads`、`runtime_inventory_counters`、`runtime_inventory_schedule`、`runtime_inventory_current`、`runtime_inventory_event_hints`、`alert_rules`、`alert_incidents`、`alert_worker_leases`、`alert_notification_channels`、`alert_notification_events`、`alert_notification_deliveries`、`diagnostic_jobs`、`log_export_jobs`、`log_export_chunks`、`installation_secrets`、`ingress_rate_limits`、`audit_events` 和 migration 元数据；索引只由版本化 migration 管理。`installation_secrets` 只保存控制面内部使用的安装级随机材料；当前日志和告警游标共享一个 256-bit HMAC 密钥。首次创建依赖 `_id` 唯一约束处理多副本竞态，内容不会通过 API 或日志输出。`alert_worker_leases` 使用固定 `_id` 和过期时间在多 Server 间选出单个 evaluator，30 秒操作 deadline 小于 55 秒租约，旧实例不能无限占用。告警打开/恢复、审计与 `alert_notification_events` Outbox 在同一事务内提交；通知 worker 使用可过期领取租约、逐渠道幂等投递和指数退避，事件及只含安全状态码的投递记录在 90 天后由 TTL 清理。渠道文档只保存 `secret://` 引用、验证时间/操作者和域分离的安装密钥 HMAC 绑定，不保存 Endpoint、HMAC 密钥值或 challenge；Secret 实际值变化会使旧绑定投递失败关闭。`diagnostic_jobs` 只保存已登记 Route 的固定资源身份、结构化 DNS/TCP/TLS/HTTP 结果和安全失败码，不保存响应正文、Header、凭据或底层错误；启动/完成分别与审计原子提交，TTL 在 30 天后清理历史。日志导出任务使用可过期租约跨副本领取，压缩后的脱敏 NDJSON 以最多 1 MiB 的 chunk 保存；任务和 chunk 均在 24 小时后 TTL 清理。创建任务与审计原子提交，下载前重新校验 Project 权限、字节数和 SHA-256，并追加下载审计。

`application_routes` 保存 Project desired state，不保存证书、ACME token、Gateway 配置、应用 Secret 或底层错误。活动 Route 以 Organization + normalized hostname 唯一，并以 Project 内 1～128 的内部 slot 唯一索引在并发创建时严格执行容量上限；slot 不是产品 ID，不通过 API 返回。Project + 创建时间提供稳定有界列表，status + 更新时间同时支持主动调和与退役扫描，Runtime Target + 状态支持资源退役收敛。修改同时匹配 version 与不可变 Application/Environment/Runtime Target 绑定，过期写入稳定冲突。创建/修改与审计事件原子提交；执行面完成前只产生 `pending`，已有成功 Deployment 时由独立 Worker 在 `application_route_host_configs.reconciliation` 冻结稳定 backend 和单调 Host revision，网关 commit 后才原子写入 committed config、`ready` observation 和审计。确定性失败写 `degraded` 与有界 `failure_code`，Agent 离线或响应不确定保留原 transaction 重放。DELETE 先原子保存 `retiring` 与原请求身份；退役 Worker 在 `application_route_host_configs.retirement` 提交不含该 Route 的完整配置，最后以事务写入 `retired`、审计并清除 Host transaction。活动 hostname/slot 只有在网关已提交移除后才可复用。

Repository Credential 文档保存 `secret_ref`，公开列表查询在 MongoDB projection 层直接排除该字段。Source Repository 探测不保存 Token、私钥、远端 refs 或原始 Git 错误，只在同一事务中更新安全 `status`、`last_probed_at`、`updated_at` 和对应 Audit Event。

Build Configuration 保存可修改的版本化构建配方和最多 8 个 development 自动部署目标，不保存 Git/Registry 秘密、源码或缓存。Build 与 Artifact 复制该规则快照，历史执行不随配置更新变化。更新以当前 `version` 作为条件，冲突时返回稳定的 `version_conflict`，不会最后写入者静默覆盖；创建/更新与 Audit Event 位于同一事务。索引固定 Application 范围名称唯一性、稳定列表排序，以及 Source Repository/Registry Credential 引用查询。

Build 保存完整 Commit SHA、触发 ref、触发来源和非秘密配置快照。Project + `idempotency_key` 唯一索引阻止重复入队；重复请求只在 Application、Build Configuration、ref、触发来源和可选期望 Commit 均一致时回放原记录。首次 Build 与 Audit Event 位于同一事务。当前文档不保存源码、Git/Registry 秘密或日志正文。

Build queue 直接复用 `builds` collection，不额外引入消息队列。Worker 通过单文档原子更新领取最早可执行记录，写入短时 `lease.owner/expires_at` 并递增 `lease.generation`；heartbeat 只有在 owner、generation、version 和未过期 lease 全部匹配时才能续期。失联后的新 Worker 接管会获得更大的 generation，旧 Worker 的状态、Artifact 或 Release 写入必须失败。状态转换与 Audit Event 在同一事务中提交；取消保留协作清理阶段，重试创建带 `source_build_id` 的新记录。

Build 日志使用 `build_log_streams` 保存每个 Build 的总字节、下一序号、截断和到期元数据，使用 `build_log_chunks` 保存按 sequence 排序的脱敏文本。每块分配 sequence 与插入正文处于同一 Replica Set 事务；Project + Build + sequence 索引用于 cursor 增量读取，两个 collection 都有 TTL 索引。默认每 Build 10 MiB、每块 16 KiB、保留 7 天；达到上限后只把 stream 标记为 `truncated`，不继续增长。详见 [Build 日志与排障](../delivery/build-logs.md)。

`artifact_evidence` 只保存绑定 Artifact/subject digest 的证据索引，包括 kind、媒体类型、格式版本、producer、OCI descriptor digest 和验证状态。完整 SBOM、Provenance、签名 bundle 或漏洞报告不嵌入 MongoDB。Project + Artifact + 创建时间支持稳定列表；Project + Artifact + kind + producer + format version + descriptor digest 只拒绝完全相同的证据，允许以后重新扫描并保留历史。持久化数据读取时重新执行领域校验，损坏 digest 或枚举值失败关闭。详见 [Artifact Evidence](../security/artifact-evidence.md)。

`artifact_evidence_jobs` 保存 Evidence Worker 的有界执行状态，不保存报告正文。队列按状态、lease 到期时间和创建时间领取；Organization + Project + 请求幂等键防止同一次请求重复排队，同时允许使用新幂等键重试或重扫。Worker 接管时递增 generation，最终 Evidence 索引与 Job 成功状态在 MongoDB Replica Set 事务内共同提交，过期 generation 的事务失败并回滚。

Build Trigger 保存绑定范围、精确允许 ref、状态和 Token SHA-256 哈希，不保存可调用的明文 Token；列表查询在 MongoDB projection 层排除 `token_hash`。Project + normalized name 和 Token hash 分别唯一。`build_trigger_rate_limits` 使用 revision 条件更新实现多 Server 共享固定窗口，并由 TTL 索引自动回收过期计数；Trigger 和 Webhook Hook 使用不同键前缀，ID 相同也不会共享计数。该集合不保存请求正文、Commit、Token、Webhook 签名或 Secret。

Build Hook 保存平台、Build Configuration、精确允许 ref 和外部 `secret_ref`；公开列表 projection 不返回该引用，只返回 `secret_configured`。`webhook_deliveries` 以 provider + Hook + delivery ID 唯一，并在同一事务内关联 queued Build 和审计。该 collection 不保存原始 body、签名或 Secret，也不设置 TTL，避免自动过期后的旧 delivery 再次触发。

`login_attempts` 只保存 normalized email 的 SHA-256 键、窗口、计数和阻断/过期时间，通过 revision 条件更新避免多实例并发绕过限制，成功登录会删除记录。新 Session 与“只保留该用户最新 N 个未过期 Session”的清理处于同一事务；Session 查询和撤销都固定当前 `user_id`，撤销与审计也原子提交，API 永不返回 `token_hash`。Agent enrollment 只保存 token 的 SHA-256 hash；首次兑换在事务中条件消费 token、创建固定身份并绑定 Host。为恢复提交后的响应丢失，enrollment 最多 10 分钟保存精确请求 SHA-256、已签发的公开证书/CA 和 Identity ID；只有同 token hash 与同请求 hash 可以取回原响应，不创建第二身份或审计，不同请求仍整体拒绝。Agent 连接在 `managed_hosts` 保存当前 boot/session fence、版本、能力和 `last_seen_at`；heartbeat 与 disconnect 必须匹配当前 session，避免旧连接覆盖新连接状态，连接/断开审计仍使用事务。

Owner 管理员会话接口先按 Organization 读取目标用户，再以目标 `user_id` 查询或删除 Session。单会话和全部会话撤销都在事务中写入管理员审计；跨 Organization 用户按不存在处理。当前 Owner 不能从管理员入口撤销自己的当前 Session 或批量撤销自己，避免误操作切断唯一管理入口。

`ingress_rate_limits` 只保存来源/全局准入键的 SHA-256、窗口起点、计数、revision 和过期时间，不保存原始 IP、请求路径、header 或正文。Mongo 条件替换保证多个 Server 共享固定窗口；首发 baseline 的 TTL 索引清理过期窗口。保护状态无法读取或更新时请求失败关闭，具体代理信任与返回语义见[产品 API 入口保护](../ingress-protection.md)。

`user_invitations` 保存 Organization、规范化邮箱、状态、版本、到期时间和一次性 Token SHA-256 哈希。接受时使用 status/version/expiry 条件更新，并在同一事务创建 Viewer 用户、Session 和审计；成功或撤销后移除 Token hash。Token hash 唯一索引阻止碰撞，active-only TTL 索引清理过期未使用邀请，不会删除 accepted/revoked 元数据。

`project_members` 保存 Organization、Project、用户、不可为 Owner 的 Project 角色和乐观锁版本。Project + 用户、Project + 邮箱均唯一，Organization + 用户 + Project 索引用于过滤用户可见 Project。Session 不保存 Project 角色；每次 Project 请求实时读取成员关系，所以降权和删除无需等待 Session 过期。

Deployment 使用 Project 范围的唯一幂等索引，并为“同一 Application、Environment 与 Runtime Target 上曾成功部署的 Release”建立回滚查询索引。自动 Deployment 额外按 Project、Artifact、Environment 和 Runtime Target 建立部分索引，并保存 `trigger_source` 与 Build 链路字段。`deployment_cutover_sequences` 只保存部署槽位及其当前序号，不保存运行凭据；Deployment 与审计在同一事务中创建时，序号分配也处于该事务内。Runtime Inventory 把新 observation 写成独立 generation，所有声明分块完成后才在一个事务中更新显式 `present/absent` current 投影并切换 current head；open generation 先设置两小时 TTL，完成时移除当前 generation 的 TTL，上一 generation 和 absent current 项在被替换七天后回收。

Runtime Target 删除把 `retiring` 与最小退役上下文原子持久化：Organization、Actor、Request ID 和开始时间。首发 baseline 的 `status + retirement.started_at + _id` 索引支持 Server 有界扫描；最终删除与原始身份审计处于同一事务。记录在提交删除前始终可重新发现，因此 Server 重启或客户端不再重试也不会遗失已接受的退役工作。

Application 与 Environment 使用软退役保留业务历史。首发 baseline 直接建立只约束 active 文档的名称唯一索引和 `status + retirement.started_at + _id` 部分索引。开始退役会原子保存 Organization、Actor、Request ID 与开始时间；完成时写入 `retired_at` 并移除临时上下文。默认列表、Application/Environment 引用解析和运行配置读取只接受 active 文档，不可变 Release 历史可按已知 Application ID 继续读取。活动容器 TerminalSession 从创建时就保存 Application/Environment ID，相关部分索引使资源退役可有界关闭关联会话。

Release、Build 和 Deployment 的创建事务会 `$inc` active Application/Environment 的内部 `work_admission_revision`，容器 TerminalSession 使用独立的 `terminal_admission_revision`。这些 revision 不表达业务版本，仅用于让 MongoDB 检测父资源退役与子资源准入的并发写冲突；父状态不是 active 时更新不匹配，整个子资源与审计事务回滚。

首发 baseline 为 Build 建立 Organization/Project/Application/status/创建时间顺序索引。Application 退役据此每批最多读取 100 个 queued/checking_out/building/pushing/canceling Build；转入 canceling 与逐 Build 审计处于同一事务，Build Worker 写入终态后下一轮退役扫描自然推进。

首发 baseline 为 Artifact 建立 Organization/Project/Application/release_status/创建时间顺序索引。退役 Worker 用它有界收敛 `release_pending`：存在以 `source_artifact_id` 唯一关联的 Release 时补记 ID，否则写入 `release_skipped`；Artifact 状态与审计原子提交。

Evidence Job 从创建时就保存显式 `active` 状态；首发 baseline 为 Vulnerability Observation 建立 `(scanner, fresh_until, _id)` 重扫游标索引，并以 partial unique index 保证同一 Artifact 最多一个活动 `vulnerability_report` Job。不接受缺少这些字段的开发期记录，也不执行历史任务回填。

退役收敛使用首发 baseline 的 Organization/Project/Runtime Target/active/时间索引有界扫描 TerminalSession。会话状态转换与逐会话审计原子提交；Runtime Inventory 则在独立事务中分批删除完全可重建的调度、批次和 current 投影。Inventory `Begin` 与 `Complete` 都复核 Target=ready，阻止已领取租约的旧 Worker 在清理后重建视图。

API、构建 Worker、证据 Worker 和管理员恢复工具共用 `internal/platform/migration`。新库从 `initial_owndock_schema` 开始初始化，已有安装按 `defaults.go` 中的版本顺序执行缺失的迁移。已发布的版本号和名称需要保持不变，后续变更应追加新版本。各业务模块的索引定义在 `indexes_*.go`，文件名不影响执行顺序。

初始迁移只接受空库和迁移元数据。首次初始化失败时先排查原因，确认没有业务数据后使用新空库重试。已有业务数据的安装应核对迁移记录和备份，避免重建数据库。

Runtime Inventory 还使用 `runtime_inventory_counters` 为每个 Runtime Target 原子分配单调 generation；多 Server 不使用本机时间判断 observation 新旧。

`runtime_inventory_schedule` 为每个 Runtime Target 保存全量采集与 Event 轮询各自的下一次到期时间、短时 owner/expiry 和递增 token，以及最后安全处理的 Docker 事件时间游标。多个 Server 同时领取同类任务时只有一个原子更新成功；完成调度必须匹配 owner 和 token，旧实例不能覆盖租约接管后的结果。Event 失败时不推进游标。该 collection 不保存 endpoint、凭据引用、证书或采集错误正文。

`runtime_inventory_current` 是可重建读取投影，不是另一份 Docker 事实来源；它保留最新安全资源摘要、presence、first/last seen、absent 时间和 generation。受管容器的 Project/Deployment 字段只在成功 Deployment 与候选 Label 的 Organization、Project、Application、Runtime Target 全部匹配后写入。首发 baseline 直接建立优化后的 Project/Host 稳定游标视图索引；集成测试会检查最终索引字段顺序，防止后续 migration 意外退化。`runtime_inventory_event_hints` 只保留 24 小时安全摘要，Event 只把调度提前，不能直接改 current presence。

启动和事务写入时序见 [flows.md](../engineering/flows.md)。

## 验证

普通单元测试不会启动容器：

```bash
make check
```

MongoDB 集成测试使用 Testcontainers 启动固定镜像。单节点 Replica Set 验证连接、Ping、事务、migration 幂等、ApplicationRoute hostname 唯一/范围隔离/revision 冲突、Route 退役 Host revision/提交/幂等回放与 hostname 释放、认证会话、共享登录尝试并发阈值与成功清理、活跃 Session 上限/自助及管理员撤销、来源入口并发阈值与 TTL 索引、Agent token 只存哈希/原子消费/同请求恢复/冲突重放拒绝、Agent mTLS 身份查询/online/heartbeat/重连 fence/禁用吊销、正式资源持久化、Deployment 领取/终态/取消/重试/回滚、Runtime Inventory open TTL/分块幂等/显式 present/absent/恢复/旧批次 fence/1,202 资源批量归属核验/Project 与 Host 最大页长分页隔离/全量与 Event 并发租约/Event 与 Finish 竞态/失败不推进游标、审计原子回滚和注销失效。第二个单节点 Replica Set 启用认证，验证应用身份可执行目标数据库 majority 事务、不可写 `admin`、错误密码失败关闭且错误文本不泄漏身份或密码。第三个单节点 Replica Set 同时启用认证和 TLS，提升为 `requireTLS` 后验证最小权限应用事务、明文拒绝和错误 CA 拒绝。三成员 Replica Set 另验证所有成员就绪、Primary 容器停止、选出不同 Primary、切换前后的 majority 事务，以及跨切换继续完成已打开的 Runtime Inventory observation 并读取原子 current view：

```bash
make test-integration
```
