# 目标架构

## 决策

OwnDock 采用 Kratos v2 的模块化单体。

Kratos 负责应用生命周期、HTTP/gRPC transport、中间件、配置和日志接入；领域模型、状态机、授权规则和数据所有权由各业务模块负责。框架能力不进入领域核心，基础设施通过接口替换。

第一阶段不使用 Google Wire。依赖在 `cmd/server` 显式组装，使资源创建、生命周期和测试替换点一眼可见，也避开已归档项目成为核心构建依赖。

产品边界已经固定为 Organization 下的 Managed Host、只读内置 Template、组织自定义 Template，以及 Project 下的 Source Repository、Application、Build、Artifact、Release、Environment、Runtime Target、Deployment 和 ApplicationRoute；Runtime Target 还形成 Container、Image、Network、Volume 的安全资源清单，详见 [product.md](product.md)。当前已实现 Template 目录与 Application 脱钩快照、外部 OCI 镜像入口、Source Repository/Repository Credential、Build Configuration、三类触发入口、Build 状态机/Mongo lease，以及独立 `owndock-build-worker` 的固定 Git 2.55.0 HTTPS/SSH 精确 Commit 检出、rootless BuildKit 构建、Registry `anonymous/basic` 显式认证、Artifact/Release 交接和有界脱敏日志。Release、Registry Credential 和 Environment 配置绑定通过纯 Go 共享运行契约连接控制面与执行适配器。Deployment 具备默认关闭的受管 Worker、Docker 执行适配器和 managed ingress 切换编排。Runtime Inventory 已有独立领域、分代 MongoDB Repository、四类 Docker 安全投影、Agent 传输与受管 Worker；真实双主机、容量与事件洪峰系统验收仍未完成。Git 与 OwnDock Registry 客户端已经支持显式自建 CA 和无凭据 HTTPS 代理，且不继承环境代理；Registry 品牌和客户网络兼容矩阵尚未完成，BuildKit/Docker daemon 的代理与 Registry CA 仍由各守护进程独立配置。早期未认证、进程内存实现的顶层资源样例已经删除。

平台触发链也已落地：通用 Trigger Token 适合任意能发出 HTTPS 请求的自动化系统；GitHub、GitLab、Gitea 和 Forgejo 使用独立 Build Hook。Build Hook 固定平台、Build Configuration 和允许 ref，使用与 Git 读取凭据分离的 Secret 引用，先对原始 body 验签再解析，并按 delivery 长期去重。

## 模块边界

每个真实业务模块使用垂直切分：

```text
internal/modules/<domain>/
  biz/          实体、值对象、用例、仓储接口
  data/         MongoDB/外部系统适配器
  service/      transport DTO 与用例之间的转换
```

模块内请求链固定为 `HTTP/gRPC service → biz.UseCase → Repository/Gateway port ← data adapter`。Service 只处理协议解析、校验和错误映射；业务编排、状态规则与端口定义属于 `biz`。

约束：

- `biz` 不依赖 Kratos transport、Mongo driver 或其他模块的 `data`；
- 跨模块调用通过用例接口或显式事件，不直接读写对方 collection；
- transport DTO 不作为领域或持久化模型；`biz` 实体不得声明 JSON transport tag；
- 数据库 client、日志、遥测属于 `internal/platform`，领域仓储实现仍归模块所有；
- 只有出现独立扩缩容、故障隔离或团队所有权需求时，才把模块拆为服务。

这些规则由 `internal/architecture` 中的可执行测试守护。新增领域不能让 `biz` 直接导入其他领域、Kratos transport、数据库驱动或运行时 SDK，也不能直接把领域实体作为 HTTP JSON 契约。

Identity 模块的登录尝试保护同样遵循端口边界：`biz` 只依赖 `LoginGuard`，Mongo adapter 以 normalized email 的 SHA-256 键和 revision 条件更新提供跨 Server 共享限制。阈值与窗口来自 Server 安全配置；达到阈值或极端并发重试耗尽时失败关闭，正确登录清理记录，TTL migration 回收过期状态。来源 IP 和全局连接限制属于可信入口职责，不能用该账号维度保护替代。已认证密码轮换以旧 password hash 做条件更新，并在同一事务中写新 Argon2id hash、撤销其他 Session 和记录审计；Session 创建也按刚校验的 hash 锁定用户，阻止并发旧密码登录在轮换后补写会话。当前调用 Session 被保留，邮件找回和管理员重置不属于当前安全边界。

## 本地化边界

`internal/platform/localization` 是后端统一本地化边界。HTTP 中间件只解析有界的 `Accept-Language` 并把规范化 locale 写入 request context；`httpx` 根据稳定 error code 从内嵌 `locales/en-US.json` 或 `zh-CN.json` 取得安全文案，并返回对应 `Content-Language`。缺失、无效或不支持的语言回退到 `en-US`，未知 code 只返回通用提示。

业务模块不导入语言文件，也不在 `biz`、`data` 中拼接客户文案。机器字段、日志、指标、Trace、审计 action 和底层错误保持稳定技术语义。两份目录的 key 等价性以及 Service 中静态使用的公开错误码由测试守护。未来正式客户 CLI 复用 locale 解析规则，但 Agent、Build Worker 和 Server 的结构化运行日志不做本地化。

## 进程边界

启用持续漏洞重扫时，`cmd/server` 还托管一个只查询过期 Observation 并排入 Evidence Job 的有界调度循环；它不加载或执行 Trivy。MongoDB 负责多 Server 活动任务串行化，真正扫描仍完全位于 `cmd/evidence-worker` 边界。

核心常驻进程分工如下。`cmd/server` 负责对外 API、外部 Artifact 登记时的有界 Registry manifest 完整性探测，并在启用时托管 Deployment Worker 生命周期；`cmd/agent` 负责主机侧 mTLS 出站连接、心跳重连、类型化命令分派和本机 Docker 执行；`cmd/build-worker` 负责领取 Build、续租、隔离 Git checkout，并在 Artifact 事务中冻结 SBOM/Provenance Job 输入；`cmd/evidence-worker` 负责领取镜像证据任务、使用固定 Syft 生成 SBOM、根据不可变 Recipe 生成 SLSA Provenance v1，并通过 ORAS 把正文发布到 OCI Registry。`cmd/vulnerability-db-updater` 是由外部调度器启动的一次性维护 Job，只能写 Trivy DB 快照卷，不接触 MongoDB、客户 Registry 或 KMS；隔离网络使用 `cmd/egress-gateway` 限制出站目标。Server 不执行生成器、扫描器或签名器；登记探测只读取单个有界 manifest，授权下载才读取并校验证据。Agent 共享协议位于 `internal/shared/agentprotocol`，控制客户端、配置和本机运行时位于 `internal/agent`；架构测试禁止 Agent 反向导入 Server 业务模块。CLI 仍只在职责与完整生命周期明确后创建。Web 前端由独立项目维护。

常驻任务实现 `Run(context.Context) error`，通过 `internal/platform/lifecycle.Server` 接入 Kratos App。构造函数不得启动 goroutine；停止过程必须响应 context，并受统一 shutdown timeout 约束。

构建、部署、证据、运行资源采集和两类退役任务通过 `internal/platform/polling.Run` 执行单次轮询、超时控制和结果统计。各模块保留配置校验、并发上限和业务处理。标准 JSON 请求使用 `httpx.DecodeRequest`，有特殊请求大小或错误码要求的接口单独处理。

## Build Boundary

Git-to-Deploy 已进入产品架构。当前已实现 Source Repository/Repository Credential、Build Configuration、三类 Build 触发入口、状态机、Mongo queue/lease/generation fence，以及独立 Build Worker 的受控 checkout、rootless BuildKit 构建、认证 Registry push 和 Artifact/Release 交接。Worker 使用固定 Git 2.55.0、HTTPS/SSH 临时凭据、强制 TLS/SSH Host Key、精确 Commit 二次验证与有界临时目录；API Server 不执行仓库内容。推送成功后的真实 OCI digest 会在 fence 下形成唯一 Artifact，再幂等创建 Release。构建链必须与 API Server 和生产 Runtime Boundary 隔离：

- API Server 只校验并持久化 Source Repository、Build Configuration 和 Build 任务，不执行 Git checkout、Dockerfile 或任意 Shell；
- 独立 Build Worker 领取带租约和 fence 的任务，通过受认证窄接口调用固定版本、不可变镜像 digest 的 BuildKit；
- Build Worker 和 BuildKit 不挂载控制面数据库、宿主机 Docker Socket、生产 Volume 或 Runtime Target 凭据；
- 源码工作目录、构建缓存、Git 凭据、Registry push 凭据按步骤隔离并有界回收；
- Registry 返回真实 OCI digest 后创建 Artifact，Artifact 再通过窄用例接口创建不可变 Release；
- 外部 CI 镜像继续直接创建 Release，不依赖 Build 模块。

领域与安全图见 [Git-to-Deploy 产品与安全边界](git-to-deploy.md)，连接、配方、手动触发、日志、结果交接、Worker 运维和平台通知规则分别见 [Source Repository 使用说明](../delivery/source-repositories.md)、[Build Configuration 使用说明](../delivery/build-configurations.md)、[手动触发 Build](../delivery/builds.md)、[Build 日志](../delivery/build-logs.md)、[Artifact 与 Release 交接](../delivery/artifacts.md)、[Build Worker](build-worker.md)和[平台 Webhook](../delivery/webhooks.md)。Git 自建 CA/代理矩阵仍是后续兼容门禁。

外部 CI 不需要伪装成 Build。它先把镜像推到任意已配置的 OCI Registry，再用完整 digest、目标平台和声明的 producer 登记 Artifact。Server 只接受与所选 Credential server 一致的 repository，回读并哈希精确 manifest；Artifact、Evidence Jobs 和审计在同一事务提交。外部来源没有 Build/Build Configuration 关系，不生成 OwnDock Build Provenance，也不使用平台 Signing Profile 自动补签；已有 Trust Policy 只产生 verify-only Job。两种来源从 Artifact 开始共享 Release、Evidence 和 Deployment Policy 链路。

## Runtime Gateway 边界

Deployment `biz` 只定义 Execution Resolver、Credential Resolver、Executor 和 Runtime Gateway 端口，不导入 Docker SDK。执行计划使用与传输无关的 Runtime Connection 描述；Gateway Router 再按连接模式选择具体适配器。因此 Deployment 状态机不需要知道目标是控制面直连还是 Agent 转发。

当前正式 API 可以登记 `direct` 或 `agent` Runtime Target；控制面 probe 与 Deployment Gateway 都通过按连接模式注册的 Router 分派。`data` 使用固定版本的 Moby API/Client 模块实现 direct Docker Gateway；Agent 首次 enrollment、CSR 证书签发和固定身份已经落地，Server 端独立 TLS 1.3 listener 支持 mTLS 数据库身份校验、`v1` hello/heartbeat、在线状态、单实例重连替换和禁用断流。enrollment 保存的 capabilities 是 Agent Identity 的授权上限，hello 只能声明其子集，连接 Registry 还会在每条命令入队前检查对应 capability。Registry 使用有界队列、相同命令等待复用、只保存 kind/指纹/安全结果的有界近期缓存和 deadline/断线收敛，协议不提供任意 Shell 或 Docker endpoint。`owndock-agent` 使用 TLS 1.3、严格帧校验、心跳和有上限的抖动退避主动连接 Server；它只接受本地绝对 Unix Socket 路径，可执行 runtime probe、digest 镜像准备、候选容器健康门禁、激活、延迟回收和安全取消。Agent 磁盘状态把可淘汰的安全结果缓存与不可淘汰的部署槽位水位分开，两者都使用受限目录、`0600`、fsync 和原子 rename；水位只保存稳定容器槽位、Deployment ID 与最高 cutover sequence，达到上限或损坏时失败关闭。部署命令使用严格的 `prepare/stage/activate/retire/cancel` canonical wire；普通 Agent 部署采用 `stage candidate → Server 重新验证 Mongo lease/cutover fence → activate stable name → retire previous`，managed ingress 则把 retire 延迟到 route 提交和有界 drain 之后。候选只能选择加入固定 ingress network，alias 由 Deployment ID 派生；不能用一次远程 deploy 跨过控制面 fencing。Agent Control Server 启用时，composition root 会把 Agent prober 和 Agent Deployment Gateway 配套注册；未注册或能力不足不会静默回退到 direct。单机真实 Engine 已覆盖该分阶段路径，进程内双 Host 并发路由已覆盖不串 Target、单 Host 断开隔离和过期 fence 原 Host cancel，本机执行器回归覆盖重启、容器缺失和延迟旧命令；真实双主机、网络分区和故障注入仍待系统验收。`worker` 负责编排领取、心跳、状态机和审计。direct Runtime Target 只保存 `secret://alias`，mTLS PEM 在执行时从受约束环境变量解析，并在单次 Gateway 调用结束后尽力清零解析器返回的字节切片。

Managed Host 是 Organization 资源；Runtime Target 是 Project 对该 Host 上 Docker Engine 的显式使用绑定。两者连接模式必须一致。Agent enrollment token 只返回一次且数据库仅存哈希，CSR 由 Agent 在本地私钥上生成；Server 颁发只含 `clientAuth` 的固定身份，并在原子事务中消费 token、绑定 Host 和写审计。Agent hello 成功后 Host 进入 `online`，断线或 heartbeat timeout 后条件更新为 `offline`；session fence 防止旧连接覆盖新连接状态。Host 禁用会吊销数据库身份、使未使用 token 失效并取消当前进程连接。Agent prober 与 Deployment Gateway 在 Agent Control Server 启用时配套注册，因此只有连接到可执行当前协议的 Agent 才能把 Target 探测为 `ready`；离线不会回退 direct。direct Host 的 SSH 地址、固定用户、SHA-256 Host Key 指纹和外部私钥引用采用全有或全无约束；私钥原文不进入 Host 文档。

基础 Docker 适配器使用作用域稳定的容器名、Deployment 标签、同 Deployment 的 lease fencing token 和跨 Deployment 的 cutover sequence 实现幂等及安全取消。cutover sequence 由 MongoDB 在创建同一 Project/Application/Environment/Runtime Target 槽位的 Deployment 时单调分配，并写入 Docker 标签；因此较旧 Deployment 的延迟命令不能覆盖已激活的新版本。适配器会应用 Release 声明的端口、环境变量、资源限制和 Docker HEALTHCHECK：候选容器启动并进入 healthy 后，Worker 再验证 MongoDB 活跃租约、移除旧容器并把候选容器改为稳定名称。不健康候选会被清理且旧容器保持运行。该策略仍需在真实 Engine、入口路由和端口所有权场景中验证实际停机窗口。

## Application Ingress Boundary

应用入口已经固定为独立 `ApplicationRoute` 边界，不能由 Release 端口、Docker `ExposedPorts` 或稳定容器名隐式产生。推荐的 managed 模式只服务 Agent Runtime Target：每台 Host 使用独立 Ingress Gateway 监听 80/443，Agent 通过权限受限 Unix Socket 提交完整确定性 route 配置；Gateway 不获得 Docker Socket、MongoDB、Agent 身份或应用 Secret。external 模式由客户管理入口，OwnDock 不把容器成功描述为流量 ready。

目标切换顺序是 candidate health、Mongo lease/Route revision/cutover fence、原子 route load、Host-header 私有探测、成功提交、有界 drain、旧 backend 回收。配置拒绝保留旧 route；加载成功后的探测失败必须在旧容器停止前回滚。Agent 为 Host 配置和 Route 保存不可淘汰水位，迟到命令不能覆盖较新 route。自动 HTTPS 还要求客户 DNS、80/443、公网/ACME 可达和持久证书卷；这些条件未满足时 Route 不能为 ready。

该边界的控制面已实现：独立 `applicationroute` 领域不依赖其他模块的领域类型，Deployment data adapter 只通过窄端口提供当前成功运行身份和命名端口；MongoDB 以 Organization hostname 唯一索引和 version 条件替换提供并发 fence；正式 API 使用 Project 授权、Viewer 读取、Maintainer/Owner 写入和事务审计。已有成功 Deployment 时，Route 创建或修改由独立、可恢复的 Host transaction 主动执行完整配置加载和私有探测，不要求重新部署应用；没有稳定 backend 时继续等待首次 Deployment。Deployment cutover、Route 主动调和与 Route DELETE 在同一 Host 文档上互斥并使用单调 revision，短暂占用只导致 Worker 重试。DELETE 网关提交后才事务进入 `retired`；Application、Environment 与 Runtime Target 会等待关联 Route 收敛后再删除 backend。Agent 协议已增加类型化完整 desired config、canonical digest、Server dispatcher adapter 与默认关闭的独立 capability；本机受限原子状态保留 Host revision 和不可淘汰的 Route/Deployment/cutover 高水位，Gateway 只有返回预期 digest 才能提交 fence。自动 TLS 探测把证书验证/远端 TLS 告警、本机 listener 不可用和已建 TLS 后端 marker 缺失分别收敛为三个稳定错误，不传输底层 TLS/ACME 文本；回滚时，仍匹配当前 revision 的旧 observation 恢复为 ready，无法证明当前 desired state 时才写 degraded 与有界 `failure_code`，重新调和时清除。Agent composition root 已能显式接入固定 Caddy JSON/Unix Socket adapter；版本包锁定多架构镜像 digest，并提供 non-root、只读根、无 capability/Docker Socket 的独立 Gateway。Server 持久协议的真实 Replica Set 门禁已覆盖主动调和、退役和 Deployment 响应丢失重放；Linux-kernel 组合门禁还通过真实 Engine、Caddy 和 HTTP 流量验证 Deployment 切换、Route 删除、已有稳定 Deployment 上的主动调和及幂等重放。两者仍不替代原生 Ubuntu/systemd、自动 HTTPS、公网 DNS/ACME 和客户等价主机流量认证，因此不能宣称生产流量已认证。详细契约见 [Application ingress](../delivery/application-ingress.md)。

## Terminal Boundary

`internal/modules/terminal` 已建立独立的 `biz/data/service` 边界。领域层拥有五项动作权限、Project/Organization 策略、TerminalSession 状态机和幂等终止；MongoDB adapter 通过部分唯一索引提供跨 Server 一致的每用户、每目标并发槽位。Terminal 不直接读取其他模块 collection，而是通过窄接口解析 Project、当前成功 Deployment、Runtime Target 和 Managed Host。

创建容器会话只接受 Deployment ID，创建主机会话只接受路径中的 Managed Host ID。原始连接票据只返回一次，MongoDB 只保存 SHA-256 hash；HTTP 通过限定 connect path 的 Secure、HttpOnly、SameSite=Strict Cookie 下发，不把票据写进 JSON、URL、日志或 Trace。浏览器 WSS 使用独立的严格同域 Origin 边界，不复用 REST CORS 白名单；TerminalSession 绑定创建时的登录会话 ID，连接时实时确认该登录会话仍有效，再原子消费 ticket。

`internal/shared/terminalprotocol` 固定浏览器侧 `owndock.terminal.v1` 的子协议名、控制消息、二进制数据边界和消息/窗口/速率上限。WSS transport 先按容器/主机类型，再按 direct/Agent 连接模式选择受限 Gateway。容器路径共享 Deployment writer 的稳定容器身份契约，在 exec 前后和连接期间核对当前 Deployment/cutover sequence；Agent 使用独立的 `terminal.container` capability 并再次推导容器名。主机路径中，Agent 的 `terminal.host` OPEN 只传类型和窗口尺寸，本机配置固定系统身份与 Shell；direct SSH 使用 Host 上全量登记的地址、用户、SHA-256 Host Key 和外部私钥引用。两条主机路径都不接受浏览器提供命令、用户、环境、工作目录、sudo 密码或特权参数。活动 WSS 每 2 秒从权威存储复核会话、登录、角色、策略和固定目标；管理员终止与目标失效立即断流，权限撤销发送稳定通知并执行当前策略的宽限期。仓内双真实 Server/反向代理门禁已验证不同实例承载 WSS/SSH PTY 时无需进程内广播即可共同观察策略撤权并跨实例读取终态。慢消费者、Agent 重连、容器替换或主机失效都会关闭会话，不恢复旧 PTY，详见[安全终端会话](../operations/terminal-sessions.md)。

## Runtime Inventory 边界

Runtime Inventory 记录 Docker Engine 的可重建安全视图，不是 Deployment 的期望状态，也不是 Docker API Proxy。领域位于 `internal/modules/runtimeinventory`，`biz` 不导入 Moby SDK；`internal/adapters/dockerinventory` 调用四类 List API、快照时间窗 Events API 和有界持续 Events API，并把 Docker 类型转换成不依赖 Server 领域的 OwnDock 安全传输投影，供 direct 与 Agent 复用。

一次 observation 声明分块数和资源总数。`Begin` 通过 MongoDB counter 为每个 Runtime Target 原子分配单调 generation，避免多 Server 时钟参与新旧裁决。每个分块在 MongoDB 事务中写入 receipt、资源和接收计数；读取始终先解析 `runtime_inventory_heads`，因此 open observation 不可见。全部分块完成后，Repository 在事务中把 observation 标记完成并切换 head；generation 较小的延迟 observation 不能覆盖当前 head。未完成 generation 两小时后回收；完成时移除当前 generation 的 TTL，上一 generation 在被替换七天后回收。

持久化模型没有原始 Inspect、Container Env、Registry authorization、Volume options/status、宿主 Mount source 或 Docker 原始错误。采集 mapper 只保留三个结构化归属候选 Label；Server 只在成功 Deployment 的 Organization、Project、Application 与 Runtime Target 全部匹配后设置受管归属。Project API 只读这些已核验容器，Host API 以独立权限读取四类安全资源，两者都不接受 endpoint、对象 ID 或任意 Docker filter，也不授予 Terminal 权限。Network IPAM 和 Container port/mount/attachment 使用固定类型与数量限制。默认分块上限为 48 KiB/500 资源，硬上限 512 KiB。Docker 日志、Stats 和高频原始 Event 不进入这些资源文档。完整设计与当前工程状态见 [Docker Runtime Inventory](../operations/runtime-inventory.md)。

Agent 模式使用 `runtime.inventory.prepare/chunk/release`，不是一次性推送整机 JSON。prepare 在 Agent 内存创建最多 10 分钟、32 MiB 的安全快照，Server 按 index 一次拉取并落库一个不超过约定字节数的 chunk。`runtime.inventory.events` 使用 Docker 事件时间游标做有界轮询；四类 inventory 结果都不进入 Agent 磁盘结果缓存或 Server completed cache。Agent 重连且进程仍在时可继续同一 observation，Agent 重启则重新开始；MongoDB open TTL 回收旧批次。direct 模式复用相同 transport projection 和 Repository 提交流程。

周期 Worker 通过内部 Mongo projection 只读取 `ready` Runtime Target 及其 Project Organization，连接信息仍是路由元数据和凭据引用。direct Collector 在调用前解析短时 TLS PEM、创建独立 Moby Client，调用后关闭并清零字节；Agent Collector 只按 Managed Host 路由到现有 mTLS 连接。`runtime_inventory_schedule` 为全量采集和 Event 轮询分别原子领取 owner、递增 token 和 expiry；完成时必须匹配对应 fence。Event 游标只在整批提示安全记录后推进，失败保持原值，inclusive `Since` 重放由稳定提示 ID 去重。Event 使用独立有界并发池，不占用全量采集 Worker；配置强制 lease 大于 operation timeout，避免同目标跨进程重叠采集。

## 可观测性

HTTP 请求使用低基数 Prometheus 指标，并通过 OpenTelemetry 生成服务端 Span。Trace 默认关闭；开启后通过 OTLP/HTTP 发往 Collector，资源属性至少包含 `service.name`、`service.version` 和 `service.instance.id`。入口使用 W3C Trace Context 与 Baggage 传播格式，即使本地未启用导出，也继续传递上游 Trace ID。

每个 HTTP 请求结束后输出一条结构化 Access Log，包含 request ID、有效的 trace/span ID、method、path、status、耗时和响应字节数。日志只记录 URL path，不记录 raw query，避免令牌或其他敏感查询值进入日志；4xx 使用 warning，5xx 使用 error。Access Log 位于 Recovery 外层，因此已恢复的 panic 会被记录为 500。

Telemetry provider 由 `cmd/server` 创建并显式注入 transport，不在领域包中读取全局对象。provider 的关闭挂到 Kratos `AfterStop`，使用独立、带超时的 context 刷新批量 Span；composition root 同时保留幂等兜底清理，以覆盖启动中途失败。

指标标签和 Span 名称不得包含原始 URL、资源 ID、租户 ID 等无界值。业务模块需要增加手工 Span 时，应通过明确依赖获得 tracer，不能让 `biz` 依赖 exporter 或 SDK 实现。

Build、Deployment、Runtime Inventory 和 Inventory Event Worker 使用统一的固定名称/结果轮询指标，记录次数、耗时与最近成功/错误时间；managed ingress 另按固定切换阶段和 `success/error` 记录次数与耗时。两类指标都不接受资源 ID、错误文本或客户配置作为标签，direct Runtime Target 不进入 managed ingress 指标路径。只有领取任务后才创建固定名称的操作 Span，空轮询不制造 Trace。Terminal WSS 另记录固定 kind/mode/reason 维度的活动数、累计数、关闭次数和连接时长，不记录资源 ID、终端字节或底层错误。独立 Build Worker 另提供 `/livez`、MongoDB `/readyz` 和 `/metrics`，嵌入式 Worker 与 Terminal 复用 Server 运维端点。指标语义、Span 安全属性和告警示例见 [Worker 可观测性与告警](worker-observability.md)，终端专项边界见[终端安全验收](../validation/terminal-security-acceptance.md)。

## API 契约

`api/openapi.yaml` 是发布前 HTTP 行为的机器可读契约，覆盖运维接口和正式产品切片；Prometheus `/metrics` 使用其自身 exposition 协议，不纳入 OpenAPI。正式切片 operation 已具备 Organization 所有权、内置角色授权、审计和 MongoDB 持久化，但在首个端到端部署用例完成前仍标记为 pre-release。Handler 显式完成 DTO 与领域对象转换，不把 OpenAPI schema 当作领域或持久化模型。

REST API 使用 JSON 返回的 opaque Bearer Session，不读取用户 Session Cookie。浏览器跨域默认拒绝，只接受 `server.http.cors_allowed_origins` 中不含通配符的精确 HTTPS Origin；loopback HTTP 仅供本机开发。跨域响应不启用 credentials，预检方法和 Header 使用封闭集合。所有 `/api/` 响应 `no-store`，并设置 API 专用 CSP、nosniff、frame deny、no-referrer 和权限策略。独立 Web 前端需要配置适合自身资源的 CSP，公网 HSTS 由实际 TLS 终止层负责。Terminal 的一次性 HttpOnly Cookie 与 WSS 严格同域 Origin 校验是独立安全边界，不能从 REST CORS 配置推导权限。完整客户规则见[浏览器接入 API](../security/browser-api-security.md)。

契约文件必须通过 oasdiff 严格校验，真实 Handler 的请求与响应必须通过 kin-openapi 契约测试。正式 operation 执行 breaking-change 门禁，不兼容变更进入新的 API 主版本并记录迁移窗口。`.github/oasdiff-breaking-allowlist.md` 只记录已接受的一次性样例退役，不得作为正式 operation 的通用绕过机制。

## MongoDB 平台边界

进程级 MongoDB Client 由 `internal/platform/mongo` 创建和关闭，业务模块只能通过自己在 `biz` 中定义的 Repository 接口使用持久化。MongoDB 默认关闭；启用时连接串来自指定环境变量，启动 Ping 失败会阻止服务启动，运行期 Ping 失败会使 `/readyz` 返回 503。

开发和 CI 使用 MongoDB 8.3.18/FCV 8.3 单节点 Replica Set 验证完整产品持久化路径和 OwnDock BSON 存储契约；独立门禁验证最小权限应用认证，以及 `requireTLS` 下的加密事务、明文连接拒绝和错误 CA 拒绝；三成员 Replica Set 门禁在 Runtime Inventory observation 已打开时停止当前 Primary、等待不同成员接管，再追加资源、原子切换 current view 并验证 majority 事务恢复，保证事务拓扑和基础故障发现不会被 standalone 测试掩盖。业务 collection、BSON 模型和 migration 按已接受的产品所有权与不可变 Release 语义设计，不能从早期内存实现直接生成；资源 ID 使用字符串，时间接受 BSON 毫秒精度，空值语义显式区分，嵌套文档不得使用 BSON `inline`。启动时使用带租约锁的版本化 migration；平台事务管理器及 Repository 内部事务统一通过 `internal/platform/mongotx` 使用显式 `snapshot` read concern、`primary` read preference、`majority` write concern，并依赖 Driver 按标准错误标签重试事务/提交。架构测试拒绝任何没有传入该选项的生产 `WithTransaction` 调用。事务回调禁止外部副作用。Runtime Inventory 使用独立 observation/resource/head collection 和 generation 切换，不把动态 Docker 文档嵌入 Deployment。

关键运行链路见 [flows.md](flows.md)。

## 版本策略

正式基线固定 Kratos v2.9.2，不跟随主分支上的 v3 开发状态。框架升级必须经过依赖审查、契约测试和回滚验证，不使用浮动版本。
