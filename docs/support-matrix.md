# OwnDock 支持与认证矩阵

本文区分“仓库已锁定的工程基线”和“已经可以向客户承诺的生产支持”。依赖被固定、代码可以编译或测试已经编码，都不自动构成生产认证。

## 状态定义

| 状态 | 含义 |
| --- | --- |
| 已锁定 | 仓库使用不可变版本或 digest，并有自动化检查防止漂移 |
| 已验证 | 对应仓库门禁已经在所列环境真实执行并通过 |
| 认证候选 | 首发准备支持的精确环境；仍有生产等价门禁未完成 |
| 已认证 | 发布制品已经在精确环境完成安装、升级、回滚、故障和安全门禁，可写入正式版本支持声明 |
| 不支持 | 不进入首发支持范围 |

正式版本只能把发布制品附带的兼容性报告中状态为 `passed` 的组合声明为“已验证”。“认证候选”不得出现在销售合同、官网或安装器中作为无条件支持承诺。

## 首发客户环境

面向中小型公司的首发范围保持单一、可复现：

| 项目 | 首发选择 | 当前状态 | 认证出口条件 |
| --- | --- | --- | --- |
| Server/Worker 主机 | Ubuntu Server 24.04 LTS、systemd、cgroup v2；固定 MongoDB 8.3.18 要求 Docker Engine 内核低于 6.19 或至少为 7.0.14 | 认证候选 | 原生双架构发布门禁、安装/升级/回滚、重启与资源压力全部通过 |
| CPU | `linux/amd64`、`linux/arm64` | 已锁定；远程证据待归档 | 两个平台使用同一正式 Tag 制品完成社区版和 Agent 门禁 |
| Docker Engine | 29.6.1，启用 API 协商 | 认证候选 | 两台生产等价主机完成远程 mTLS、部署切换、入口流量、网络中断和升级回归 |
| MongoDB Server | 8.3.18、FCV 8.3、Replica Set | 已锁定；生产拓扑待认证 | 客户等价存储完成备份恢复、Primary 故障转移、TLS/证书轮换和滚动维护 |
| Managed ingress | Caddy 2.11.4 | 已锁定；真实公网待认证 | HTTP/1.1、HTTP/2、WebSocket、IPv4/IPv6、DNS/ACME、端口冲突和回滚全部通过 |

## 可观测性后端

社区 Overlay 已提供私网 Prometheus、Loki 和 Tempo 连接，并把评审过的双架构镜像固定为 tag 与 OCI index digest。它仍是本地卷单节点评估拓扑；没有客户等价对象存储和故障证据，因此不能出现在正式支持声明中。

| 组件 | 当前范围 | 当前状态 | 认证出口条件 |
| --- | --- | --- | --- |
| Prometheus | OTLP metrics、受管入口与实例资源指标、30 天社区本地保留 | 镜像和配置已锁定；生产基线未认证 | 客户等价容量、Server/Provider 中断与恢复三阶段证据 |
| Loki | Agent-native 身份过滤/脱敏/确认游标、原生 OTLP、Project 租户隔离、查询/SSE/导出 | 真实 Docker 基础采集门禁及镜像/配置锁已完成；生产基线未认证 | 客户等价 Agent/Engine 断线、磁盘/出口背压、耐久对象存储、保留/compactor、慢消费者和备份恢复证据 |
| Tempo | OTLP Trace、Project-scoped 搜索和详情 | 镜像和配置已锁定；生产基线未认证 | 耐久对象存储、摄取/搜索容量和备份恢复证据 |
| Grafana | 管理员高级分析，可选 | 不作为产品授权边界 | 只能绑定管理员网络或身份代理；配置后仅组织所有者可从日志页打开不带凭据的地址，不得替代产品 API |

统一执行协议、阈值和机器可读证据工具见[可观测性生产验收](observability-acceptance.md)。通用 `1.1.0` 三阶段证据与 Logs `1.0.0` 四阶段证据都必须绑定同一候选 SemVer/commit、拓扑摘要及六个 digest-pinned 组件镜像；仓库现在可自动核验 Logs 并发流、慢读、轮换、签名游标、overflow、在线撤权、导出边界/摘要/TTL 和下载审计。公网 TLS Webhook fixture 生成不含请求正文和原始资源 ID 的 challenge/HMAC、成功、指数退避、八次死信及 binding 变更后的零请求静默窗证据，六阶段 Alerts 控制面验收器再与 Rule/Incident/Delivery、Provider 中断不误恢复及绑定变更失败关闭交叉匹配。真实 Mongo Replica Set 门禁已覆盖 Logs Export 与 Alert Notifier 的过期租约接管、旧 owner fence、尝试次数保持及 Export 原子提交；门禁还会让独立 OS 进程取得 Export、Notifier 和 Alert Evaluator 三类租约后被 `SIGKILL`，验证活动租约排他，再由第二个进程按过期时钟接管并完成唯一结果。汇总通过后仍需客户部署拓扑执行结果和对象存储恢复材料。在客户选择的镜像、对象存储与拓扑完成该协议之前，只能使用“未认证”状态。

## 内置 OCI Registry

内置 Registry 的 Project 授权、短期精确仓库凭据、RS256 token、私网事件回调、显式 Application 归属、digest 复验和 Artifact 证据排队已通过本地真实 push/pull。生产资产提供固定镜像、TLS 1.2/1.3 edge、S3 共享存储、workload identity、文件 Secret 回退、重叠证书轮换和 Registry/MongoDB 一致性恢复流程。

当前状态仍为“认证候选”。仓库的 `make test-registry-replica-integration` 已用两个固定 Distribution 进程和共享文件系统覆盖十二路并发上传、跨副本读取及逐副本停止/恢复。`make registry-acceptance ARGS='...'` 会生成不含凭据及镜像明文身份的健康/存储中断/恢复负载证据，严格绑定候选 commit、拓扑摘要、存储 Provider、至少两个 Registry 副本和三个 digest-pinned 组件镜像。正式认证还必须在客户证书/DNS、所选对象存储和多主机上重复通过三阶段汇总、隔离恢复、滚动副本、并发上传、通知重试和生产桶未修改证明；协议见[内部 OCI Registry](internal-registry.md#machine-readable-acceptance-evidence)。

Docker Engine 首发不声明一个未经验证的宽版本区间。29.6.1 是当前固定集成 Engine 和首个生产认证候选；后续补丁或大版本必须在独立兼容性 PR 中更新精确版本、执行相同矩阵并留下发布证据。客户端保留 API 协商只是连接机制，不代表所有可协商 Engine 都受支持。

Agent 安装包提供 `owndock-agentctl preflight`，生产安装和 enrollment 会在写入前重复执行。预检失败关闭地核对上表中的 OS、CPU、systemd、cgroup v2、Docker Engine 和本地 Unix Socket；回滚刻意不受预检阻断，避免主机环境漂移后失去恢复路径。

社区版发布包同时包含 `deploy/preflight-community.sh` 与可单独回归的 `deploy/check-mongodb-kernel.sh`，必须在创建 Secret 和启动 Compose 前执行；它额外验证 Docker Compose v2 和 Docker Engine 内核，明确拒绝固定 MongoDB 8.3.18 已知不兼容的 Linux 6.19 至 7.0.13。该脚本与 Agent 预检使用同一首发候选版本，但不会把一次本机通过提升为“已认证”。

## 仓库锁定基线

| 组件 | 精确基线 | 仓库来源 |
| --- | --- | --- |
| Go | 1.26.12 | `go.mod` 与所有构建/发布工作流 |
| Kratos | 2.9.2 | `go.mod` |
| MongoDB | `mongo:8.3.18-noble@sha256:ac2c450993fad94bef1f29ce542544177aa677d7d3aae2301060f08a533eb52f` | 社区 Compose、MongoDB 集成门禁 |
| MongoDB Go Driver | 2.8.0 | `go.mod` |
| Docker 集成 Engine | `docker:29.6.1-dind@sha256:66d292e5c26bd33a6f6f61cacb880de2186339a524ecba1ce098dbbaceed6515` | 双 Engine/双 Agent 门禁 |
| Managed ingress | `caddy:2.11.4-alpine@sha256:6aeddd44c3078b0f9a35206472a11420648a79c184603ef95957d0a20044cb2b` | Agent 安装包与 ingress 门禁 |
| Git CLI | 2.55.0 | Build Worker 启动检查和构建门禁 |
| BuildKit | 0.31.2 rootless | `go.mod`、Compose 与构建门禁 |
| Prometheus | `prom/prometheus:v3.13.3@sha256:6976aa8a60fec930796ce5772b8d12da7a318a5daa8d40d69c5c7819a05eeed7` | 可观测性镜像锁与原生配置门禁 |
| Loki | `grafana/loki:3.7.8@sha256:1107dd5274e0ada47e42472b7a7e71f3b2a2fe878878108f3e2f9e51528f0193` | 可观测性镜像锁与原生配置门禁 |
| Tempo | `grafana/tempo:2.10.8@sha256:f0561deb1c68ec44d6e6e7e4487f30106c4e5e768642077695b37958b105812a` | 可观测性镜像锁与原生配置门禁 |
| OpenTelemetry Collector Contrib | `otel/opentelemetry-collector-contrib:0.161.0@sha256:fd328de2552466ad78385e1b1289c3f2402b1c45f265b252aab1955b42845ac1` | 可观测性镜像锁与原生配置门禁 |

镜像必须继续使用 tag 与 OCI index digest 的组合；禁止 `latest`、仅主版本或仅次版本等浮动 tag。依赖升级不能顺带修改支持声明，必须同时更新对应 fixture、双架构门禁、升级/回滚结果和本文。

## 首发不支持

- 非 Linux、非 systemd 主机；
- Kubernetes、containerd 或其他运行时；
- Docker Desktop 作为生产 Runtime Target；
- 未认证的 Linux 发行版、CPU 或 Docker Engine 版本；
- MongoDB standalone 生产拓扑；
- 完全离线安装；
- 多控制面高可用和自动跨主机调度。

## 发布判定

正式 Tag 之前，发布负责人必须把以下证据关联到 Release：

1. Ubuntu 24.04 原生 `amd64` 与 `arm64` 的社区版完整门禁；
2. 两台独立主机上的 Agent mTLS、部署、Inventory、Terminal 和 ingress 流量切换；
3. MongoDB Replica Set 的备份、空库恢复、Primary 故障转移与证书轮换；
4. 当前版本升级、失败恢复和回滚；从第二个版本开始还必须覆盖相邻正式版本；
5. 可观测性组件的健康/中断/恢复负载、Logs SSE/导出、Alert evaluator/Webhook 和对象存储恢复证据；
6. 内置 Registry 的客户 TLS、共享存储健康/中断/恢复负载、隔离恢复、滚动副本和并发上传证据；
7. 兼容性报告中的实际内核、文件系统、Docker Engine、CPU、制品 digest 和结果。

缺少任一生产等价证据时，可以发布 pre-release，但不能把对应组合提升为“已认证”。全部外部执行结果还必须通过[生产证据封包](production-evidence.md)交叉核对候选、commit、Server 镜像 digest、阶段集合、20 份原始阶段文件、恢复证据，以及十份带精确检查项/原始材料摘要/环境摘要/时间窗口的结构化报告和审阅签收；仅有互不关联的单项成功文件、任意附件、未签收报告或没有原始材料摘要的汇总不能完成认证。候选版本在全部验收器、报告器、封包器和晋级校验器中统一按严格 SemVer 2.0.0（可带 `v` 前缀）解释，避免同一身份在不同阶段被宽松接受或歧义解析。普通稳定 SemVer 的发布工作流会在提升镜像 tag 前强制验证由独立授权身份签名的封包与复验回执，并按是否存在上一稳定版本强制 baseline/adjacent 升级 profile；带后缀的候选版本始终标记为 pre-release。具体自动门禁与人工阻断项见[社区版发布候选门禁](release-readiness.md)。
