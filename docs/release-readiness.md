# 社区版发布候选门禁

发布门禁使用的客户环境、固定组件版本及“已锁定/已验证/已认证”边界见[支持与认证矩阵](support-matrix.md)。版本被仓库锁定不等于已经获得客户生产支持声明。

OwnDock 的正式 Tag 不能只证明代码能够编译。发布候选必须同时通过仓库内可重复门禁，并保留需要客户等价环境验证的外部门禁。两类证据不能互相替代。

## 仓库内自动门禁

在准备 Tag 的干净 commit 上执行：

```bash
make test-release-candidate
```

该命令固定执行：

- 格式、依赖完整性、`go vet`、全量单元测试、OpenAPI 严格校验、全部进程构建和固定版本 Govulncheck 可达漏洞扫描；
- 全仓竞态测试；
- MongoDB 8.3.18/FCV 8.3 单节点 Replica Set 的完整产品持久化集成、最小权限应用身份认证、`requireTLS` 加密与明文/错误 CA 拒绝，以及三成员 Replica Set 在已打开 Runtime Inventory observation 时停止 Primary、重新选举、恢复 majority 事务并原子发布 current view；
- 社区版 Compose 首次启动、最小权限数据库身份、Bootstrap、Server 重启、候选升级、基线回滚、停写备份和空卷恢复；
- 真实本机 Docker Engine 的 direct 与 Agent 执行回归、Agent-native 日志的跨 Host 过滤/脱敏/确认游标，以及两个固定 digest 的独立 Docker Engine 上的选址隔离、单 Host 故障、切换中断恢复和延迟旧命令拒绝；
- 两个固定 Distribution 进程共享存储的十二路并发上传、跨副本读取、逐副本停止/恢复与恢复后数据可见性；
- 使用镜像锁中的固定 digest 和真实组件二进制验证 Prometheus/Loki/Tempo/Collector 配置，以及 Registry 的开发/生产 Caddy 配置和 Distribution 本地存储配置；
- Agent 包格式、Release manifest、真实进程控制流、证书轮换恢复和双 Host 身份隔离；
- Terminal、Agent protocol、Gateway 与观测链路的专项竞态门禁。

2026-10-03 的仓库内完整执行通过了以上全部阶段。该次执行同时验证了双 Agent 终端输入/输出背压的失败关闭和恢复路径；conformance 服务会对每个 Host 的活动请求做单飞保护，只有原请求的结果已经原子记入夹具状态后才允许该 Host 进入已完成状态，避免预期中的 Agent 立即重连抢先结束一次性验收服务。首次接入、控制连接、证书轮换和双 Host 真实进程夹具的 CA、私钥、Server/Client bundle、ready endpoint、规范化请求和结果现在统一通过固定描述符双读以及目录句柄绑定的独占写入，拒绝输入/父目录/输出路径替换并在落盘前同步文件和目录；秘密与结果使用 `0600`，公开证书使用精确 `0644`，架构门禁禁止两类夹具退回普通路径读写。Agent 包和将被签名的 Release 清单同样稳定读取输入：archive 摘要随压缩输出计算，最终制品在进入清单前通过固定描述符双流式散列与 inode/路径/元数据复核，原子替换后同步真实输出目录。迁移后的控制重连、响应丢失轮换恢复、双 Host、打包和 Release 清单门禁均再次通过。这个结果属于可重复的仓库内证据，不能替代下文列出的客户等价环境证据。

正式 Tag 的 GitHub Release 工作流会重新执行同一个命令，不能只依赖分支上曾经通过的结果。门禁失败时不构建、不签名也不发布制品。门禁成功后，工作流并行构建并发布五个 `linux/amd64`、`linux/arm64` 镜像，镜像只使用精确 SemVer tag，不发布浮动 `latest`：

- `ghcr.io/owndock/owndock`；
- `ghcr.io/owndock/owndock-build-worker`；
- `ghcr.io/owndock/owndock-egress-gateway`；
- `ghcr.io/owndock/owndock-evidence-worker`；
- `ghcr.io/owndock/owndock-vulnerability-db-updater`。

工作流为每个 manifest digest 生成 SBOM、Provenance 和 Sigstore keyless 签名，并由专用生成器从精确五个任务文件构建签名的 `CONTAINER_IMAGES.txt`。生成器固定仓库集合，拒绝额外/缺失文件、符号链接、错误仓库、浮动引用、非 SHA-256 digest、路径替换和已有输出。全部镜像构建成功后才提升精确 SemVer tag；重跑只接受 tag 已指向相同 digest 的情况，任何不同 digest 都拒绝覆盖。部署配置应使用清单中的 `image@sha256:digest`，不能仅依赖 tag。

发布工作流在耗时构建前先按 SemVer 优先级检查版本单调递增，拒绝低于或等于任何已发布版本的 Tag。它不会依赖 GitHub Release 的显示顺序，而是在最多 1,000 条有界记录中选择严格小于当前版本的最大 SemVer 作为上一版。首个版本只建立基线；从第二个版本开始，它会下载并离线验证上一版安装包、容器清单与 Sigstore 身份，恢复当前候选构建产生且已经签名的 Server digest，再以两个精确镜像执行：

Tag、Agent 包、Agent Release 清单、社区包、社区 checksum 和生产证据使用同一个严格 SemVer 2.0.0 实现，客户侧 Agent/社区验证器与 Agent 安装管理器执行等价检查。Tag 必须是 `v` 前缀形式，制品文件名与清单使用无前缀形式，规范化 Tag 最长 65 字节；空标识符、核心或数字预发布段前导零不会进入构建、签名、安装或客户验签阶段。

- 上一版启动、Bootstrap 和持久化重启；
- 升级到当前版并验证版本、登录与数据保持；
- 回滚到上一版并再次验证版本、登录与数据保持；
- 停写备份、创建新空卷、恢复、恢复后登录和全程秘密日志扫描。

上述发布前门禁和发布后社区矩阵都在原生 Ubuntu 24.04 amd64/arm64 Runner 上执行，并精确校验 systemd、cgroup v2 与 Docker Engine 29.6.1。任一架构失败时不会创建 GitHub Release。社区归档由专用工具从固定 Git `HEAD` 文件集生成，拒绝符号链接、异常 tar 条目、路径逃逸、重复或缺失输入及已有输出，并以目录绑定、不可覆盖、文件与目录同步的 `0644` 结果落盘。两条发布前结果分别写入 `COMMUNITY_COMPATIBILITY_amd64.txt` 和 `COMMUNITY_COMPATIBILITY_arm64.txt`，记录 OS、内核、CPU、Docker Engine/API/存储驱动、工作区文件系统和制品 digest，并与安装包、容器清单、`generate-community-package`、`generate-container-manifest`、`generate-production-report`、`generate-production-attachment-manifest`、`generate-production-evidence`、`generate-release-checksums`、`verify-production-evidence` 和 `verify-community-release` 一起进入已签名的 `COMMUNITY_SHA256SUMS`；首个版本明确记录为 `baseline`，后续版本只有完整旅程通过才记录 `passed`。该十二项精确清单由签名工具通过固定描述符双流式 SHA-256 生成，拒绝路径替换、符号链接、缺项、已有输出和非规范目录；生成器自身也在清单内。验证器在客户先完成脚本自身的签名校验和验证后，失败关闭地检查精确文件集、两个 bundle、五个固定仓库的 digest 引用，以及两份报告的精确字段集与支持矩阵；未知、重复、缺失或越界字段全部拒绝。发布前与发布后兼容性工作流也先用 Release 工作流签名和严格 checksum 自举该版本的验证器，再执行同一个验证器，避免 CI 使用弱于客户的旁路解析。发布成功后，发布工作流还会显式 dispatch `community-release-compatibility` 和 Agent 兼容矩阵，使用两版已发布制品留下可手动重跑的发布后证据；不能依赖 `GITHUB_TOKEN` 创建的 Release 事件再次触发工作流。兼容矩阵不接受未发布 Tag、可变镜像 tag 或未签名的 Server digest。

带后缀的 SemVer 始终作为 GitHub pre-release 发布。普通稳定 SemVer 还必须从受保护的 Release Environment 取得已经由精确 OIDC 身份分别签名的生产证据封包和复验回执；工作流在提升镜像版本 tag 之前核对签名、候选版本、commit、最终 Server manifest digest、完整阶段/报告集合及回执中的封包摘要。工作流根据已发布的稳定版本自动要求 `release_upgrade_rollback` 使用 `baseline`（首个稳定版）或 `adjacent`（后续稳定版）profile，不能让后续版本重复提交首版基线。配置项和资产命名见[生产证据封包](production-evidence.md#正式版本签名与发布门)。这使“缺证据只能 pre-release”成为自动发布不变量，而不是人工约定。

```mermaid
sequenceDiagram
    autonumber
    actor M as Maintainer
    participant G as Protected Git Tag
    participant CI as Release Workflow
    participant T as Release Candidate Gate
    participant S as Sigstore
    participant R as GitHub Release

    M->>G: 创建签名 SemVer Tag
    G->>CI: 触发不可取消的发布作业
    CI->>CI: 校验 Tag、commit 和干净 checkout
    CI->>T: make test-release-candidate
    T->>T: check + race + Mongo Replica Set
    T->>T: Community lifecycle + Docker + Agent + Terminal 门禁
    alt 任一门禁失败
        T-->>CI: non-zero exit
        CI-->>M: 发布停止，无制品
    else 仓库内门禁全部通过
        T-->>CI: success
        CI->>CI: 构建 amd64/arm64 Agent 包和五个多架构镜像
        CI->>S: 使用工作流 OIDC 签名 Agent 清单和镜像 digest
        S-->>CI: Agent bundle、镜像签名和容器清单 bundle
        alt 普通稳定 SemVer
            CI->>CI: 下载并离线验签生产封包与复验回执
            CI->>CI: 绑定版本、commit、Server digest 和封包 SHA-256
        else 带后缀 SemVer
            CI->>CI: 强制标记为 pre-release
        end
        CI->>R: 一次性创建不可变 Release
        R-->>M: 已签名制品和校验材料
    end
```

## 外部发布阻断项

`make test-release-candidate` 不会伪装以下真实环境结果：

- 两台独立客户等价 Linux 主机上的 Agent 安装、部署、断线、升级与回滚；
- 远程 mTLS Docker Engine 的网络分区、延迟旧命令和入口流量验证；
- managed ingress 的 DNS/ACME/80/443、真实 Host/SNI 流量切换、回滚、长连接排空和 Agent/Gateway 升级验证；
- Chrome/Firefox/Safari 的登录、权限即时撤销、Terminal WSS、IME、resize、慢消费者与断网 E2E；
- 客户选择的 Registry、私有 CA、代理、KMS 和隔离网络兼容矩阵；
- 客户等价存储上的 MongoDB Primary 切换、加密备份异地取回和版本升级演练；
- Prometheus/Loki/Tempo/Collector 镜像已经由仓库锁定并通过各组件原生配置校验；Collector 的 Engine Socket 与宿主日志目录权限已由过滤代理和 Agent-native tailer 移除，真实 Docker 门禁覆盖基本 Host 隔离、脱敏与游标；Loki/Tempo 的新建环境生产 S3 Overlay、TLS/SSE-S3、Secret 文件凭据回退和隔离恢复流程已经交付，见[可观测性对象存储](observability-object-storage.md)；Webhook 已要求审计的 Endpoint 所有权 challenge 并在 Secret 实际值变化后失败关闭；`make logs-acceptance` 已把 Logs 并发 SSE、慢读、20 秒轮换、游标恢复/篡改、overflow、在线撤权和导出边界/完整性/TTL/审计固化为四阶段证据，`make alert-webhook-fixture` 会在客户公网 TLS 入口核验 challenge、HMAC、成功、指数退避、八次死信和 binding 变更后的零请求静默窗且不保存正文，`make alerts-acceptance` 会把接收端与打开、Provider 中断不误恢复、恢复、重试、死信和绑定变更六阶段控制面证据交叉匹配。真实 Mongo Replica Set 门禁已证明 Logs Export 与 Alert Notifier 的租约接管、旧 owner fence、尝试次数保持和 Export 内容/Job 原子提交，并以独立 OS 进程验证 Export、Notifier 与 Alert Evaluator 的活动租约排他及 `SIGKILL` 后接管；仍需客户等价容量、Agent/Engine 断线与磁盘/出口背压、客户部署拓扑故障注入以及对象存储真实恢复执行结果；协议见[可观测性生产验收](observability-acceptance.md)，发布评审必须让通用、Logs、Webhook 和 Alerts 汇总绑定同一候选版本、commit、拓扑和六个不可变组件镜像；
- 内置 OCI Registry 已提供生产 TLS edge、共享 S3 Overlay、非破坏签名轮换和一致性恢复手册；仓库门禁已覆盖同机共享文件系统上的双进程并发上传与滚动停止/恢复，发布评审仍必须使用 `make registry-acceptance` 在至少双副本客户 S3/多主机拓扑生成健康/存储中断/恢复汇总和隔离恢复证据，并附并发上传、滚动副本及通知重试记录，见[内部 OCI Registry](internal-registry.md#machine-readable-acceptance-evidence)；
- 首个受保护 Tag 的公开下载、在线/离线验签和联网 Registry 安装验证；完全隔离安装不在当前社区支持范围。

这些结果应绑定精确 Tag、commit、Server image、脱敏环境摘要和 UTC 时间，并在发布评审中逐项确认。执行完成后，使用[生产证据封包](production-evidence.md)中的 `make production-evidence` 失败关闭地核对可观测性、Logs、Webhook、Alerts、对象存储恢复、Registry 三阶段/隔离恢复、20 份原始阶段文件以及十类经评审结构化报告。报告集合同时覆盖原生双架构发布、双主机 Agent/Inventory/Terminal/Ingress、控制面备份故障转移、升级回滚、Build 客户环境兼容、日志采集、可观测性 Provider、告警副本和 Registry 多主机/恢复；每个精确检查项必须引用原始材料摘要，每份报告还必须绑定审阅者稳定身份摘要、UTC 审阅时间和审批记录摘要。共享证据边界拒绝空文件、符号链接及组/全局可写输入，Secret 仅接受 `0400`/`0600`，并在固定描述符双次读取前后核对身份、大小、权限和修改时间。工具生成同候选的不可覆盖总签收文件；归档或签名前再以 `-verify-bundle` 生成绑定封包自身 SHA-256 的独立复验回执。稳定发布工作流会强制验签并复核这两个文件；缺少结果时只能发布 pre-release，不能标记为 production-ready。

## 与重型安全门禁的关系

`make test-build-security`、私有 Sigstore、真实漏洞数据库和双架构供应链任务包含大镜像、外部下载或专用基础设施，不重复塞入每次 Tag 作业。正式稳定版必须引用这些任务在同一候选 commit 上的成功结果；找不到匹配 commit 的结果时，应重新手动触发而不是沿用旧版本证据。

## 容器镜像验签

从 Release 的 `CONTAINER_IMAGES.txt` 选择精确引用前，先按 [Agent 正式发布与制品验签](security/release-security.md)相同的工作流身份验证 `CONTAINER_IMAGES.sigstore.json`。然后对每个镜像 digest 验证 Registry 中的签名：

```bash
cosign verify \
  ghcr.io/owndock/owndock@sha256:<digest> \
  --certificate-identity \
  https://github.com/owndock/owndock/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Tag、清单和镜像三者任一 digest 不一致都必须停止安装。
