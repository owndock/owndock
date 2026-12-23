# Go 测试与变更覆盖率门禁

OwnDock 不要求一次把全部历史代码覆盖率推到同一个数字，而是要求每次新增或修改的可执行 Go 语句至少达到 80% 覆盖率。这样门禁会持续阻止测试债务增长，同时不会用一个全仓平均值掩盖新代码的风险。

## 本地执行

先选择一个不可变的 Git commit 作为比较基线，再执行：

```bash
make test-changed-coverage COVERAGE_BASE=<完整或可解析的 commit SHA>
```

命令会执行全部 Go 单元测试、真实 HTTP/OpenAPI 契约测试、MongoDB Replica Set 集成测试，以及固定 Distribution/Cosign/Vault Transit 镜像的供应链系统测试，合并多个 atomic coverage profile，然后仅统计基线之后新增或修改行所对应的可执行语句。失败报告会按文件列出未覆盖的变更行。HTTP、Mongo 与供应链 profile 显式覆盖业务模块，因此跨 package 的真实 Handler/Repository 执行不会丢失归属。

`COVERAGE_BASE` 不能省略。不要用会随时间移动的分支名作为发布证据；Pull Request CI 会使用目标分支的 commit SHA，push CI 使用事件中的前序 commit。

## 统计边界

- 默认阈值是 80%，可用 `CHANGED_COVERAGE_THRESHOLD` 临时提高，不能在 CI 中降低；
- `_test.go`、标准 `Code generated ... DO NOT EDIT.` 文件和没有可执行语句的纯声明文件不进入分母；
- 生产 Go 文件如果没有进入任何 coverage profile，门禁直接失败，防止通过漏跑 package 绕过检查；
- 覆盖率只证明语句被执行，不能代替权限矩阵、状态机、故障补偿、竞态和端到端验收。

## 排除规则

极少数通过真实子进程、打包或平台系统测试验证的入口与 fixture，记录在 `.github/changed-coverage-exclusions.txt`。每条排除必须包含精确路径、复核日期和原因；到期后门禁自动失败。不得为了让比例通过而加入普通业务代码，也不得用目录级排除覆盖生产模块。

所有直接创建 Docker 容器的测试清理路径必须同时删除镜像声明的匿名 volume；架构门禁会拒绝缺少 `-v/--volumes` 的 CLI 清理命令，也会拒绝未设置 `ContainerRemoveOptions.RemoveVolumes=true` 的 Docker API 调用，避免 MongoDB 或 Docker-in-Docker 的数据层在重复、失败或中断测试后持续占用宿主磁盘。

CI 仍会独立执行格式、依赖校验、`go vet`、全量单元测试、MongoDB 集成测试、API 契约、构建、Agent 进程测试和 race 检测。`make test-integration` 同时运行单节点完整产品持久化回归、启用认证且只有目标数据库 `readWrite` 权限的应用身份回归、认证 + `requireTLS` 的加密/明文拒绝/错误 CA 回归，以及三成员 Replica Set 的全员就绪、Primary 停止、不同成员接管、切换后 majority 事务恢复和跨切换 Runtime Inventory current view 提交。`make test-runtime-integration` 除本机 Docker/mTLS 回归外，还启动两个固定 digest 的独立 Docker 29.6.1 Engine，验证双目标不串线、单 Host 故障、切换中断恢复与延迟旧命令拒绝；同一门禁还启动两个真实 `owndock-agent` 进程，通过各自 Unix Socket 连接隔离 Engine，验证实时 probe、控制面单 Host 拒绝、Engine 停止后的 `unreachable`、Engine 恢复后无需重启 Agent 即回到 `ready`，以及两个 Host 分别完成 `prepare → stage → activate` 后各自持有同名、不同 Deployment 身份的运行容器。部署完成后，两条真实 Agent 连接还分别执行 Runtime Inventory `prepare → chunk → release`，要求 manifest 有界、chunk 包含本 Host 的稳定容器及 Deployment Label，并拒绝跨 Host 归属；两端的 `runtime.inventory.events` 还必须只返回各自 Engine 新建容器的 Runtime ID，并用第一次返回的 Docker `occurred_at` 作为第二次 `Since`，验证 inclusive cursor 会安全重放同一 Event。Host A Event 读取期间会被切断本地 Docker 通道并返回 `inventory_unavailable`，同时 Host B 仍成功；重建 A 的同路径代理后，不重启 Agent 即可读取新事件。两个 Engine 各自产生 70 条带私密 Label 哨兵的 create Event 时，每端必须恰好返回协议上限 64 条并设置 `truncated`，所有结果与进程日志还必须不含 Actor attributes。随后以 `SIGKILL` 中断并从原状态目录重启 Host A Agent，验证更高 cutover sequence 生效、延迟旧 activate 被拒绝且 Host B 不受影响。流式控制请求在收到响应头前失效时由握手超时同步关闭请求管道和上下文，避免存活 Agent 永久卡在 `net/http` 而停止重连。架构测试还要求生产代码中的每个 Driver `WithTransaction` 显式使用统一耐久选项。定时/手动双架构安全 Job 继续重复执行供应链真实 Registry/KMS 门禁，防止只在相关源码发生变化时运行。变更覆盖率只是其中一道门禁。

告警缺数事件切换由完整 `TestMongoReplicaSetIntegration` 在发布固定版本的受支持内核上验证。开发机已经有 Replica Set 时，还可以执行 `make test-alert-transition-integration OWNDOCK_ALERT_TRANSITION_MONGODB_URI='mongodb://127.0.0.1:27017/?replicaSet=rs0'`；测试只创建带时间戳的独立数据库并在结束时删除，验证恢复旧事件、打开数值事件、两条审计和两条通知 Outbox 同时提交，并用重复 replacement ID 强制验证整个事务回滚。它不能替代固定 MongoDB 版本和受支持内核上的完整门禁。

真实可观测性 Provider 适配器可用 `make test-observability-providers` 一次验证，也可以分别执行 `make test-prometheus-integration`、`make test-loki-integration` 和 `make test-tempo-integration`。三个门禁分别启动固定 tag 与 OCI digest 的 Prometheus 3.13.3、Loki 3.7.8 和 Tempo 2.10.8。Prometheus 门禁向私有 OTLP/HTTP Receiver 写入累计 `http.server.request.duration` Histogram，再通过正式 OwnDock PromQL 生成器验证请求率、错误率、P50/P95/P99、精确可用性 SLO、固定边界延迟 SLO和跨 Project 隔离。Loki 门禁验证 OTLP Log 写入、LogQL 过滤、资源/Trace 身份还原、字段最小披露和跨 Project 隔离。Tempo 门禁验证 OTLP Trace 写入、TraceQL 搜索、详情解析、完整资源身份、属性白名单和跨 Project 搜索/详情拒绝。它们在 amd64/arm64 原生 Linux CI 和正式 Release Candidate 门禁中运行，证明 Provider 适配兼容真实后端，但不替代 Agent mTLS 采集、客户负载、故障恢复和对象存储恢复的生产验收。

双 Agent 门禁尾部还会在 Host A 的隔离 Engine 创建 canonical 容器，通过真实 Agent 打开固定 Shell，再依次注入目标退出、本地 Docker 通道中断、同名不同 ID 容器替换、终端活动期间 Agent `SIGKILL`/原状态目录重启、Shell 输出 16 MiB 但控制端停止消费，以及 Shell 停止读取时发送 8 MiB 有界 stdin。六个阶段后 Agent 都必须重新连接并返回 `runtime_ready`；进程重启和双向背压还必须结束遗留 Docker exec Shell 并清除权限受限的持久撤销记录，输入方向另要求 Agent 请求体主动断开。替换容器继续运行，Host B 的稳定部署保持不变，容器私密环境哨兵不进入任何夹具进程日志。

正式 Tag 会执行更完整的仓库内发布候选组合门禁：

```bash
make test-release-candidate
```

它在上述基础上组合社区版 Compose 启动/Bootstrap/持久化重启/候选升级/基线回滚/停写备份/空卷恢复、真实本机 Docker、Agent 进程轮换/双 Host 隔离、Terminal 专项竞态，以及共享 MongoDB 上两个真实 Server 进程经反向代理承载 WSS/SSH PTY、共同观察策略撤权和竞争同一一次性 Ticket 的门禁。社区系统门禁在原生 Ubuntu 24.04 amd64/arm64 Runner 上运行；正式 Release 从第二个版本开始还会由 `community-release-compatibility` 使用相邻两版已签名制品重跑同一旅程。它与客户等价环境的人工阻断项见[社区版发布候选门禁](../release-readiness.md)。

## 私有 Sigstore keyless 门禁

`.github/workflows/supply-chain-keyless.yml` 会启动固定版本的私有 Sigstore 栈，使用其 Fulcio、Rekor、CT Log、TSA 和 OIDC 签发真实 keyless bundle。签名完成后，测试会停止承载这些服务的 KinD 节点，再仅依赖固定 trusted root 和 Registry 调用 OwnDock 适配器验证 bundle。门禁同时要求正确 identity/issuer 通过，错误 identity、错误 issuer、跨 digest 重放和缺少透明日志根材料全部失败关闭。

`make test-private-sigstore-integration` 不会自行创建信任基础设施，它是供上述 CI 或已预置等价私有 Sigstore 环境调用的内部入口。手工运行需要显式提供 signing config、trusted root、精确 identity/issuer、短时 OIDC token 和可停止的 KinD 节点容器；不应把 token 写入命令行、文件或日志。该工作流的首次 GitHub Actions 远程结果尚未获取，因此本地通过编译和静态检查不等于这项系统门禁已经验收。

## 漏洞扫描门禁

Trivy 适配器单元测试覆盖固定 `0.74.0`、精确 digest 调用、扫描前后 DB 元数据一致、扫描期间 DB 变化失败关闭、输出上限、凭据清零和错误分类。MongoDB Replica Set 门禁覆盖 Evidence、最新 Vulnerability Observation 和 Job 完成的同事务提交，并验证持续重扫的有界游标、两个 Server 并发只产生一个活动任务、同一失败重试时间桶去重和下一时间桶恢复入队。

Registry 传输测试使用自签名 TLS Registry 和真实 HTTP CONNECT 隧道，验证未配置时忽略宿主环境代理、配置后只走显式代理、仍执行 CA/主机名校验且不发送 `Proxy-Authorization`。Syft、Trivy、Cosign 的子进程测试进一步核对只注入配置指定的大小写代理变量并清空 `NO_PROXY`；ORAS、Artifact Probe、Evidence Reader 和 Referrer Client 对含凭据或非规范代理地址失败关闭。

`make test-isolated-egress` 会构建完整 Linux `owndock-egress-gateway`，分别在真实 Docker `internal` Evidence 与 Vulnerability DB Boundary 中运行网关、workload fixture 和目标服务。门禁验证各 scope 的精确目标允许、跨 authority 302 只有在重定向目标也显式进入 allowlist 时成功、未授权 authority 拒绝、清空代理后的 raw TCP/metadata 绕过不可达、网关中断失败关闭、按原内部地址恢复后相邻请求成功，以及网关日志不反射请求秘密。Build、Evidence 与 Vulnerability DB 使用同一不可变网关镜像，但以独立 scope、配置、实例和网络运行。

真实 Distribution/Syft 门禁还会上传一个带实际压缩 layer blob 的超限 OCI 镜像，在较小但同语义的测试阈值下验证 OwnDock 先读取不可变 manifest 并在 Syft 子进程启动前失败关闭。配套生成器和 Worker 测试继续验证 Registry Credential 清零与稳定的 `resource_limit` 分类。纯解析测试覆盖单 manifest、多平台 index、畸形 digest/size、递归 index 和数量上限；这项门禁验证产品代码，不依赖 Syft 对 Registry source 的上游大小参数实现。

`make test-vulnerability-integration` 会从固定 digest 的 Trivy 多架构镜像提取扫描器，通过正式 Snapshot Manager 下载真实 DB 并原子发布 `current`，再启动固定版本的私有 Distribution Registry。门禁验证精确镜像 digest 扫描、报告主题绑定、OCI Referrer 发布和完整内容回读；同一测试还在非 root、只读根、无 capabilities、PID/CPU/内存/tmpfs 上限下使用只读 DB 完成离线扫描，并用 16 MiB+1 的真实子进程输出验证硬截断和凭据清零。

Updater 镜像另已在相同的非 root、只读根、无 capabilities 和有限资源约束下下载并发布真实 DB。Updater 不继承宿主代理、`NO_PROXY` 或通用证书环境变量，只把经过规范校验的 `-https-proxy` 同时注入大小写代理变量并清空 bypass list。私有 DB Registry CA 门禁验证专用配置输入、纯 X.509/普通文件/大小约束、原始路径隔离、私有快照传递和退出清理；真实固定 Trivy 还会连接自签名 TLS OCI DB 源，证明未显式配置 CA 时失败、显式配置时下载并发布快照。生产 Compose 通过独立 Vulnerability DB Boundary 和网关 scope 阻断 raw TCP。真实 DB 下载量较大，因此不进入普通 `make check`，而由定时/手动的双架构 `test-build-security` 执行。首次 GitHub Actions 双架构结果尚未获取；客户防火墙/DNS、重定向和文件系统矩阵仍待补齐，因此不能据此宣称漏洞治理已全部生产就绪。
