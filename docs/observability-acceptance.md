# 可观测性生产验收证据

OwnDock 已实现受权限约束且有界的 Monitoring、Logs、Traces 和 Alerts API。生产支持还必须证明所选 Prometheus、Loki、Tempo、对象存储、网络和告警通知目标在客户等价容量与故障条件下满足要求。仓库内单元测试或社区单机 Compose 不能替代这份证据。

## 标准化 API 压测工具

`internal/tools/observabilityacceptance` 是一次性验收工具，不是常驻服务。它并发调用以下 Project-scoped 读路径：

- `GET /api/v1/monitoring/query`；
- `GET /api/v1/logs`；
- `GET /api/v1/traces`；
- `GET /api/v1/alerts`。

工具禁止远程明文 HTTP、环境代理、重定向、无限响应和命令行明文 Token。Bearer Token 只能来自权限不宽于 `0600` 的普通非符号链接文件；输出使用证据 schema `1.1.0`，不包含 Token、响应正文、日志内容或底层错误，只记录请求数、失败类型、Provider 状态与 P50/P95/P99/最大延迟。

每次三阶段验收还必须准备同一份非敏感 `metadata.json`。工具会严格校验并把其规范化 SHA-256 与完整内容嵌入每份证据；元数据必须绑定 Run ID、候选 SemVer 2.0.0（可带一个 `v` 前缀）、40/64 位 Git commit、拓扑文档摘要，以及 `server`、`agent`、`collector`、`prometheus`、`loki`、`tempo` 六个不可变 `image@sha256` 引用。Logs、Webhook、Alerts 和 Registry 验收器使用同一版本校验，空预发布段、数字预发布段前导零、超长版本、未知字段、浮动 Tag、缺失组件和符号链接均失败关闭。

```json
{
  "schema_version": "1.0.0",
  "run_id": "v0.1.0-customer-a-20261002",
  "candidate_version": "v0.1.0",
  "candidate_commit": "0123456789abcdef0123456789abcdef01234567",
  "topology_id": "customer-a-observability-v1",
  "topology_sha256": "sha256:<64 lowercase hex of the reviewed topology document>",
  "component_images": {
    "server": "ghcr.io/owndock/owndock@sha256:<64 lowercase hex>",
    "agent": "ghcr.io/owndock/owndock-agent@sha256:<64 lowercase hex>",
    "collector": "otel/opentelemetry-collector-contrib@sha256:<64 lowercase hex>",
    "prometheus": "prom/prometheus@sha256:<64 lowercase hex>",
    "loki": "grafana/loki@sha256:<64 lowercase hex>",
    "tempo": "grafana/tempo@sha256:<64 lowercase hex>"
  }
}
```

```bash
install -m 0600 /dev/null /secure/path/owndock-acceptance.token
# 将一次性验收账号的 bearer token 写入上述文件，不要提交到仓库。

make observability-acceptance ARGS='\
  -base-url https://owndock.customer.example \
  -token-file /secure/path/owndock-acceptance.token \
  -metadata-file /secure/evidence/metadata.json \
  -project-id <project-id> \
  -phase healthy \
  -duration 10m \
  -concurrency 32 \
  -minimum-samples 100 \
  -maximum-p95 2s \
  -maximum-error-rate 0.01 \
  -output /secure/evidence/observability-healthy.json'
```

五套生产验收器（通用可观测性、Logs、Webhook 接收端、Alerts、Registry）的 `-output` 都是必填项，不能把正式证据输出到终端。它们在监听端口、发起 API 请求、交换凭据或生成验收负载前检查目标是规范化的新路径且父目录是已存在的非符号链接目录；正式创建绑定到已验证的目录句柄，结束时再次确认父目录路径和输出路径仍指向原 inode。最终写入使用独占创建、mode `0600`、文件与目录 `fsync`，并在写入、持久化或目录替换失败时通过原目录句柄清理本次创建的残缺文件，避免并发覆盖或把半成品当作不可变证据。退出码 `0` 表示所有端点达到对应要求；`1` 表示验收失败；`2` 表示配置或证据写入错误。

每个执行阶段开始前，先在完全相同的命令后追加 `-preflight`。预检会读取并严格验证 Origin、负载边界、私有 Token、候选元数据、Logs/Alerts 阶段计划、关联 Webhook 证据、Webhook TLS 证书/私钥和输出目标，但不会监听端口、发起网络请求、签发 Registry 凭据、生成负载或创建证据文件。成功时只输出 `preflight passed`；随后去掉 `-preflight` 执行正式阶段，仍使用同一尚不存在的 `-output` 路径。`-preflight` 只用于执行模式，不能和 `-verify-evidence` 同时使用。

所有本地输入通过固定文件句柄进行有界双读，并在读取结束后复核路径仍指向同一 inode、大小、修改时间和权限。读取期间替换路径、放宽私有文件权限、改变大小或观察到不一致内容都会失败关闭。Webhook TLS 证书与私钥从这批已复核字节直接配对解析，不会在校验后再次按路径打开。

## 必须执行的三个阶段

所有阶段必须使用相同候选版本、Project、负载参数和客户等价拓扑。

1. `healthy`：持续注入受管入口指标、OTLP 日志与 Trace，并执行工具。Monitoring、Logs、Traces 必须返回 `available` 或 `no_data`，Alerts 必须保持可读。
2. `outage`：按批准的故障注入流程同时隔离 Prometheus、Loki 和 Tempo 的 Server 访问路径，再以 `-phase outage` 执行。三个 Provider API 必须在请求 deadline 内返回 HTTP 200 与 `status=unavailable`，不能泄漏 Provider 错误；Alerts 历史仍须可读，告警 evaluator 不得把未知遥测误判为恢复。
3. `recovery`：恢复 Provider 后等待各自 readiness 和数据面收敛，再以 `-phase recovery` 执行。状态和延迟必须重新达到健康阈值，且无须重启 OwnDock Server。

每个阶段都要保存：工具 JSON、精确 Tag/commit、Server/Agent/Collector/Provider 镜像 digest、拓扑和资源限制、起止时间、负载生成器配置、故障注入操作、Provider 自身健康指标，以及脱敏后的异常说明。

三个阶段结束后必须让工具交叉验证同一元数据摘要、API Origin、Project 和负载阈值，并生成不可覆盖的汇总证据：

```bash
make observability-acceptance ARGS='\
  -verify-evidence /secure/evidence/observability-healthy.json,/secure/evidence/observability-outage.json,/secure/evidence/observability-recovery.json \
  -output /secure/evidence/observability-three-phase.json'
```

校验器要求恰好包含 `healthy`、`outage`、`recovery`，逐文件重算元数据摘要和文件摘要，拒绝重复阶段、未知 Endpoint、篡改的总通过状态，以及元数据或负载参数不一致。汇总退出码 `0` 才表示三份 API 压测证据形成同一验收批次；它仍不替代下述 SSE、通知与对象存储恢复材料。

## Agent-native 容器日志采集

API 三阶段证据之外，每种受支持的客户主机规格都必须单独执行 Agent 日志数据面验收：

- 在正常目标容器之外创建同 Organization/不同 Managed Host、同 Host/缺少任一 Runtime 身份 Label，以及完全非受管的对照容器；只有十项身份完整且同时匹配当前 enrollment 的运行中容器可以产生 Loki 样本和本地确认游标；
- 按计划最大容器数与每容器峰值日志率持续注入 stdout/stderr、TTY、多行、无效 UTF-8、64 KiB 边界、超长单行和秘密哨兵，记录 Agent CPU、RSS、文件描述符、Docker 连接数、出口带宽与丢弃/重复计数；超过 256 个候选容器必须显式出现截断告警，不能无界启动 goroutine 或缓冲；
- 分别切断并恢复 Docker Socket、Server Agent mTLS listener 和到 Loki 的 Server 出口；出口不可用时有界队列必须向 Docker 读取施加背压，恢复后按 inclusive cursor 允许重复但不能跳过已确认游标之后的可用样本；
- 在持续写日志时轮换 Agent 证书，证明新 TLS 握手重新读取 identity bundle，旧连接不会把日志发送到错误 Host 或绕过吊销边界；
- 对 `log-cursors-v1.json` 注入磁盘耗尽、只读文件系统、权限放宽、符号链接与损坏 JSON。Agent 必须失败关闭而不是假装确认；修复状态目录并重启后，从最后一个已持久确认的时间戳重放；
- 让 Agent 离线超过 `initial_backfill` 后恢复，证明历史读取被配置窗口约束，且 Loki 不会因超过保留期的旧时间戳拒绝并永久阻塞该容器的新日志；
- 保存 `docker inspect`/Compose 的脱敏证明：Collector 只能挂载 `/run/owndock-agent/telemetry-docker.sock`，不能出现 `/var/run/docker.sock` 或 `/var/lib/docker/containers`。

仓内 `make test-runtime-integration` 已覆盖真实 Docker multiplexed API、基本跨 Host 排除、主机侧脱敏和成功后游标；上述容量、断线、磁盘、轮换和持续背压仍必须在客户等价主机执行并归档。

## Agent 应用 Trace 身份

受管部署的应用 Trace 必须同时验证 Agent 机器身份和控制平面签发的部署身份。每种客户主机规格至少执行以下对照：

- 从正常部署发送带原始受管资源属性和内部证明的 OTLP/HTTP batch，确认可经 OwnDock API 查询；
- 在不改变证明时分别替换 Project、Application、Environment、Release、Deployment、Runtime Target、Managed Host 或 Organization，所有 batch 都必须在进入 Tempo 前被拒绝；
- 删除或篡改证明必须失败关闭，不能以 Agent 证书本身代替部署归属；
- 验证转发后的 Tempo 资源和 OwnDock Trace API 均不包含 `owndock.telemetry.proof`，Server/Agent/Collector 日志也不能出现证明值；
- 新 Server 配旧 Agent 时部署必须继续完成，但应用 Trace 因旧 Agent 不执行证明转换而失败关闭；升级 Agent 后无需重建控制面资源即可由下一次部署恢复 Trace。

仓内单元门禁已经覆盖证明对完整部署身份的 HMAC 绑定、缺失/篡改拒绝、当前 succeeded Deployment 与 Agent Runtime Target 复核、转发前删除以及 v1 wire 文档不新增字段。客户验收仍要把上述对照和持续负载、证书轮换、Provider 中断/恢复放在同一候选与三阶段证据时间窗内。

## Logs 实时流与导出

`internal/tools/logsacceptance` 把浏览器不可见的日志数据面行为变成四份不可覆盖的机器可读证据。工具只通过 OwnDock 授权 API 工作，禁用环境代理和重定向，限制 SSE block、JSON、gzip 与解压记录大小；Token 和包含查询标记的计划只能来自权限不宽于 `0600` 的普通非符号链接文件。它会在内存中解析已脱敏的日志事件以校验结构、Project、条数、压缩长度和摘要，但证据只保存计数、失败类别、时延、API 给出的内容摘要以及对 Event ID 做域分离后的集合摘要，不保存 Token、游标、Event ID、查询标记、日志正文或导出文件。

先准备计划。每个阶段可以使用不同计划，但必须使用同一候选元数据、API Origin 和 Project。`from/to` 最多七天；用于 `steady` 的 `expected_export_records` 应当由受控注入器精确产生，正式边界验收设为 `10000`。`overflow` 计划把 `expected_overflow` 设为 `true` 并在最近十秒注入超过 200 条匹配事件。`export_limit` 计划把 `expected_export_failure` 设为 `export_limit_exceeded`，并准备超过 10,000 条或 16 MiB 的匹配窗口。计划中的 `q` 只能是非秘密验收标记。

```json
{
  "schema_version": "1.0.0",
  "plan_id": "logs-steady-customer-a-20261003",
  "from": "2026-10-03T00:00:00Z",
  "to": "2026-10-03T01:00:00Z",
  "q": "non-secret-logs-acceptance-canary",
  "minimum_stream_events": 1,
  "expected_export_records": 10000
}
```

正常阶段会打开至少两个 SSE 客户端，其中一个暂停读取 12 秒；每个客户端都必须观察到匹配日志、heartbeat 和 20 秒 `reconnect/reauthenticate`。工具随后用服务端返回的签名游标恢复一次，并证明篡改游标返回 `400`。同一阶段创建异步导出，轮询到 `ready`，校验精确记录数、24 小时 TTL、响应安全头、压缩长度、SHA-256、gzip/NDJSON 结构、Project 隔离和 `log_export.download` 审计：

```bash
make logs-acceptance ARGS='\
  -base-url https://owndock.customer.example \
  -token-file /secure/path/owndock-acceptance.token \
  -metadata-file /secure/evidence/metadata.json \
  -plan-file /secure/evidence/logs-steady-plan.json \
  -project-id <project-id> \
  -phase steady \
  -concurrency 16 \
  -output /secure/evidence/logs-steady.json'
```

用同一命令分别执行 `-phase overflow` 和 `-phase export_limit`。在线撤权阶段需要另一个终端在工具确认所有连接建立后移除验收用户的 Project 访问，再原子创建最初不存在的本地 signal 文件。每条已建立的流必须在 signal 后八秒内收到 `forbidden` 或 `unauthenticated` error event；提前存在、符号链接或非普通 signal 会失败关闭：

```bash
make logs-acceptance ARGS='\
  -base-url https://owndock.customer.example \
  -token-file /secure/path/revocable-user.token \
  -metadata-file /secure/evidence/metadata.json \
  -plan-file /secure/evidence/logs-revocation-plan.json \
  -project-id <project-id> \
  -phase revocation \
  -concurrency 16 \
  -revocation-signal-file /secure/evidence/logs-access-revoked.signal \
  -output /secure/evidence/logs-revocation.json'
```

四个阶段完成后交叉验证候选元数据摘要、Origin、Project、阶段内部状态和各证据文件摘要：

```bash
make logs-acceptance ARGS='\
  -verify-evidence /secure/evidence/logs-steady.json,/secure/evidence/logs-overflow.json,/secure/evidence/logs-revocation.json,/secure/evidence/logs-export-limit.json \
  -output /secure/evidence/logs-summary.json'
```

这四阶段自动覆盖：

- 多个并发 SSE 客户端、慢消费者、客户端断连和 20 秒会话轮换；
- Project 权限在流运行中撤销后强制重新认证；
- 有效签名游标恢复不重放越界数据，篡改游标失败关闭；
- 超过浏览器/Server 上限时返回明确 overflow，而不是无界缓冲；
- 10,000 条或 16 MiB 导出边界、24 小时 TTL、SHA-256/长度校验和下载审计。

仓库的真实 Mongo Replica Set 门禁会让一个独立 OS 进程取得 `running` Export 租约后被 `SIGKILL`，再由第二个进程按租约过期时钟接管，检查尝试次数不增加且内容分块与 Job 状态原子提交。客户部署仍要随四阶段汇总附加实际副本故障注入、24 小时后 Mongo TTL 物理清理，以及浏览器在真实代理后的主动断连记录；工具不会获得数据库权限，也不会为了制造证据直接修改生产 Job 或 TTL 状态。

## Alerts evaluator 与通知

至少准备一条会打开和恢复的规则，以及一个只接收验收流量的签名 Webhook 目标。新建渠道必须保持禁用；使用当前 version 完成所有权验证后，确认审计记录和验证状态，再启用渠道。随后记录从指标时间戳到 incident、Outbox 和接收端的端到端延迟。

`internal/tools/alertwebhookfixture` 是可部署到客户等价公网 TLS 入口的一次性接收器。它只接受 `POST /owndock-alerts`，要求有效的 `X-OwnDock-Signature`，严格解析最大 32 KiB 的 verification/notification JSON，并精确回显 OwnDock 生成的 256-bit challenge。接收器不会保存请求正文、challenge、Secret、Incident/Rule/Project/Channel/Delivery 原始 ID、Rule 名称或来源地址；证据只包含候选元数据、TLS 证书文件摘要、事件类型、域分离 Delivery 身份摘要、响应码、尝试时间和间隔。TLS 最低 1.2，Server 禁用环境代理和重定向并在每次发送前重新解析公共 DNS；因此验收域名必须由受信 CA 签发并解析到非私网地址，不能用 loopback 绕过 SSRF 边界。

将同一份至少 32 字节 HMAC Secret 以 `0600` 写入接收器文件，并通过 OwnDock `secret://<alias>` 对应的 `OWNDOCK_ALERT_<ALIAS>_SIGNING_SECRET` 提供给 Server。Endpoint Secret 的值应为 `https://alerts-acceptance.customer.example/owndock-alerts`。正常生命周期模式严格要求一次 challenge、一个 `opened` 和一个 `recovered`，且两个通知都只投递一次并返回 `204`：

```bash
make alert-webhook-fixture ARGS='\
  -listen :8443 \
  -tls-cert-file /secure/tls/fullchain.pem \
  -tls-key-file /secure/tls/private-key.pem \
  -signing-secret-file /secure/alerts/signing-secret \
  -metadata-file /secure/evidence/metadata.json \
  -mode success \
  -stop-after-requests 3 \
  -output /secure/evidence/alert-webhook-success.json'
```

重试模式对同一 Delivery 前 `N` 次返回 `503`，之后返回 `204`；证据要求请求正文摘要保持一致，并验证 OwnDock 的 1、2、4、8、16、32、60 分钟退避窗口（每次允许最多 30 秒执行调度余量）：

```bash
make alert-webhook-fixture ARGS='\
  -listen :8443 \
  -tls-cert-file /secure/tls/fullchain.pem \
  -tls-key-file /secure/tls/private-key.pem \
  -signing-secret-file /secure/alerts/signing-secret \
  -metadata-file /secure/evidence/metadata.json \
  -mode retry \
  -fail-first 3 \
  -stop-after-requests 5 \
  -output /secure/evidence/alert-webhook-retry.json'
```

`dead` 模式始终返回 `503`，固定要求 challenge 加同一 Delivery 的八次投递（`-stop-after-requests 9`）。完成 Endpoint/HMAC binding 变更后，启动 `quiet` 模式覆盖至少 30 秒的观察窗；它记录进入监听器的所有 HTTP 请求（包括错误路径和无效签名），只有总请求数严格为零才通过：

```bash
make alert-webhook-fixture ARGS='\
  -listen :8443 \
  -tls-cert-file /secure/tls/fullchain.pem \
  -tls-key-file /secure/tls/private-key.pem \
  -signing-secret-file /secure/alerts/signing-secret \
  -metadata-file /secure/evidence/metadata.json \
  -mode quiet \
  -stop-after-requests 0 \
  -observation-duration 2m \
  -output /secure/evidence/alert-webhook-quiet.json'
```

四种模式都必须使用相同候选元数据和 TLS 证书，完成后生成不可覆盖的交叉校验汇总。Webhook evidence schema 当前为 `1.1.0`：

```bash
make alert-webhook-fixture ARGS='\
  -verify-evidence /secure/evidence/alert-webhook-success.json,/secure/evidence/alert-webhook-retry.json,/secure/evidence/alert-webhook-dead.json,/secure/evidence/alert-webhook-quiet.json \
  -output /secure/evidence/alert-webhook-summary.json'
```

`internal/tools/alertsacceptance` 从 OwnDock 授权 API 读取 Rule、Channel、Incident 和 Delivery，把接收端证据与控制面状态绑定成六阶段不可覆盖证据。它不触发规则、不修改 Incident，也不直接访问 MongoDB；Token 与计划必须是 `0600` 普通文件，HTTP 只允许 loopback，其他地址必须使用 HTTPS。每个阶段准备一份计划；Rule、Channel、Incident 和 Delivery 原始 ID 只出现在计划或授权响应中，输出仅保留域分离摘要（用于候选归属的 Project ID 按通用验收约定保留）：

```json
{
  "schema_version": "1.0.0",
  "plan_id": "alert-opened-v0.1.0-customer-a",
  "rule_id": "<rule-id>",
  "channel_id": "<channel-id>",
  "incident_id": "<incident-id>"
}
```

`retry`、`dead` 和 `binding_change` 计划还必须声明 `event`（`opened` 或 `recovered`）；只有 `retry` 额外声明 `expected_retry_failures`（1–7）。在每次批准的故障注入后执行对应阶段：

```bash
make alerts-acceptance ARGS='\
  -base-url https://owndock.customer.example \
  -token-file /secure/path/owndock-acceptance.token \
  -metadata-file /secure/evidence/metadata.json \
  -plan-file /secure/evidence/alert-opened-plan.json \
  -project-id <project-id> \
  -phase opened \
  -output /secure/evidence/alert-opened.json'
```

六阶段要求如下：

- `opened`：Rule 与已验证签名 Channel 均启用；Incident 保持活动，包含打开时间线和真实指标证据；`opened` Delivery 首次即返回 `204`。
- `provider_outage`：在 Prometheus 访问被批准地隔离时持续观测至少 30 秒。每个样本的 Monitoring API 都必须为 `status=unavailable`，Incident 全程活动且没有 `recovered` 时间线。
- `recovered`：真实指标恢复后 Incident 为 `resolved`，包含恢复时间线；打开和恢复 Delivery 都恰好一次成功，并用 `-webhook-evidence alert-webhook-success.json` 交叉匹配接收端域分离 Delivery 身份。
- `retry`：用 `-webhook-evidence alert-webhook-retry.json` 证明 API Delivery 尝试数精确等于 `expected_retry_failures + 1`、最终 `204`，并要求接收端失败次数、身份、事件和退避证据一致。
- `dead`：用 `-webhook-evidence alert-webhook-dead.json` 证明同一 Delivery 恰好八次 `503` 后进入不可重试的 `endpoint_rejected`。
- `binding_change`：Endpoint 或 HMAC Secret 实际值变更但未重新验证后，API Delivery 必须首次即以 `endpoint_verification_required`、HTTP 状态 `0` 失败且不调度重试；并用 `-webhook-evidence alert-webhook-quiet.json` 证明同一 TLS 接收器在完整观察窗内总请求数为零。

`recovered`、`retry`、`dead` 和 `binding_change` 必须复用同一接收器 TLS 证书与候选元数据。六阶段完成后生成汇总；校验器会拒绝重复/缺失阶段、候选、Origin、Project、Rule、Channel 或 TLS 证书不一致、篡改摘要、非零静默窗请求、错误尝试数与不符合阶段语义的 Delivery：

```bash
make alerts-acceptance ARGS='\
  -verify-evidence /secure/evidence/alert-opened.json,/secure/evidence/alert-provider-outage.json,/secure/evidence/alert-recovered.json,/secure/evidence/alert-retry.json,/secure/evidence/alert-dead.json,/secure/evidence/alert-binding-change.json \
  -output /secure/evidence/alert-control-plane-summary.json'
```

控制面验收器会归档 `GET /api/v1/alerts/{alert_id}/deliveries` 的最终状态，并把 `binding_change` 的零请求接收端证据纳入同一摘要链。仓库的真实 Mongo Replica Set 门禁还会让一个独立 OS 进程取得 Notification Outbox 租约后被 `SIGKILL`，再由第二个进程按过期时钟接管并以同一 Delivery ID 完成唯一投递记录；同一门禁也证明活动 Alert Evaluator 租约拒绝其他进程，并在 owner 被终止、租约过期后允许新进程接管。客户部署仍须在至少两个真实 Server/Notifier 副本间执行同类故障注入；重新验证 binding 后才可恢复通知。六阶段汇总不会替代客户拓扑的跨副本材料。

Provider 中断期间，已有 incident 可以保持原状态，但不能因为查询 `unavailable` 被自动恢复。恢复后再由真实指标驱动恢复事件。

## 对象存储恢复

生产 Loki 和 Tempo 必须使用客户批准的耐久对象存储，而不是社区单机本地卷。仓库提供的新建环境 S3 Overlay、最小权限和隔离恢复流程见[可观测性对象存储](observability-object-storage.md)。验收至少包含：

- 加密、最小权限身份、版本化/不可变策略、生命周期与保留期配置证据；
- 已知时间窗的日志与 Trace 样本清单、对象数量和校验摘要；
- 按对象存储产品的正式流程创建备份或跨区域副本；
- 在隔离的新租户/桶中恢复，启动同版本 Provider，并通过 OwnDock API 查询已知样本；
- 记录 RPO、RTO、缺失/重复样本、索引/compactor 恢复时间和失败重试；
- 删除演练环境并证明生产桶没有被修改。

恢复演练必须遵循所选对象存储厂商的操作手册。OwnDock 不提供一个会跨厂商删除、覆盖或复制生产 Bucket 的通用脚本。

恢复完成后，用同一个验收工具从隔离 OwnDock API 验证已知样本。先保存权限不宽于 `0600`、不含日志正文的 `restore-manifest.json`：

```json
{
  "schema_version": "1.0.0",
  "restore_run_id": "v0.1.0-customer-a-restore-20261002",
  "provider_id": "customer-a-s3-production",
  "source_backup_id": "provider-backup-20261002T010000Z",
  "loki_restore_target": "isolated-loki-restore-20261002",
  "tempo_restore_target": "isolated-tempo-restore-20261002",
  "from": "2026-10-01T00:00:00Z",
  "to": "2026-10-01T01:00:00Z",
  "expected_logs": [
    {
      "event_id": "<64-lowercase-hex-event-id>",
      "query": "non-secret-restore-canary-1"
    }
  ],
  "expected_trace_ids": ["<16-to-32-hex-trace-id>"]
}
```

时间窗最多 24 小时；日志查询值必须是专为验收注入的非秘密唯一标记。每类样本要求 1–100 个，重复或格式错误会失败关闭。执行：

```bash
make observability-acceptance ARGS='\
  -base-url https://owndock-restored.customer.example \
  -token-file /secure/path/owndock-acceptance.token \
  -metadata-file /secure/evidence/metadata.json \
  -project-id <project-id> \
  -restore-manifest /secure/evidence/restore-manifest.json \
  -request-timeout 10s \
  -output /secure/evidence/observability-object-restore.json'
```

工具通过受权限约束的 `/api/v1/logs` 与 `/api/v1/traces/{trace_id}` 检查每个样本，禁用环境代理和重定向，限制响应大小，并把恢复清单规范化 SHA-256、候选元数据和每个样本身份的域分离 SHA-256 写入不可覆盖的 `0600` 证据。输出不包含查询标记、原始 Event ID、Trace ID 或响应正文。退出码 `0` 只证明清单中的样本可通过 OwnDock API 查询；对象数量、版本历史、审计日志、RPO/RTO 和生产 Bucket 未修改证据仍需随同归档。

## 发布结论

只有三阶段 API 证据、Logs SSE/导出、Alerts evaluator/通知和对象存储恢复均绑定同一候选版本并通过评审，支持矩阵才能把该组合标记为已认证。外部执行完成后必须再按[生产证据封包](production-evidence.md)运行 `make production-evidence`，将这些汇总、Registry 证据和经评审的故障操作报告绑定成不可覆盖的总签收文件。任何缺项都必须保持 `pre-release` 或“未认证”，不能根据实现存在推断生产就绪。
