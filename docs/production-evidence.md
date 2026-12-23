# 生产证据封包

OwnDock 的仓库门禁只能证明实现和可重复的本机故障场景，不能替代客户等价拓扑。发布负责人完成外部验收后，必须运行 `make production-evidence`，把所有机器证据和经评审的操作报告绑定成一个不可覆盖的候选封包。缺少任何输入、候选版本或 commit 不一致、Server 镜像 digest 漂移、Webhook TLS 证书不一致、摘要被篡改，都会失败关闭。

发布工作流会把同一实现构建为 `generate-production-evidence`，连同报告/附件生成器和验证器纳入精确 `COMMUNITY_SHA256SUMS` 并随 Release 分发，便于审计和归档后复现。正式 Release 创建前必须从干净的精确候选 Tag commit 运行仓库内 `make production-evidence`；受保护发布工作流会用自己刚构建的独立验证器重新计算全部输入并核对封包，不能把任意脏工作区生成结果直接当作认证。Release 发布后，客户应先按[发布安全](security/release-security.md)验证校验和与工作流身份，再使用该版本的 `generate-production-evidence` 或 `verify-production-evidence` 复现或审计同一流程。

报告生成器、附件清单生成器和最终封包/复验回执生成器都要求显式、规范化的 `-output`。它们会在读取或散列外部证据前确认目标尚不存在且父目录是已存在的非符号链接目录；写入绑定到该目录的稳定句柄，并在结束时确认父目录路径和输出路径仍指向原 inode。最终通过独占创建写入 mode `0600` 文件，同时 `fsync` 文件和目录。写入、关闭、持久化或目录替换失败会经原目录句柄清理本次创建的残缺文件；已有报告、清单、封包或回执不会被覆盖。

报告源材料、审阅计划、私有审阅者/审批引用、阶段证据、封包和复验回执统一使用有界双读的固定文件句柄。工具在结束时确认路径仍指向同一 inode，并复核大小、修改时间和权限；私有身份引用在同一读取流程中强制 mode `0600` 或更严格。路径替换、权限放宽或读取期间观察到内容变化都会阻止报告生成、封包或稳定版晋级。

仓库架构门禁固定检查五个外部验收工具和三个报告/封包工具必须调用共享的稳定输入、输出预检和不可覆盖 JSON 写入边界，且不允许退回 `os.ReadFile`/`os.OpenFile`。同一门禁还要求五个外部验收工具保留独立的 `-preflight` 入口，避免后续重构静默绕过这些保证。所有外部验收、报告、封包和晋级工具统一使用严格 SemVer 2.0.0 校验（可带一个 `v` 前缀）；空标识符、数字预发布段前导零和超长版本会在执行昂贵验收前被拒绝。

## 必需的机器证据

工具要求以下输入：

- 可观测性统一 `metadata.json`，以及 Monitoring/Logs/Traces/Alerts 健康、中断、恢复三阶段汇总；
- Logs 的 steady、overflow、revocation、export_limit 四阶段汇总；
- Webhook 的 success、retry、dead、quiet 四模式汇总；
- Alerts 的 opened、provider_outage、recovered、retry、dead、binding_change 六阶段汇总；
- 在隔离对象存储恢复环境生成的 Loki/Tempo 已知样本证据；
- Registry 专用元数据、健康/存储中断/恢复三阶段汇总和隔离恢复证据。

工具重新计算两份元数据的规范化 SHA-256，检查全部汇总的精确阶段集合和 `passed`，并要求可观测性与 Registry 绑定相同的严格 SemVer 2.0.0、Git commit、Server 镜像仓库及 digest。版本可使用 `v1.2.3` 或 `1.2.3` 形式，但整条证据链必须保持同一原始值；`1.2.3-01`、`1.2.3-rc..1` 等非标准写法会失败关闭。两套拓扑可以有不同 ID 和摘要，因为 Registry 与可观测性可部署在不同故障域；最终封包会同时记录两者。

汇总文件不能替代原始阶段证据。准备 `phases.json`，逐项列出 observability 3 份、Logs 4 份、Webhook 4 份、Alerts 6 份和 Registry 3 份原始 JSON，共 20 份且不能复用同一文件。相对路径以清单目录为基准。工具会重新读取每份文件，确认实际 SHA-256 同时匹配清单和对应汇总中的阶段摘要；漏项、额外阶段、摘要漂移或文件替换都会失败。

```json
{
  "schema_version": "1.0.0",
  "candidate_version": "v0.1.0",
  "candidate_commit": "0123456789abcdef0123456789abcdef01234567",
  "files": [
    {"system": "observability", "phase": "healthy", "path": "observability-healthy.json", "sha256": "sha256:<64 lowercase hex>"},
    {"system": "logs", "phase": "steady", "path": "logs-steady.json", "sha256": "sha256:<64 lowercase hex>"},
    {"system": "webhook", "phase": "success", "path": "alert-webhook-success.json", "sha256": "sha256:<64 lowercase hex>"},
    {"system": "alerts", "phase": "opened", "path": "alert-opened.json", "sha256": "sha256:<64 lowercase hex>"},
    {"system": "registry", "phase": "healthy", "path": "registry-healthy.json", "sha256": "sha256:<64 lowercase hex>"}
  ]
}
```

上例只展示每个系统一种阶段；真实清单必须包含上述 20 种精确组合。

## 必需的外部报告

下列客户环境操作无法仅靠 API 响应证明，必须形成经过评审、已脱敏的独立文件：

| `kind` | 最低内容 |
| --- | --- |
| `release_architecture_acceptance` | 同一正式候选在原生 Ubuntu 24.04 `amd64`/`arm64` 上的公开下载、在线/离线验签、社区版与 Agent 安装结果，以及内核/cgroup/Docker/存储驱动和制品 digest |
| `managed_host_end_to_end_fault_injection` | 至少两台独立主机的 Agent mTLS、部署、Inventory、Terminal、真实 ingress 流量切换、网络分区、进程重启、背压、撤权和跨 Host 隔离结果；包括客户 TLS/LB 与浏览器 WSS 路径 |
| `control_plane_backup_failover` | 客户等价 MongoDB Replica Set 的加密备份异地取回、空库恢复、Primary 故障转移、TLS/证书轮换、滚动维护及秘密哨兵扫描 |
| `release_upgrade_rollback` | 从相邻已发布版本升级到当前候选、失败恢复、数据保持、回滚和重新前进；首个版本必须记录可复用基线而不能伪造相邻版本结果 |
| `build_environment_compatibility` | 首发内核与 ext4/xfs、独立 LVM/云盘硬配额、客户防火墙/DNS/私有 Registry/依赖源、制品保留/销毁和端到端秘密扫描结果 |
| `agent_log_fault_injection` | Agent/Engine 断线、出口背压、游标磁盘故障、证书轮换、资源上限及恢复结果 |
| `observability_provider_operations` | Prometheus/Loki/Tempo 容量、Provider 健康、对象存储版本/审计、RPO/RTO 和生产 Bucket 未修改证明 |
| `alert_replica_fault_injection` | 客户 MongoDB/Server 拓扑中的 Evaluator、Notifier 接管和唯一 Delivery 结果 |
| `registry_multi_host_fault_injection` | 至少双主机 Registry 的并发上传、滚动副本、通知重试和存储网络故障结果 |
| `registry_provider_restore` | Registry/MongoDB 同一恢复点、隔离恢复、对象版本、RPO/RTO 和生产 Bucket 未修改证明 |

每份报告必须是 schema `1.0.0` 的结构化 JSON，而不是任意 PDF 或占位文本。它绑定 `kind`、`profile`、候选版本/commit、精确 Server image、脱敏环境摘要、UTC 开始/完成时间、总体通过结果，以及该 profile 的精确检查项集合。每个检查项的值是对应原始时间线、扫描结果、兼容报告或恢复记录的 SHA-256；同一报告不能用一个摘要重复填充多个检查项，也不能复用环境摘要。原始材料应在受控证据库归档，报告与最终封包不包含其路径或正文。检查集合如下：

| `kind/profile` | 精确 `checks` 键 |
| --- | --- |
| `release_architecture_acceptance/default` | `ubuntu_24_04_amd64`, `ubuntu_24_04_arm64`, `public_download`, `online_signature_verification`, `offline_signature_verification`, `community_install`, `agent_install`, `host_baseline_recorded` |
| `managed_host_end_to_end_fault_injection/default` | `two_independent_hosts`, `agent_mtls`, `deployment_isolation`, `inventory_convergence`, `terminal_revocation`, `ingress_cutover`, `network_partition_recovery`, `process_restart_recovery`, `backpressure_bounds`, `browser_tls_lb_path` |
| `control_plane_backup_failover/default` | `encrypted_backup`, `offsite_retrieval`, `empty_restore`, `primary_failover`, `tls_rotation`, `rolling_maintenance`, `secret_canary_scan` |
| `release_upgrade_rollback/baseline` | 仅首个稳定版本：`baseline_install`, `baseline_backup_restore`, `baseline_reproducibility` |
| `release_upgrade_rollback/adjacent` | 后续稳定版本：`previous_release_verified`, `upgrade`, `data_preserved`, `failed_upgrade_recovery`, `rollback`, `forward_reapply` |
| `build_environment_compatibility/default` | `supported_kernel`, `ext4_quota`, `xfs_quota`, `lvm_or_cloud_volume`, `firewall_dns`, `private_registry`, `dependency_sources`, `artifact_retention_destruction`, `secret_canary_scan` |
| `agent_log_fault_injection/default` | `engine_disconnect`, `export_backpressure`, `cursor_disk_failure`, `certificate_rotation`, `resource_limits`, `recovery` |
| `observability_provider_operations/default` | `prometheus_capacity`, `loki_retention_compaction`, `tempo_capacity`, `object_storage_versioning_audit`, `isolated_restore`, `rpo_rto`, `production_bucket_unchanged` |
| `alert_replica_fault_injection/default` | `evaluator_takeover`, `notifier_takeover`, `unique_delivery`, `mongodb_failover` |
| `registry_multi_host_fault_injection/default` | `two_hosts`, `concurrent_uploads`, `cross_replica_reads`, `rolling_replica`, `notification_retry`, `storage_network_fault`, `recovery` |
| `registry_provider_restore/default` | `consistent_restore_point`, `isolated_restore`, `object_versioning`, `rpo_rto`, `production_bucket_unchanged` |

报告示例：

```json
{
  "schema_version": "1.0.0",
  "kind": "release_architecture_acceptance",
  "profile": "default",
  "candidate_version": "v0.1.0",
  "candidate_commit": "0123456789abcdef0123456789abcdef01234567",
  "server_image": "ghcr.io/owndock/owndock@sha256:<64 lowercase hex>",
  "environment_sha256": "sha256:<64 lowercase hex>",
  "started_at": "2026-10-03T04:00:00Z",
  "completed_at": "2026-10-03T07:30:00Z",
  "checks": {
    "ubuntu_24_04_amd64": "sha256:<64 lowercase hex>",
    "ubuntu_24_04_arm64": "sha256:<64 lowercase hex>",
    "public_download": "sha256:<64 lowercase hex>",
    "online_signature_verification": "sha256:<64 lowercase hex>",
    "offline_signature_verification": "sha256:<64 lowercase hex>",
    "community_install": "sha256:<64 lowercase hex>",
    "agent_install": "sha256:<64 lowercase hex>",
    "host_baseline_recorded": "sha256:<64 lowercase hex>"
  },
  "passed": true
}
```

不要手工复制摘要。为每类报告准备一个环境清单文件和 `checks.json`；检查路径相对 `checks.json` 所在目录，必须与上表的 profile 精确匹配且不能复用同一路径或相同内容：

```json
{
  "schema_version": "1.0.0",
  "checks": [
    {"name": "ubuntu_24_04_amd64", "path": "native-amd64-result.json"},
    {"name": "ubuntu_24_04_arm64", "path": "native-arm64-result.json"},
    {"name": "public_download", "path": "public-download-result.json"},
    {"name": "online_signature_verification", "path": "online-signature-result.json"},
    {"name": "offline_signature_verification", "path": "offline-signature-result.json"},
    {"name": "community_install", "path": "community-install-result.json"},
    {"name": "agent_install", "path": "agent-install-result.json"},
    {"name": "host_baseline_recorded", "path": "host-baseline-result.json"}
  ]
}
```

用仓库工具从固定文件句柄计算所有摘要并生成不可覆盖的私有报告：

```bash
make production-report ARGS='\
  -kind release_architecture_acceptance \
  -profile default \
  -candidate-version v0.1.0 \
  -candidate-commit 0123456789abcdef0123456789abcdef01234567 \
  -server-image ghcr.io/owndock/owndock@sha256:<64-lowercase-hex> \
  -environment-manifest /secure/evidence/release-environment.json \
  -checks-manifest /secure/evidence/release-architecture-checks.json \
  -started-at 2026-10-03T04:00:00Z \
  -completed-at 2026-10-03T07:30:00Z \
  -output /secure/evidence/release-architecture-report.json'
```

正式生成前，可在相同命令末尾追加 `-preflight`。预检会读取并校验环境清单、检查清单、全部原始检查材料、候选身份和时间窗口，但不会创建或占用 `-output`。修正输入后可重复预检，最终去掉 `-preflight` 才会生成报告。

生成器拒绝符号链接、未知/重复/缺失检查项、重复内容摘要、读取期间文件替换、非 UTC/未来/倒置或超过 31 天的时间窗口，以及已存在的输出；输出权限固定为 `0600`。每份原始检查材料最大 64 MiB，环境和检查清单最大 4 MiB。

完成十份报告及人工审批后，准备 schema `1.0.0` 的 `reviews.json`。`reports` 必须为上表十类各一项；相对路径以该文件所在目录为基准。审阅者身份和审批记录引用各放入仅所有者可读写（`0600`）、只含一行 UTF-8 文本的文件，不要把姓名、邮箱、工单 URL 或令牌直接写进计划或最终封包。以下只展示一个条目的形状，实际文件必须包含十项：

```json
{
  "schema_version": "1.0.0",
  "reports": [
    {
      "kind": "release_architecture_acceptance",
      "report_path": "release-architecture-report.json",
      "reviewer_identity_file": "release-reviewer-id.txt",
      "approval_reference_file": "release-approval-id.txt",
      "reviewed_at": "2026-10-03T08:00:00Z"
    }
  ]
}
```

使用签名发布工具自动复验十份报告、计算报告摘要及带域分离的身份/审批摘要，并生成不可覆盖的 `0600` 附件清单：

```bash
make production-manifest ARGS='\
  -candidate-version v0.1.0 \
  -candidate-commit 0123456789abcdef0123456789abcdef01234567 \
  -server-image ghcr.io/owndock/owndock@sha256:<64-lowercase-hex> \
  -review-plan /secure/evidence/reviews.json \
  -output /secure/evidence/attachments.json'
```

附件清单也支持在相同命令末尾追加 `-preflight`。它会完整复验十份报告、审阅时间、私有审阅者身份和审批引用的权限与摘要，但不会创建或占用 `-output`；通过时只输出 `preflight passed`。

工具要求十类报告精确且不复用同一路径，重新验证候选身份、Server digest、profile、检查集合和 UTC 时间窗口，并要求审阅时间不早于报告完成时间。它拒绝符号链接、组/其他用户可读的身份文件、读取期间替换以及已存在的输出。生成的 schema `1.3.0` 清单按固定顺序包含每份报告的绝对本机路径、报告 SHA-256、审阅时间、审阅者摘要和审批引用摘要；后续最终封包会移除本机路径。

## 生成最终封包

```bash
make production-evidence ARGS='\
  -observability-metadata /secure/evidence/observability-metadata.json \
  -registry-metadata /secure/evidence/registry-metadata.json \
  -observability-summary /secure/evidence/observability-three-phase.json \
  -logs-summary /secure/evidence/logs-summary.json \
  -webhook-summary /secure/evidence/alert-webhook-summary.json \
  -alerts-summary /secure/evidence/alert-control-plane-summary.json \
  -object-restore /secure/evidence/observability-object-restore.json \
  -registry-summary /secure/evidence/registry-three-phase.json \
  -registry-restore /secure/evidence/registry-isolated-restore.json \
  -phase-manifest /secure/evidence/phases.json \
  -attachment-manifest /secure/evidence/attachments.json \
  -output /secure/evidence/production-evidence.json'
```

正式生成前，可在完全相同的参数末尾追加 `-preflight`。预检会完成候选身份、全部摘要、20 份原始阶段文件、两份恢复证据、十份报告及审阅签收的完整读取和交叉校验，但不会创建或占用 `-output` 路径；通过时只输出 `preflight passed`。修正输入后可对同一路径重复预检，最终去掉 `-preflight` 才会写入封包。

输出使用 schema `1.3.0`、权限 `0600` 且拒绝覆盖，包含所有输入文件、20 份原始阶段证据、十份结构化报告的 SHA-256、报告 profile 和审阅签收。所有输入都必须非空且不可被组或其他用户写入；Secret 只接受 `0400` 或 `0600`。工具先以 `Lstat` 拒绝符号链接，再打开固定文件句柄并核对文件身份、大小、权限和修改时间；路径在检查与打开之间被替换、文件读取期间发生变化都会失败关闭。将 `production-evidence.json`、输入文件、结构化报告、其引用的原始材料及签名一起归档到精确 Release 的受控证据区；公开 Release 只附加脱敏封包与回执。工具会判断报告身份、时间窗口、精确检查集合及每项材料摘要是否完整，但不会证明外部系统本身诚实；发布评审仍需由授权人员复核原始材料。

## 归档后复验

移动到发布归档区或签名前，使用与生成时相同的全部输入参数，追加 `-verify-bundle` 并把 `-output` 改为一个尚不存在的回执路径：

```bash
make production-evidence ARGS='\
  <与生成命令相同的 metadata、summary、restore 和 manifest 参数> \
  -verify-bundle /secure/evidence/production-evidence.json \
  -output /secure/evidence/production-evidence-verification.json'
```

复验模式会重新执行全部语义和文件摘要检查，然后严格比较已保存封包；除原始 `generated_at` 外任何字段漂移都会失败。它同样支持先追加 `-preflight` 完成只读复验且不占用回执路径。通过后去掉该参数，工具写出独立的 `0600`、不可覆盖回执，记录复验时间、候选版本、commit 和封包文件自身的 SHA-256。把封包和回执一起签名、归档；只有旧封包而缺少当前证据文件时不能生成新的成功回执。

## 正式版本签名与发布门

普通稳定 SemVer（例如 `v1.2.3`）的 GitHub Release 会失败关闭地要求以下四个文件；带预发布后缀的版本（例如 `v1.2.3-rc.1`）不会冒充生产认证，仍按 pre-release 发布：

- `PRODUCTION_EVIDENCE.json`：上述 schema `1.3.0` 封包；
- `PRODUCTION_EVIDENCE.sigstore.json`：封包的 Sigstore bundle；
- `PRODUCTION_EVIDENCE_VERIFICATION.json`：上述 schema `1.0.0` 复验回执；
- `PRODUCTION_EVIDENCE_VERIFICATION.sigstore.json`：回执的 Sigstore bundle。

授权发布评审身份必须分别对封包和回执执行 `cosign sign-blob --bundle ...`。Release Environment 配置以下四个 Secret URL（推荐短时、只读的 HTTPS 预签名 URL）与两个精确身份变量：

| 名称 | 类型 | 内容 |
| --- | --- | --- |
| `OWNDOCK_PRODUCTION_EVIDENCE_BUNDLE_URL` | Secret | 封包下载 URL |
| `OWNDOCK_PRODUCTION_EVIDENCE_BUNDLE_SIGNATURE_URL` | Secret | 封包 Sigstore bundle URL |
| `OWNDOCK_PRODUCTION_EVIDENCE_RECEIPT_URL` | Secret | 复验回执下载 URL |
| `OWNDOCK_PRODUCTION_EVIDENCE_RECEIPT_SIGNATURE_URL` | Secret | 回执 Sigstore bundle URL |
| `OWNDOCK_PRODUCTION_EVIDENCE_CERTIFICATE_IDENTITY` | Variable | 允许签署生产证据的精确 OIDC 身份 |
| `OWNDOCK_PRODUCTION_EVIDENCE_CERTIFICATE_OIDC_ISSUER` | Variable | 对应的精确 OIDC issuer |

发布工作流仅允许 HTTPS/TLS 1.2 及以上的初始请求和重定向，在传输阶段应用连接/总时限、有限重试和 4 MiB 单文件上限，并在落盘后再次复核文件大小。随后离线验证两个 Sigstore bundle，再用 Release 自带且进入签名社区校验和的 `verify-production-evidence` 重新核对封包/回执 schema、完整阶段集合、十类结构化报告摘要/profile/审阅、候选版本、commit、刚构建的 Server manifest digest 以及回执中的封包 SHA-256。任何 Secret/身份缺失、签名不匹配、证据属于另一个候选或镜像 digest 漂移，都会在提升容器 SemVer tag 和创建稳定 Release 之前停止。通过的四个文件作为稳定 Release 资产公开归档。

## 初始化验收目录

从待发布的后端提交运行以下命令。目录须位于仓库之外，父目录须已存在。首个稳定版使用 baseline，已有正式版本时使用 adjacent。

```sh
go run ./internal/tools/productionplan -dir /secure/evidence -profile baseline init
```

工具从验收规则生成十份检查清单、审阅模板和阶段列表。每类报告使用对应子目录中的 checks.json 和实测文件生成 report.json。完成独立审阅后，按 reviews.template.json 填写 reviews.json，保留真实审阅时间和独立审批记录。

将 20 个原始阶段结果按 plan.json 的 required_phases 命名，例如 observability.healthy.json。使用本次标签对应的提交生成阶段清单。

```sh
go run ./internal/tools/productionplan -dir /secure/evidence \
  -candidate-version "$VERSION" -candidate-commit "$(git rev-parse HEAD)" phases
```

正式验收使用本次标签工作流上传的 container-digest-owndock 制品中的摘要。候选构建制品保留 30 天。验收完毕后只重试失败的发布任务，避免重新构建导致镜像摘要改变。若摘要变化，必须重新采集相关证据。

原始材料和审阅记录齐备后，在干净的标签检出目录运行以下命令。全程使用带 v 前缀的版本，确保报告和阶段清单一致。机器证据文件名见上方生成最终封包的示例。

```sh
packaging/release/prepare-production-evidence /secure/evidence "$TAG" "$SERVER_IMAGE" baseline
```

脚本先核对签名标签和服务端镜像身份，再按需生成阶段和附件清单，生成并复验封包。输出为 PRODUCTION_EVIDENCE.json 和 PRODUCTION_EVIDENCE_VERIFICATION.json。必须通过独立签名流程完成两份文件的签署。不要将包含原始材料和审阅人信息的目录公开。
