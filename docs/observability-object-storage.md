# Loki 与 Tempo 生产对象存储

OwnDock 社区 Compose 默认把 Loki 和 Tempo 数据保存在本机 Docker volume，只适合功能评估和小规模试用。新的生产安装应叠加 `deploy/observability-s3.compose.yaml`，让 Loki TSDB 和 Tempo block 使用两个相互独立、支持 S3 API 的耐久 Bucket。该 Overlay 不会迁移已有本地数据，不能直接用于一个已经写入文件系统后端的环境。

Prometheus 仍使用本地持久卷；需要长期指标、高可用或跨故障域恢复时，应在客户等价拓扑中另行部署受支持的远程指标存储，并完成对应认证。不要把 Loki/Tempo 的 S3 配置解释为整套可观测性已经高可用。

## 上线前提

准备两个专用 Bucket，例如 `owndock-loki-production` 和 `owndock-tempo-production`，并满足以下条件：

- Bucket 不与其他应用、环境或租户共享；启用服务端加密、版本控制和访问日志；
- OwnDock 到 S3 API 全程使用 TLS，证书链可由容器验证；配置中的 Endpoint 不带 `https://`；
- Loki 与 Tempo 使用独立的最小权限身份。优先使用云平台 Workload Identity、实例角色或等价的短期凭据；
- Bucket 生命周期只清理对应应用前缀，过期时间必须长于 OwnDock 的 30 天保留期和 Loki 的 2 小时删除延迟。不得给整个共享 Bucket 配置更短的删除规则；
- 对象存储容量、请求速率、跨区复制、版本保留、费用和告警均由平台团队审阅；
- 发布前在隔离 Bucket 完成一次恢复演练，并记录实际 RPO、RTO。

当前仓库配置使用 S3 托管密钥加密（`SSE-S3`）。如果客户政策要求 KMS，必须为 Loki 和 Tempo 分别配置受限 KMS Key、补齐 `kms:Encrypt`/`kms:Decrypt` 等最小权限，并重新执行原生配置验证和恢复演练；不能只改 IAM 策略而保留当前配置。

## 最小权限

下面是权限边界而不是可以直接复制到所有云厂商的完整策略。把 Bucket ARN 和对象 ARN 精确替换为目标 Bucket，不使用 `*` 资源：

| 组件 | Bucket 权限 | 对象权限 |
| --- | --- | --- |
| Loki | `s3:ListBucket` | `s3:GetObject`、`s3:PutObject`、`s3:DeleteObject` |
| Tempo | `s3:ListBucket` | `s3:GetObject`、`s3:PutObject`、`s3:DeleteObject`、`s3:GetObjectTagging`、`s3:PutObjectTagging` |

还应使用来源身份、VPC Endpoint、TLS 和目标 Bucket 条件缩小策略。不要授予 Bucket 管理、策略修改、ACL、跨 Bucket 或账户级权限。版本恢复和跨区域复制使用单独的操作身份，不复用 Provider 的日常读写身份。

## 使用 Workload Identity 启动

先按[社区版单节点安装](community-installation.md)准备并验证发行制品，再设置非秘密参数：

```bash
export OWNDOCK_LOGS_RETENTION='720h'
export OWNDOCK_METRICS_RETENTION='720h'
export OWNDOCK_TRACES_RETENTION='720h'
export OWNDOCK_LOKI_S3_BUCKET='owndock-loki-production'
export OWNDOCK_TEMPO_S3_BUCKET='owndock-tempo-production'
export OWNDOCK_S3_ENDPOINT='s3.cn-north-1.amazonaws.com.cn'
export OWNDOCK_S3_REGION='cn-north-1'
export OWNDOCK_S3_FORCE_PATH_STYLE='false'
export OWNDOCK_AWS_EC2_METADATA_DISABLED='false'

docker compose \
  -f deploy/community.compose.yaml \
  -f deploy/observability.compose.yaml \
  -f deploy/observability-s3.compose.yaml \
  config --quiet
docker compose \
  -f deploy/community.compose.yaml \
  -f deploy/observability.compose.yaml \
  -f deploy/observability-s3.compose.yaml \
  up -d
```

三项保留期使用 `1h` 至 `2160h` 的 Go duration，并同时约束 Provider 存储与 OwnDock API；不要只修改其中一层。缩短保留期是破坏性数据生命周期变更，执行前应先完成对象存储版本策略、容量、备份与恢复审阅。AWS 原生 S3 可以使用区域 Endpoint；S3-compatible 产品应填其受信任的 TLS API 主机名，并按厂商要求决定是否将 `OWNDOCK_S3_FORCE_PATH_STYLE` 设为 `true`。Overlay 默认允许 AWS SDK 查询实例角色。不能访问元数据服务的环境应使用平台提供的容器身份机制，或显式设置 `OWNDOCK_AWS_EC2_METADATA_DISABLED=true`。

启动后至少检查：

```bash
docker compose \
  -f deploy/community.compose.yaml \
  -f deploy/observability.compose.yaml \
  -f deploy/observability-s3.compose.yaml \
  ps
curl --fail --silent http://127.0.0.1:8000/readyz
```

Provider 不发布宿主机端口。通过 OwnDock 的 Monitoring、Logs 和 Traces API 注入并查询已知样本，不能以容器正在运行代替数据面验证。

## 必须使用静态凭据时

只有目标平台无法提供 Workload Identity 时，才叠加 `deploy/observability-s3-static-credentials.compose.yaml`。为两个组件创建不同的 AWS shared-credentials 文件，文件归 root 所有且权限不宽于 `0400`：

```ini
[default]
aws_access_key_id = <component-specific-access-key>
aws_secret_access_key = <component-specific-secret-key>
```

临时凭据还要包含 `aws_session_token`。凭据正文不得进入 `.env`、Compose YAML、Shell 参数、Git、日志或验收证据。

```bash
export OWNDOCK_LOKI_AWS_CREDENTIALS_PATH='/srv/owndock/secrets/loki-aws-credentials'
export OWNDOCK_TEMPO_AWS_CREDENTIALS_PATH='/srv/owndock/secrets/tempo-aws-credentials'
export OWNDOCK_LOKI_AWS_PROFILE='default'
export OWNDOCK_TEMPO_AWS_PROFILE='default'

docker compose \
  -f deploy/community.compose.yaml \
  -f deploy/observability.compose.yaml \
  -f deploy/observability-s3.compose.yaml \
  -f deploy/observability-s3-static-credentials.compose.yaml \
  config --quiet
docker compose \
  -f deploy/community.compose.yaml \
  -f deploy/observability.compose.yaml \
  -f deploy/observability-s3.compose.yaml \
  -f deploy/observability-s3-static-credentials.compose.yaml \
  up -d
```

轮换时先在对象存储侧签发重叠有效的新凭据，原子替换 Secret 文件并重建对应 Provider；通过 OwnDock API 验证读写后再吊销旧凭据。不要让 Loki 和 Tempo 共用同一 Access Key。

## 现有数据迁移

本 Overlay 只支持新建环境。Loki 的 schema `from` 日期会影响对象与索引格式，Tempo 也不支持把本地目录简单复制后就宣称完成迁移。已有环境迁移必须：

1. 冻结并备份原环境，记录精确 Provider image digest、配置、时间范围和样本摘要；
2. 按 Grafana 对当前精确版本的正式迁移流程设计新 schema 日期和回滚点；
3. 在隔离环境演练并通过 OwnDock API 比对日志与 Trace；
4. 在维护窗口切换，保留只读旧环境直到业务批准；
5. 未验证数据完整性前不删除本地 volume 或旧 Bucket。

不要用通用 `aws s3 sync --delete`、跨厂商复制脚本或直接改 schema 日期操作生产 Bucket。

## 备份与恢复演练

对象存储恢复遵循厂商的版本恢复、快照或跨区域复制手册。推荐的隔离演练顺序是：

1. 选择包含已知日志事件 ID 和 Trace ID 的时间窗，保存脱敏清单、对象数量及配置摘要；
2. 使用独立恢复身份把受保护版本恢复到两个新的空 Bucket，绝不覆盖生产 Bucket；
3. 创建新的空 Loki/Tempo 本地 volume，使用与生产完全相同的 image digest、配置和 schema 启动 Provider；
4. 让隔离 OwnDock Server 指向恢复后的 Provider，通过 `/api/v1/logs` 查询已知日志、通过 `/api/v1/traces/{trace_id}` 查询已知 Trace，并按[可观测性生产验收](observability-acceptance.md)生成不包含日志正文或原始样本 ID 的机器可读恢复证据；
5. 记录首个可查询时间、完整收敛时间、缺失/重复样本、compactor/index 恢复状态、错误重试、实际 RPO 和 RTO；
6. 评审通过后删除演练环境，并用对象存储审计日志证明生产 Bucket 未被修改。

恢复环境的 WAL、索引缓存和 compactor 工作目录必须为空；它们是可重建的运行状态，不应覆盖来自生产主机的活动目录。Bucket 版本历史、跨区域副本和恢复权限应在日常监控中持续验证，而不是只在发布前检查一次。

详细的三阶段负载、故障和恢复证据要求见[可观测性生产验收证据](observability-acceptance.md)。完成部署和配置校验只表示具备生产存储路径；在客户等价环境的恢复证据归档前，仍不能标记为 production-ready。
