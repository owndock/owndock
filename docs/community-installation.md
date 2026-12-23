# 社区版单节点安装与恢复

本文给出面向首次试用和小型团队的单节点 Docker Compose 基线。它使用固定 MongoDB 8.3.13 Replica Set 与 FCV 8.3、已签名的 OwnDock 镜像 digest、文件型 Secret、只监听 loopback 的 HTTP 入口，以及默认开启的 Deployment/Inventory Worker。

正式生产安装先执行发布包内的支持矩阵预检：

```bash
sudo sh deploy/preflight-community.sh
```

脚本在创建 Secret 或启动容器前失败关闭地验证 Ubuntu Server 24.04 LTS、`amd64/arm64`、systemd、cgroup v2、Docker Engine 29.6.1、本地非符号链接 Unix Socket、Docker Compose v2，以及 Docker Engine 实际内核与固定 MongoDB 8.3.13 的兼容性。已知不兼容的 Linux 6.19 至 7.0.13 会被拒绝。Engine 内核需低于 6.19 或至少为 7.0.14。成功只输出不含主机身份和路径的 JSON，并包含实际 Docker 内核版本。开发机可以阅读和验证 Compose，但不通过预检就不属于正式生产支持范围。

该拓扑不是高可用方案。正式对外服务前仍必须完成客户环境的 TLS 入口、备份恢复、远程 Runtime Target 和故障演练；缺少这些证据时按 pre-release 使用。

## 准备发行制品

从同一个正式 Release 下载：

- `owndock-community_<version>.tar.gz`；
- `COMMUNITY_SHA256SUMS`；
- `COMMUNITY_SHA256SUMS.sigstore.json`；
- `CONTAINER_IMAGES.txt`；
- `CONTAINER_IMAGES.sigstore.json`；
- `COMMUNITY_COMPATIBILITY_amd64.txt`；
- `COMMUNITY_COMPATIBILITY_arm64.txt`；
- `generate-container-manifest`；
- `generate-community-package`；
- `generate-production-attachment-manifest`；
- `generate-production-evidence`；
- `generate-production-report`；
- `generate-release-checksums`；
- `verify-production-evidence`；
- `verify-community-release`；

先使用精确 Tag 的 Release 工作流身份离线验证 `COMMUNITY_SHA256SUMS.sigstore.json`，再校验安装包、`CONTAINER_IMAGES.txt` 和两份原生架构兼容报告的 SHA-256。兼容报告记录精确前后版本、Server digest、commit、内核和 Docker Engine；`result=baseline` 表示首个版本不存在可比较的上一版，不能解释为相邻升级已经验证。下面的 `<tag>` 必须替换为正在安装的完整 Tag，例如 `v0.1.0`：

```bash
cosign verify-blob COMMUNITY_SHA256SUMS \
  --bundle COMMUNITY_SHA256SUMS.sigstore.json \
  --certificate-identity \
    "https://github.com/owndock/owndock/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --offline
sha256sum --check COMMUNITY_SHA256SUMS
./verify-community-release "${tag#v}" .
tar -xzf "owndock-community_${tag#v}.tar.gz"
```

必须先用独立安装且受信任的 Cosign 验证校验和，再由 `sha256sum` 验证下载的脚本自身，之后才能执行 `verify-community-release`。验证器会再次离线校验两个 Sigstore bundle，并拒绝缺项、额外 checksum 项、可变镜像引用、未知镜像仓库、重复镜像、版本或架构不匹配的兼容报告。`generate-community-package`、`generate-container-manifest`、`generate-production-report`、`generate-production-attachment-manifest`、`generate-production-evidence`、`generate-release-checksums` 和 `verify-production-evidence` 都进入同一精确签名清单；社区打包器只归档固定的 Git `HEAD` 文件并生成不可覆盖、同步落盘的确定性压缩包，容器工具固定校验五个仓库的独立 digest 文件并生成不可覆盖的 `CONTAINER_IMAGES.txt`，随后三个工具依次生成结构化生产报告、审阅附件清单和最终生产证据封包，checksum 工具以固定描述符双流式散列精确社区制品集合，最后一个工具复核最终生产封包。稳定 Release 额外附带并签名生产证据封包与复验回执，pre-release 不应包含生产认证声明。

解包后，继续按[社区版发布候选门禁](release-readiness.md)验证容器清单和目标镜像签名，再从清单复制 `ghcr.io/owndock/owndock@sha256:...`。不要把 SemVer tag 或 `latest` 写入实际部署配置。

当前社区安装是联网 Registry 模式：首次安装和升级需要能够按 digest 访问 GHCR，并拉取 Compose 固定的 MongoDB 官方镜像。安装包不内嵌 OCI image layer；Sigstore 的离线验签只表示验证过程不访问签名服务，不等于可以在完全隔离网络中安装。受支持的私有镜像同步、签名重新绑定和完整 air-gapped 介质属于后续商业交付范围。在该能力正式发布前，不要手工改写镜像仓库后仍宣称符合社区兼容报告。

## 生成安装 Secret

在只允许管理员访问的本机目录运行：

```bash
install -d -m 0700 /srv/owndock/secrets
sh deploy/prepare-community-secrets.sh /srv/owndock/secrets
```

脚本使用 OpenSSL 生成 MongoDB 内部认证 keyfile、相互独立的 root/应用/备份恢复密码、一次性 bootstrap token、应用连接 URI 和 Database Tools 配置。Server 只使用 `owndock` 数据库的 `readWrite` 用户；备份恢复使用不具备 root 权限且不会挂载到 Server 的 `backup`/`restore` 操作身份。所有文件都是 `0400`，脚本发现任何同名文件都会停止，不会轮换或覆盖现有安装的身份。

把下面的非秘密路径和已验签镜像引用放入管理员 Shell 或权限为 `0600` 的 Compose env 文件：

```bash
export OWNDOCK_SERVER_IMAGE='ghcr.io/owndock/owndock@sha256:<verified-digest>'
export OWNDOCK_HTTP_PORT='8000'
export OWNDOCK_MONGODB_KEYFILE_PATH='/srv/owndock/secrets/mongodb-keyfile'
export OWNDOCK_MONGODB_ROOT_USERNAME_PATH='/srv/owndock/secrets/mongodb-root-username'
export OWNDOCK_MONGODB_ROOT_PASSWORD_PATH='/srv/owndock/secrets/mongodb-root-password'
export OWNDOCK_MONGODB_APP_PASSWORD_PATH='/srv/owndock/secrets/mongodb-app-password'
export OWNDOCK_MONGODB_TOOLS_PASSWORD_PATH='/srv/owndock/secrets/mongodb-tools-password'
export OWNDOCK_BOOTSTRAP_TOKEN_PATH='/srv/owndock/secrets/owndock-bootstrap-token'
export OWNDOCK_MONGODB_URI_PATH='/srv/owndock/secrets/owndock-mongodb-uri'
export OWNDOCK_MONGODB_TOOLS_CONFIG_PATH='/srv/owndock/secrets/owndock-mongodb-tools.yaml'
```

这些变量只包含路径和公开镜像引用，不包含密码、Token 或 URI 正文。不要把 Secret 内容放入命令行、`.env`、Git 或工单。

## 启动

先检查最终 Compose，不启动容器：

```bash
docker compose -f deploy/community.compose.yaml config --quiet
```

再启动并确认就绪：

```bash
docker compose -f deploy/community.compose.yaml up -d
curl --fail --silent http://127.0.0.1:8000/livez
curl --fail --silent http://127.0.0.1:8000/readyz
```

需要产品内的指标、日志和 Trace 页面时，先验证发布包附带的不可变可观测性镜像锁和组件配置，再叠加私网 Overlay：

```bash
export OWNDOCK_LOGS_RETENTION='720h'
export OWNDOCK_METRICS_RETENTION='720h'
export OWNDOCK_TRACES_RETENTION='720h'

sh deploy/verify-observability-images.sh
docker compose \
  -f deploy/community.compose.yaml \
  -f deploy/observability.compose.yaml \
  config --quiet
docker compose \
  -f deploy/community.compose.yaml \
  -f deploy/observability.compose.yaml \
  up -d
```

这会启用固定版本的 Prometheus、Loki 与 Tempo，并让 Server 使用 `community.observability.config.yaml`。三项保留期变量同时传给 Provider 与 OwnDock 查询边界，使用 Go duration 格式，允许 `1h` 至 `2160h`；省略时均为 `720h`。降低保留期前必须先确认容量、审计与备份要求，Provider 删除的数据无法通过放宽 API 查询窗口恢复。SLO 窗口超过指标保留期时会明确返回保留期不足，不会把部分窗口算成健康。它们只加入 Compose 私网，不映射宿主机端口。默认本地卷适合评估和小规模试用，不等同于生产对象存储、备份恢复或容量认证；新建生产环境按[可观测性对象存储](observability-object-storage.md)叠加 S3 Overlay，正式声明的边界见[产品可观测性栈](product-observability-stack.md)和[支持与认证矩阵](support-matrix.md)。

告警通知只在 MongoDB 保存 `secret://<alias>`。例如 `secret://slack` 从 Server 进程环境读取 `OWNDOCK_ALERT_SLACK_ENDPOINT`；值应由部署平台的 Secret 注入提供，不要写入 `.env`、Compose 文件、Git 或命令行历史。Slack 类型仅接受 `hooks.slack.com/services/...` 或 `hooks.slack-gov.com/services/...`，不使用额外 HMAC。通用签名 Webhook 仍可使用同一别名的 `OWNDOCK_ALERT_<ALIAS>_SIGNING_SECRET`，并通过 challenge echo 验证。

邮件渠道把 `OWNDOCK_ALERT_<ALIAS>_ENDPOINT` 解析为单个收件邮箱，并使用安装级 SMTP 配置：`OWNDOCK_ALERT_SMTP_ADDRESS`（必须含端口）、`OWNDOCK_ALERT_SMTP_FROM`、可选 `OWNDOCK_ALERT_SMTP_USERNAME` 与配套 `OWNDOCK_ALERT_SMTP_PASSWORD_FILE`，以及 `OWNDOCK_ALERT_SMTP_TLS_MODE=starttls|implicit`（默认 `starttls`）。不支持明文 SMTP；密码只能从有界普通 Secret 文件读取，不接受命令行或 API 输入。SMTP 地址、发件人或用户名变化后，已有渠道会拒绝投递，直至重新测试。所有渠道创建后默认停用；Slack 和邮件会发送一条可见测试消息，确认送达后才能启用。

PagerDuty 渠道把 `OWNDOCK_ALERT_<ALIAS>_ENDPOINT` 解析为 32 位字母数字 Events API v2 路由密钥。OwnDock 只向固定的 `https://events.pagerduty.com/v2/enqueue` 发送该密钥，不接受自定义 PagerDuty 目标，也不使用额外 HMAC。验证会创建一条标明 OwnDock 测试的可见事件并立即用同一 `dedup_key` 恢复；确认 PagerDuty 中可见后再启用。正式告警用 Project 与 Incident 派生的稳定 `dedup_key`，`opened` 触发、`recovered` 恢复同一事件。路由密钥变化后必须重新验证。

Microsoft Teams 渠道使用 Teams **Workflows** 中“收到 Teams Webhook 请求时”生成的 URL，而不是正在退役的 Microsoft 365 Connector。把完整 URL 作为 `OWNDOCK_ALERT_<ALIAS>_ENDPOINT` 注入 Secret；OwnDock 只接受端口 443、微软官方 `*.logic.azure.com` 或 `*.environment.api.powerplatform.com` 域名、固定 Workflow 路径以及 `api-version`、`sp`、`sv`、`sig` 四个签名参数。通知使用不含动作按钮的 Adaptive Card，测试会发送一张可见卡片，确认送达后才能启用。Workflow URL 变化后必须重新验证；为避免负责人离职导致流程失效，应按 [Microsoft 的 Workflows 指引](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook) 配置共同所有者。

需要内置 OCI Registry 时，先验证发布包内固定的 Distribution/Caddy 镜像和实际配置，再按[内部 OCI Registry](internal-registry.md)生成独立签名材料并叠加 Registry Compose：

```bash
sh deploy/verify-registry-images.sh
```

默认 Registry 同样只适合本机单副本；生产环境必须使用 HTTPS 和共享对象存储，并完成签名密钥重叠轮换以及 Registry 存储与 MongoDB 同一恢复点的演练。不要把数据库备份误认为已经包含镜像层、manifest 或上传状态。正式 Release 安装包包含 Registry 基础 Compose、TLS/S3 Overlay、固定镜像锁、Caddy/Distribution 配置、签名初始化/轮换脚本和本手册引用的 Registry 文档，不需要回到源码仓库补文件。

初始化容器只负责幂等建立 `rs0` 并等待 Primary；Server 在它成功退出后启动，再执行版本化 MongoDB migration。MongoDB 没有映射宿主机端口，Server HTTP 只绑定 `127.0.0.1`。对外访问必须经过显式 HTTPS 反向代理，并按[产品 API 入口保护](ingress-protection.md)设置可信代理 CIDR。

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant V as Signature Verification
    participant K as Keyfile Init
    participant M as MongoDB 8.3.13
    participant I as Replica Set Init
    participant S as OwnDock Server
    participant P as HTTPS Reverse Proxy

    A->>V: 验证容器清单与 image digest
    A->>K: docker compose up
    K->>K: 复制 keyfile，设置 999:999 / 0400
    K-->>M: keyfile volume ready
    M->>M: 启动 auth + rs0
    I->>M: 幂等 rs.initiate
    M-->>I: Primary writable
    I->>M: 建立并验证最小权限应用用户
    I-->>S: completed successfully
    S->>M: Ping + versioned migrations
    M-->>S: ready
    S-->>P: /readyz = 200
    P-->>A: HTTPS API ready
```

## 首次 Bootstrap

从 `owndock-bootstrap-token` 文件通过安全方式读取 token，并调用 OpenAPI 中的 `POST /api/v1/auth/bootstrap`。不要把 token 直接写入共享 Shell history。成功后数据库会拒绝任何第二次 bootstrap；该文件仍应像其他安装 Secret 一样保管，不能公开或提交。

## 备份

首发单节点基线采用保守的停写逻辑备份。先停止 Server，确认没有外部 Worker 写入，再执行仓库提供的备份命令：

```bash
docker compose -f deploy/community.compose.yaml stop server
install -d -m 0700 /srv/owndock/backups
sh deploy/backup-community.sh \
  "/srv/owndock/backups/owndock-$(date -u +%Y%m%dT%H%M%SZ).archive.gz"
```

脚本拒绝覆盖已有文件、拒绝 Server 仍在运行或 MongoDB 未运行的状态，只导出 `owndock` 数据库，并生成权限为 `0600` 的 SHA-256 文件。由于应用已经停写，数据库级 dump 不使用与 `--db` 不兼容的 `--oplog`。敏感 URI 只从容器 Secret 中的 Database Tools `--config` 读取，不出现在宿主机进程参数中。archive 仍包含敏感业务数据，复制离开本机前必须使用团队批准的加密工具和独立密钥加密，再存放到不同故障域。

至少记录：OwnDock 精确版本和 commit、MongoDB 版本、备份开始/结束时间、archive SHA-256、加密密钥标识和恢复演练结果。只复制 Docker volume 目录不构成支持的在线备份。

## 升级与回滚

社区版升级使用维护窗口，不承诺无停机。只允许升级到发布说明明确支持的相邻版本；开始前必须完成上面的停写备份，并保留当前已验签的 Server image digest。验证候选版本的安装包、容器清单和签名后执行：

```bash
previous_image=$OWNDOCK_SERVER_IMAGE
export OWNDOCK_SERVER_IMAGE='ghcr.io/owndock/owndock@sha256:<verified-candidate-digest>'
docker compose -f deploy/community.compose.yaml up -d --no-deps --force-recreate server
curl --fail --silent http://127.0.0.1:8000/readyz
curl --fail --silent http://127.0.0.1:8000/api/v1/meta/version
```

确认版本和 commit 都与候选清单一致，再验证 Owner 登录、核心资源读取、一次写入操作和审计记录。不要在验证完成前删除旧镜像或唯一可恢复备份。

若候选版本失败，并且该发行说明明确声明数据库 schema 可向后兼容，可在同一维护窗口切回旧 digest：

```bash
export OWNDOCK_SERVER_IMAGE=$previous_image
docker compose -f deploy/community.compose.yaml up -d --no-deps --force-recreate server
curl --fail --silent http://127.0.0.1:8000/readyz
curl --fail --silent http://127.0.0.1:8000/api/v1/meta/version
```

若发布说明没有明确允许二进制回滚，或候选 migration 已产生不兼容变更，不得直接启动旧二进制；应停止服务，按下一节把升级前备份恢复到新的空 volume，再启动旧版本。镜像回滚和备份恢复是两个不同的回退路径。

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant B as Verified Backup
    participant P as Previous Server
    participant C as Candidate Server
    participant M as MongoDB

    O->>P: 停写并完成升级前备份
    P->>B: archive + checksum + version metadata
    O->>C: 以已验签 digest 重建 Server
    C->>M: 执行允许的相邻 migration
    O->>C: ready、版本、登录、写入和审计验收
    alt 候选成功
        O->>C: 保留候选并结束维护窗口
    else 失败且 schema 向后兼容
        O->>P: 以旧 digest 重建 Server
        O->>P: 再次验收版本和关键旅程
    else schema 不允许回退
        O->>B: 恢复到新的空 volume
        B->>P: 启动备份时旧版本
    end
```

仓库的 `make test-community-integration` 会从同一 commit 构建两个带不同版本元数据的本地镜像，真实验证 Compose 的升级、数据保持和回滚机制。它不等同于相邻正式发行版 schema 兼容证明；正式 Tag 仍必须用当前版和上一版签名制品重跑本节旅程。

## 恢复演练

恢复必须在隔离环境先验证：

1. 使用同一 MongoDB major/FCV 创建空 Replica Set；
2. 保留原备份，创建新的空数据 volume，禁止直接覆盖唯一副本；
3. 停止 OwnDock Server 和所有 Worker；
4. 校验、解密出权限为 `0600` 的临时 archive 和同名 `.sha256`，然后只对新建的空数据库执行：

   ```bash
   export OWNDOCK_RESTORE_CONFIRM=empty-owndock-database
   sh deploy/restore-community.sh \
     /srv/owndock/restore/input.archive.gz \
     /srv/owndock/restore/input.archive.gz.sha256
   unset OWNDOCK_RESTORE_CONFIRM
   ```

   脚本会再次校验 SHA-256，并在 Server 运行、MongoDB 停止、目标存在任何非系统 collection 或输入可被组/其他用户写入时拒绝恢复；它不使用 `--drop` 覆盖现有数据；
5. 使用 `docker compose -f deploy/community.compose.yaml up -d --no-deps server` 启动与备份相同版本的 Server，让 migration 检查现有 schema；
6. 验证 `/readyz`、Owner 登录、Project/Release/Deployment、审计、Agent 身份和 Runtime Target；
7. 再升级到目标版本并重复关键旅程；失败时丢弃恢复环境，不能反向修改原备份。

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant S as Server and Workers
    participant B as Encrypted Backup
    participant M as New Empty Replica Set
    participant R as Restore Validation

    O->>S: 停止写入并确认无活跃 Worker
    O->>B: 停写后 mongodump --db owndock --archive --gzip
    O->>B: 加密、SHA-256、异故障域保存
    O->>M: 创建隔离的空 Replica Set
    B->>M: 校验 checksum 后仅恢复到空数据库
    O->>S: 启动备份时相同版本
    S->>M: schema/migration 检查
    R->>S: ready、登录、资源、审计和 Agent 验证
    alt 验证失败
        R-->>O: 保留证据并丢弃恢复环境
    else 验证成功
        O->>S: 灰度升级到目标版本
        R->>S: 重复关键用户旅程
    end
```

只有实际恢复成功且恢复时间满足团队目标，才可以把“存在备份”视为可恢复能力。

## 加密备份与异地取回

安装 restic，演练使用 0.20.0。由备份管理员在独立主机上准备仓库。支持 SFTP、HTTPS REST 和 S3 HTTPS。生产仓库应启用追加写入或不可变保留。将仓库密码和恢复凭证保存在备份主机之外。部署机只需读取权限为 0400 或 0600 的密码文件。不要在 URL 中写入密码。

```sh
export RESTIC_REPOSITORY=sftp:backup-host:/srv/restic/owndock
export RESTIC_PASSWORD_FILE=/run/secrets/owndock-restic
restic snapshots
sh deploy/offsite-community.sh push /srv/owndock/backups/example.archive.gz
```

对于已有业务的小型云主机，优先使用独立的 SFTP 账号与备份目录，无需在接收端安装 restic 或数据库。先检查可用磁盘空间、配额和带宽。加密和解密均在运行脚本的主机进行。脚本对 SFTP 使用单连接，上传和下载默认各限 512 KiB/s。可通过 `OWNDOCK_SFTP_KIB_PER_SECOND` 设置正整数。首次连接前请通过云控制台核对 SSH 主机指纹。普通 SFTP 账号可能有删除权限，另行设置独立快照或不可变备份以防误删。

只对全新空仓库初始化一次。上传脚本只接受已有的数据库归档及其同名 .sha256 文件。先按上文停写并完成一致性备份，恢复服务后再上传。请记录输出中的完整 snapshot_id，并在独立恢复机上使用相同仓库配置取回。

```sh
restic check --read-data
sh deploy/offsite-community.sh fetch "$SNAPSHOT_ID" example.archive.gz /srv/restore/new
```

目标目录必须尚不存在。校验成功后使用上文的空库恢复步骤。不要将归档覆盖到在线数据库。镜像仓库、业务存储卷、证书和外部密钥需要另行备份。测试时仅允许将明文 HTTP 传输用于本机回环接收器。

在独立测试仓库设置 `OWNDOCK_TEST_OFFSITE=1` 后执行 `make test-community-integration`，可将加密上传和取回接入双副本故障与空卷恢复演练。演练会创建合成项目，停止一个 API 实例，通过另一个实例继续写入。设置 `OWNDOCK_TEST_FAILOVER_PROXY=1` 可增加同一入口的 Caddy 流量切换验证。这两项测试均在隔离容器执行，真实跨主机负载均衡和机房中断仍需单独演练。
