# 本地运维功能与验收范围

## 生产审批

新建生产部署、重试、回滚会进入 pending_approval。Worker 不会领取待审任务。由另一名项目维护者或组织所有者复核，批准时重新校验目标和发布策略。拒绝会终止这次部署。批准、拒绝和撤销各有审计事件。已入队的历史任务不会被重新标为待审批。自动部署只允许开发环境。生产环境至少需要两个不同的账号完成申请和批准。

## 容器控制

项目维护者和组织所有者可启动、停止或重启受管容器。先升级 API，再升级 Agent。节点须在线并具备 deployment.activate 和 deployment.retire 权限。API 通过双向 TLS 下发命令，无需访问 Docker 套接字。Agent 校验完整容器 ID、部署归属和当前容器名，拒绝操作候选容器和回滚副本。停止单实例会中断服务，列表在下一次采集后刷新。

## 群告警

飞书、钉钉、企业微信使用群机器人文本消息，支持触发和恢复。在服务端设置 OWNDOCK_ALERT_TEAM_ENDPOINT 为机器人 HTTPS 地址，在页面填 secret://team。使用无需额外签名的机器人，如配置关键词需允许 OwnDock。点击验证会真实发一条测试消息。测试环境使用模拟响应，不包含真实群组或凭据。

## 镜像清理

在项目的「镜像仓库 → 标签清理策略」设置每个仓库保留的标签数和最小天数，预览后勾选确认。手动预览只在当前浏览器记住参数。点击「按上方规则定时清理」并确认后，服务端按 UTC 整点每日执行，浏览器关闭后仍生效。默认关闭，建议避开推送时段。页面显示当前策略、下次执行时间和上次结果。失去授权会自动暂停，维护者可重新确认启用。只检查内置仓库最近 100 条推送，每批最多 20 个标签。保留 latest、stable、prod、production 和已登记制品的引用。外部仓库不受影响。

使用 Distribution 3 的按标签删除接口，保持全局清单删除关闭。每次删除前检查摘要，删除后确认标签已消失。仓库未必支持原子条件删除，清理时应暂停同名标签推送。标签删除不回收镜像层，仍可按摘要拉取。推送历史和审计记录保留。

离线垃圾回收仅支持本地 Docker 命名卷、指定版本 Distribution 3 的文件存储。先备份、停止所有写入和仓库，再用已停止的仓库容器名运行以下命令。保留所有清单，包括无标签但仍可能用于回滚的镜像。

```sh
sh deploy/registry-gc.sh preview "$REGISTRY_CONTAINER"
sh deploy/registry-gc.sh apply "$REGISTRY_CONTAINER"
```

## 社区版基础服务安装与升级

单机版包含 Web、API、MongoDB 和独立运维服务，面向单组织。运维服务使用内部网络和独立数据卷，运行时无需源码目录、Vite、宿主机 Python、Docker 套接字、SSH 别名或个人登录会话。原有演示环境继续使用原来的运维进程。安装器不会接管已有的其他 Compose 项目。

### 制作安装目录

在构建机上执行 Web 仓库的 `npm run build`，再从后端仓库执行以下命令。输出目录必须是新目录。将整个目录作为一个版本分发，保留执行权限。安装端会校验 SHA256SUMS，分发渠道和镜像仍须单独验签。

```sh
deploy/package-community.sh ../owndock-web/dist /tmp/owndock-release
```

### 在服务器安装和升级

按社区安装说明准备 Ubuntu 24.04、Docker Engine 29.6.1、支持 !reset 和 --exit-code-from 的 Compose、curl、OpenSSL 和 sha256sum。使用包含同版本 Web 支持的已验签镜像摘要。每个版本都解压到独立的永久目录，运行时会只读挂载其中的文件。默认端口为 8000，只监听回环地址。使用反向代理时，安装命令可通过 OWNDOCK_PUBLIC_ORIGIN 传入实际 HTTPS 来源，不含路径。

```sh
sudo /opt/owndock/v1/communityctl install /srv/owndock "$VERIFIED_IMAGE"
sudo /opt/owndock/v2/communityctl upgrade /srv/owndock "$NEXT_VERIFIED_IMAGE"
```

安装后访问 `/setup`，使用服务器上 `/srv/owndock/secrets/owndock-bootstrap-token` 中的一次性令牌创建管理员。请勿将令牌发到群聊。组织所有者在「设置 → 系统配置中心」修改备份开关、间隔、保留数量与磁盘阈值。等到显示「已生效」后，在「备份与平台健康」查看任务。多个组织共用数据库时会停止开放这些操作。

自动、手动备份均为在线逻辑备份，保存在本机 ops-backups 卷，不保证跨集合时间点一致性。调低保留数量后，下一次成功备份才会清理旧快照。恢复验证会核对摘要并在运维容器内启动临时数据库，检查组织及用户，结束后删除临时库。预留足够的磁盘和内存。该操作不会覆盖运行中的数据库。本机数据库快照不包含 Registry 镜像和业务卷。外部告警、应用采集端和跨主机任务需单独配置。

升级前停止外部写入和 Worker，确认备份任务结束和磁盘充足。安装器停止 API，生成带摘要的数据库归档，切换服务并核对 Web、API、运维容器与镜像。归档保存在状态目录的 backups 下，独立于策略保留数量。失败后检查日志与数据库迁移状态再按恢复手册处理。请另行加密保管密钥和归档。

### 完整安装

Ubuntu 24.04 启用用户命名空间限制时，候选安装器会为无特权 BuildKit 加载独立的 AppArmor 配置。请先安装提供 apparmor_parser 的 apparmor 软件包。配置保存在 /etc/apparmor.d/owndock-buildkit，仅构建容器使用。若该路径已有不同内容，安装会停止，保留原文件。无需关闭主机全局限制。卸载最后一个使用该配置的构建节点后，可用 sudo apparmor_parser -R /etc/apparmor.d/owndock-buildkit 卸载策略，再移除该文件。

默认安装基础版。完整安装还包括 Git 构建节点、受限出站网关、双向 TLS BuildKit、Distribution Registry、Loki 和 Prometheus。准备三个已经验签的镜像摘要，仓库分别为 ghcr.io/owndock 下的 owndock、owndock-build-worker 和 owndock-egress-gateway。安装端需要 OpenSSL 3。构建目录和缓存使用有容量上限的内存文件系统，重启后重新构建缓存。请为数据库、构建和日志写入预留内存与磁盘。

```sh
sudo env OWNDOCK_PROFILE=full \
  OWNDOCK_BUILD_WORKER_IMAGE="$VERIFIED_WORKER" \
  OWNDOCK_EGRESS_GATEWAY_IMAGE="$VERIFIED_GATEWAY" \
  OWNDOCK_REMOTE_DIR=/etc/owndock/restic \
  /opt/owndock/v1/communityctl install /srv/owndock "$VERIFIED_IMAGE"
```

不使用远端备份时省略 OWNDOCK_REMOTE_DIR。启用时须提前初始化独立的 Restic 仓库。目录内 repository 保存单行 rest:https:// 开头的仓库地址，password 保存仓库口令，文件权限为 0400 或 0600。私有 CA 可放在 ca.crt。不要把这些文件打进安装包。上传服务每 30 秒扫描当前本地快照，校验摘要后加密上传。失败会重试，超过本地保留范围且尚未上传的快照可能丢失。远端保留与清理由仓库管理员负责。网页上传数量按当前本地快照的成功上传记录计算，不能代替定期恢复验证。

升级使用新版本目录和三个对应的镜像摘要，将 install 改为 upgrade。安装模式、端口和远端目录会沿用。停止交付写入并等待构建结束再升级。成功后在「设置 → 平台与版本」查看近期 20 条成功记录。完整记录保存在状态目录的 releases 文件。升级前数据库归档不含镜像、监控数据、策略卷和安装密钥，请分别备份。升级后检查原项目、镜像摘要、监控查询和备份状态。

### Registry HTTPS 和 Git 凭证

默认 Registry 仅监听回环地址。使用 HTTPS 时，在完整版安装命令中同时传入以下环境变量。升级会沿用安装记录。

- `OWNDOCK_REGISTRY_DOMAIN` 为专用域名，不含协议和路径。需要预先配置 DNS 和证书。
- `OWNDOCK_REGISTRY_TLS_DIRECTORY` 为绝对目录，包含 tls.crt 证书链和 tls.key 私钥。私有 CA 额外提供 ca.crt。脚本检查证书域名、过期时间和密钥匹配。
- `OWNDOCK_REGISTRY_TLS_BIND` 默认 127.0.0.1:443。公网部署应明确指定获准监听的地址，并核对防火墙。外部客户端通过 HTTPS 443 访问。内部构建节点使用同域名和相同证书。
- `OWNDOCK_CI_CREDENTIALS` 为受保护的凭证目录。文件名示例为 OWNDOCK_GIT_DEMO_TOKEN、OWNDOCK_WEBHOOK_DEMO_SECRET 和 OWNDOCK_REGISTRY_DEMO_PASSWORD，权限 0400 或 0600。项目内对应 secret://demo。只向受信任的单组织提供这些别名。使用最小权限的仓库凭证。初始化时复制到受限卷，轮换后需重新执行初始化。内置短期推送凭证过期后需重新签发和更新，不能当作长期机器人密码使用。

Webhook 需通过单独的 HTTPS 入口将 POST 请求转发至项目创建的钩子路径，保留原始请求体、事件、签名和投递编号。不要公开初始化接口。部署到业务环境仍需注册有权限的 Agent，并为流水线指定开发环境及部署目标。

### 在线升级及失败恢复

将对应版本的已验签 Web 与部署文件放入独立目录。使用 Cosign 和 `community-online /srv/owndock 版本号` 获取官方发布的镜像清单与签名。脚本检查 GitHub Actions 工作流身份、标签和各镜像签名。获取或验签失败时不停止现有服务。脚本还会验证同版本 Web 镜像清单和镜像签名。从未启动的容器提取静态文件，逐一比对本地 Web 包。直接调用 communityctl 时仍须由调用者事先验签。

保留上一版部署目录和 Docker 镜像。已记录 active-base 的同模式安装，在备份成功后切换失败会停止候选服务，比较升级前后的 schema_migrations 集合。迁移记录相同才尝试恢复旧镜像、配置和 Web，随后进行就绪检查。迁移记录不同、旧包不可用或恢复失败时保留 recovery.pending，需人工核对数据后再恢复。迁移记录相同不能证明所有数据都向后兼容。不会自动覆盖数据库。早期版本首次升级没有 active-base，需要准备人工恢复方案。

### 隔离验收

使用两个已构建的本地集成镜像和一个空闲的高端口。脚本创建独立项目，验证策略冲突、自动和手动备份、保留数量、恢复、升级和校验值。结束时停止测试服务，保留测试卷和临时状态目录供排查。

```sh
python3 deploy/community-ops-integration.py /tmp/owndock-release/communityctl owndock-community-integration:before owndock-community-integration:after 19850
```

Docker Desktop 的 7.0.14-linuxkit 内核已用固定摘要的 MongoDB 8.3.13 和 FCV 8.3 通过隔离验证。开发和演示数据库保持原状。生产支持范围见[支持矩阵](support-matrix.md)。

### 故障和恢复验证

- 运行 `make test-integration`。三节点副本集在资源清单更新期间停止主节点。新主节点应保留告警评估和通知的租约。测试用逻辑时间检查租约到期前拒绝接管、到期后允许接管，旧执行者不能提交结果。最后检查事务写入和资源清单发布。
- 运行 `make test-community-integration`。两个 API 实例连接同一数据库，第二个实例使用第一个实例创建的会话。强制停止第一个实例后，由第二个实例创建测试项目。回退应用、停止写入、备份、重建空卷并恢复，再登录检查项目 ID 和名称。
- 设置 `OWNDOCK_TEST_FAILOVER_PROXY=1` 可用同一个 Caddy 入口验证流量接管。测试核对故障前后的上游地址、同一会话的有效性和写入结果。设置 `OWNDOCK_TEST_OFFSITE=1` 可验证加密仓库取回和空库恢复，详见[社区安装](community-installation.md)。这两项已在同机隔离环境通过。跨主机流量切换、异地备份可恢复性和生产恢复时间仍需在授权环境验证。数据库归档不包含镜像仓库、业务卷和外部密钥。

### 群机器人投递验证

`go test ./internal/modules/alerting/data -run '^TestChatHTTPSLifecycle$' -count=1` 使用本地 HTTPS 接收器检查三个渠道的请求格式、告警触发、恢复和限流响应。

实发演练仅用于已授权的测试群。通过进程环境安全注入 `OWNDOCK_ALERT_CHAT_SANDBOX_ENDPOINT`，不要把地址写入命令行、仓库或测试报告。下列命令会发送三条消息。渠道可选 feishu、dingtalk 和 wecom。

```sh
OWNDOCK_CHAT_SANDBOX_KIND=feishu OWNDOCK_CHAT_SANDBOX_SEND=verify-open-recover \
  go test ./internal/modules/alerting/data -count=1 -run '^TestChatRobotSandboxIntegration$'
```

通过代表机器人接口已接受三次请求，不能证明群成员已读。演练不会创建持久告警渠道。

### 单台远程主机演练范围

使用独立测试数据库，通过 SSH 隧道和仅监听回环地址的临时 API 验证跨主机会话。关闭本机 API 后，远程副本沿用已登录会话创建项目。重新启动本机 API，关闭远程副本，再核对项目 ID 和名称。远程进程以非特权账号运行，内存上限 256 MiB，CPU 上限 0.4 核。此次测试共用本机数据库，没有模拟整台数据库主机掉线。同入口自动切换另由本机 Caddy 演练覆盖。

备份演练将隔离社区实例的合成数据加密后通过 SFTP 上传至独立主机，再按快照 ID 取回，校验后恢复到空卷。恢复检查包括登录、项目 ID 和名称。演示环境的自动备份见下文。仓库口令须单独保管，避免源主机丢失后无法解密。

## 演示环境的备份与平台健康

在演示组织中用所有者登录，打开「备份与平台健康」。API 进程读取 OWNDOCK_OPS_ORG 和 OWNDOCK_OPS_DIR。后者指向安装目录下的 ops 私有目录。GET /api/v1/ops-center 读取最近 50 条任务和健康状态。POST 接受 backup，或 restore 与列表中成功备份的完整快照编号。恢复验证只使用随机命名的临时库，完成后清除。服务离线 90 秒后停止接受任务。

deploy/ops-worker.py 用于 macOS 单组织演示环境。从安装目录加载 aliyun-dr/env.sh 后执行，依赖 Python 3、Docker、restic、state 中的组织编号以及 feishu-demo.secret。工作目录和密钥文件分别使用 0700、0600。升级时等待备份结束，替换 ops/worker.py，重启 local.owndock.ops。定时任务每 24 小时备份 owndock_demo，失败一小时后重试。每份新快照自动恢复到临时库，校验组织编号和应用，并统计组织、应用、构建、部署记录。手动备份会重置计时。新快照包含数据库、两个本地 Registry 的数据目录和本地及阿里云受管卷。旧快照仍可单独恢复数据库。独立的密钥文件、日志和非受管卷不在范围内。应另行保管仓库密码和应用密钥。

local.owndock.aliyun 在登录后建立 SSH 反向隧道。远端只在回环地址监听 39871 和 5000，分别转发到本机 Agent 双向 TLS 接口 18443 和 Registry 代理 15098。远端使用 deploy/owndock-remote-agent.service，已启用部署、容器控制和库存查询，未开启宿主机终端。Docker 组能操作宿主机，请仅向可信 Agent 授权。电脑休眠或退出登录期间控制端不可用。恢复后检查节点在线状态及最近心跳。

健康检查连续失败三次后向飞书发消息，恢复时再发一次。CI/CD 从组织审计事件读取阶段并合并同一任务的相邻通知。SQLite 保存发送队列和事件游标。机器人拒绝消息时会重试，发送后本地确认前若进程退出可能重复。监控任务与本机同时离线时不能即时告警。


## 保留策略与恢复范围

只清理本机任务记录中有成功恢复验证、远端标签唯一且为 owndock-demo-auto 的快照。按 UTC 保留最新 7 份及最近 4 个有备份的自然周、最近 3 个有备份的自然月各自最新的一份，重复快照只计一次。远端缺失验证记录中的任一快照时暂停删除。共享 restic 仓库只删除过期快照索引，压缩回收未引用数据块需另行安排维护窗口。禁止把同一仓库的密码只存放在被备份的主机上。

在线归档按顺序读取数据目录。持续写入的数据库卷需先做应用级一致性备份。校验包含归档摘要、镜像数据块摘要和临时 MongoDB 恢复，不会直接覆盖在线 Registry 或业务卷。阿里云源卷和备份仓库在同一台主机，阿里云整机损坏仍需另一个存储位置。未启用通用远端目录读取。

本机、Docker、构建临时盘和阿里云仓库分区连续三次达到 85% 或无法读取时通过飞书通知。恢复时再次通知。BuildKit 临时盘容量独立于宿主机。跨架构 Go 服务使用 BUILDPLATFORM 选择构建环境，并通过 TARGETARCH 指定目标架构，避免依赖模拟器。验收应用通过远端容器网络内的 8080 端口检查，未开放公网应用端口。

## 开发环境的多服务部署

在项目部署页点击「多服务部署」。用已有的应用名和完整镜像摘要填写 services。同一摘要对应多个版本时，用 x-owndock-release 指定版本 ID。最多 20 个服务，depends_on 支持名称列表。预览后提交，后台按顺序等待每个服务部署成功。MongoDB 的 compose_jobs 保存任务进度，服务重启后继续。相同用户、项目及请求编号的重试共用一个任务。任务按步骤重新验证权限，失败后停止，之前已成功的部署继续运行。

顶层 volumes 和 networks 声明命名卷和桥接网络。可以用 name 映射实际资源名。声明 external 为 true 时使用已有受管资源，否则由有运行目标管理权限的用户创建。未指定的挂载或网络沿用该目标上次成功部署的配置，空列表表示不挂载。卷挂载路径限制在 /data 或 /mnt，支持 ro 和 rw 模式。每个服务最多挂载 8 个卷、8 个网络。不支持宿主机路径、特权模式、环境变量覆盖和从本地源码构建。

## 容器文件与资源限制

容器页的「文件与配额」仅供项目维护者和组织所有者操作。Agent 验证运行目标、部署编号、容器名及卷归属。只列出受管卷根目录的普通文件，最多 100 项，单个 UTF-8 文本文件上限 8192 字节。只读卷禁止写入。审计记录操作和容器编号，文件内容不写入审计或 Agent 结果缓存。配额修改立即作用于当前容器，重新部署时恢复版本配置。持久化配额请编辑流水线中的容器设置并重新发布。

## 完整安装接入 Agent

使用完整安装模式时，设置 OWNDOCK_AGENT_PKI_DIR 为独立目录的绝对路径。准备以下四个 PEM 文件，权限设为 0600 或 0400。CA 证书的 Key Usage 必须包含 Certificate Sign（keyCertSign）。服务端证书须由该 CA 签发，SAN 要覆盖 Agent 使用的两个连接地址。

- OWNDOCK_AGENT_CA_CERT_PEM
- OWNDOCK_AGENT_CA_KEY_PEM
- OWNDOCK_AGENT_SERVER_CERT_PEM
- OWNDOCK_AGENT_SERVER_KEY_PEM

安装程序检查证书链、密钥配对和有效期，成功后记录目录路径。升级时保留目录。请保护 Docker 数据卷和主机上的原始密钥。首次注册使用 HTTPS 9443 端口，仅接受注册令牌兑换请求。后续连接使用双向 TLS 8443 端口。两个端口都只绑定本机。远程节点通过私网 TCP 转发接入，保留端到端 TLS，避免开放管理 API。注册流程见 [Agent 接入](agent-enrollment.md)。

在线升级需要 Python 3 读取 Web 版本。若 Web 版本和目标版本不同，升级会在下载前退出。升级前请保留上一版安装目录，确认数据库备份可用。自动回退要求数据库迁移记录未变化。
