# OwnDock 双云节点

适用于两个已有 OwnDock Agent 的 Linux Docker 主机。两端各运行一个由 OwnDock 部署的无状态 HTTP 主副本。两个主副本须属于同一个项目和应用，使用不同的运行目标和相同的固定镜像 ID。服务需能直接使用镜像默认参数运行，无需环境变量、凭据、存储卷或特殊权限，使用默认 bridge 网络，容器端口 8080，根路径返回 2xx。临时副本限 100m CPU、32 MiB、64 个进程，只读根文件系统。

## 部署

在安装端配置两个可解析为实际 IPv4 的 SSH 别名。管理员通过已验证的主机密钥安装。节点之间需可直连 TCP 22，支持 ECDSA 主机密钥及 Ed25519 用户密钥。保留专用 od-peer 账号和 /etc/owndock-pair 目录给本组件。安装端运行下列命令，参数依次为程序、源节点、目标节点和应用 ID。

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /tmp/owndock-pair ./cmd/owndock-pair
python3 deploy/pair/install.py /tmp/owndock-pair SOURCE DEST APPLICATION_ID
```

安装程序会重启两端专用的 owndock-pair 服务。每端 127.0.0.1:19580 轮询健康后端。19581 只导出本机主副本，19582 通过受限 SSH 命令直达另一端。独立入口不承担公网域名或负载均衡器切换。主副本通过专用 SSH 主连接复用会话，连接不可用时仍能独立拨号。不同端口授权的其他转发不共享这个套接字。正式部署应先做负载测试。

连续三次检测不到对端且本机主副本健康时，节点从已缓存镜像启动一个临时副本。对端连续三次恢复后，回收同名且镜像、标签和容器 ID 都匹配的临时副本。网络分区可能导致双方都补建。此模式不适用于单写服务。更新镜像、环境或目标后需要重新核对配置并安装。调度器不会替代 Agent 重启原主副本。

## 跨机离线卷备份

在目标端放置经过验证的 Restic 0.18.1 到 /usr/local/bin/owndock-restic。源端仅允许显式标记 net.owndock.pair.backup=approved 的本地离线卷，不支持驱动挂载或在线数据库。备份窗口内保持卷停写。两个节点需校时并使用相同时区。

```sh
python3 deploy/pair/install_backup.py SOURCE DEST
python3 deploy/pair/volume.py SOURCE DEST APPROVED_VOLUME
```

首次安装先验证清单传输，再绑定离线卷。每天 03:15 源节点导出，03:35 目标节点拉取，校验 Restic 仓库并试恢复比对。快照包含导出的卷和调度配置，缺少业务镜像、数据库、私钥和 Agent 身份。源端暂存一份未加密归档，限专用账号读取。管理员需将目标机 /etc/owndock-pair/restic.key 单独托管并监控仓库容量。不会自动清理历史快照。

在目标机查看最近成功的时间和快照 ID，恢复到独立卷。恢复后按业务需要核对文件权限和内容，再手动切换。不会覆盖原卷。

```sh
cat /var/lib/owndock-pair/backup.status
/usr/local/bin/owndock-pair-restore SNAPSHOT_ID
```

## 监控与停用

将源和目标两个 SSH 别名按顺序写入运维工作目录 ops/pair-nodes.json 的 JSON 数组，更新并重启 deploy/ops-worker.py。运维中心通过原有所有者接口展示主副本、跨机链路、卷导出及备份校验状态。监控端离线不影响节点自治。直接检查可用 systemctl status owndock-pair 和 /var/lib/owndock-pair/status.json。

停用时先将流量移出两个入口，再分别停止 owndock-pair.service 和 owndock-pair-link.socket，停用源端 owndock-pair-stage.timer 和目标端 owndock-pair-backup.timer。核对临时副本、快照和恢复卷后再决定清理范围。

## 从流水线发布到两台主机

在应用中创建开发环境，将两台不同的 Agent 主机接入项目。打开流水线编辑器，启用自动创建版本，选择双节点部署、开发环境和两台主机。按添加顺序逐台更新。两台主机需要能拉取同一镜像。架构不同时选择 AMD64 和 ARM64 双架构。保存后用一次构建确认两个部署关联同一个发布版本。

后一台失败时，系统检查前一台是否仍在运行本次发布，并向上一个成功版本申请回滚。首次上线没有历史版本时无法恢复。生产环境仍走审批。双节点部署只负责发布顺序与失败恢复。上文的固定镜像 HTTP 入口另行配置，不能直接用于有状态应用或自动跟随新镜像。

## 控制平面与构建执行器分开部署

把 MongoDB、管理 API、Agent 接入服务和 Registry 放在控制节点。使用专用网络或受限 SSH 转发连接 Agent 和 Registry。节点安装器只保留配对、只读备份及指向本机 18443 和 15098 的指定命令密钥，遇到未知授权即停止。切换前暂停新任务，确认构建、部署、备份和迁移队列空闲。备份数据、仓库和服务配置并验证加密快照。停止旧写入端后复制最终数据，再切换连接。回退前先冻结云端写入，备份并核对切换后的增量，避免两边同时写入。

若一个私有 GitHub 仓库只能在构建机读取，可在构建机启动下列可选服务。使用权限为 0600 的随机共享密钥文件，至少 32 字节。GitHub CLI 只在构建机登录。SSH 主机密钥需事先核对。

```sh
python3 deploy/pair/worker_ref.py OWNER/REPOSITORY /path/to/ref-key
# 在另一进程建立反向转发
ssh -NT -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes -R 127.0.0.1:19846:127.0.0.1:19846 CONTROL
```

在控制端通过受保护的服务配置设置 OWNDOCK_WORKER_SOURCE_ID、OWNDOCK_WORKER_CREDENTIAL_ID、OWNDOCK_WORKER_REPO_URL 和 OWNDOCK_WORKER_REF_KEY。前三项对应同一条源仓库记录的 ID、凭据 ID 和完整仓库 URL。最后一项为上述共享密钥。仅指定仓库走此通道，服务只返回提交号。执行器离线时该仓库无法解析新版本，运行中的容器和云端 Agent 连接不受影响。其他仓库继续使用常规凭据。

## 按应用配置动态私网入口

使用已配对的两台节点，每个应用环境分配三个连续且未占用的回环端口。动态入口按组织、项目、应用、环境和运行目标匹配容器，并选择通过健康检查且切换序号最大的实例。主入口与对端出口分离，避免循环转发。仅无请求体的 GET 和 HEAD 在连接失败时重试另一个副本。

在私有目录准备 JSON，以下标识须替换成实际的 32 位小写十六进制 ID。Nodes 的键是已验证的 SSH 别名。Listen 取 20000 至 23997。入口访问仅限可信本机或 SSH 隧道。请为每个应用单独配置端口，已有端口不可复用。

```json
{
  "Organization": "ORG_ID",
  "Project": "PROJECT_ID",
  "Application": "APP_ID",
  "Environment": "ENV_ID",
  "Port": 8080,
  "Health": "/ready",
  "Listen": 20700,
  "AllowSpare": false,
  "Nodes": {"CONTROL": "TARGET_A", "PEER": "TARGET_B"}
}
```

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/od-route ./cmd/owndock-pair
python3 deploy/pair/routes.py /tmp/od-route /private/path/route.json
```

只对使用镜像默认命令、默认 bridge、无挂载、无业务环境变量且可安全并行运行的无状态 HTTP 应用开启 AllowSpare。临时副本不继承密钥、命令参数或存储。两节点断联时两侧可能分别创建临时副本。禁止用于数据库、单写服务或具有独占任务的进程。写请求失败时客户端应按业务幂等规则处理。入口配置独立于 Web 部署目标选择。

## 异地备份和人工接管

控制主机通过 od-control-backup.timer 每天 04:35 按主机时区生成全库快照和 oplog，打包控制服务文件及两个 Registry 的文件，使用 Restic 加密后通过受限 SSH 写入异地主机。远端只接收和返回加密包，保留约 14 天。回读会检查仓库、解密文件并验证归档。检查 systemctl status od-control-backup.service 和 verified-backup.json。恢复密钥须另存于独立的安全位置。数据库与 Registry 之间没有分布式快照，恢复时核对镜像摘要。备份含控制主机当前组织的受管 local 卷。在线文件副本可能跨越多次写入，数据库须另行执行一致性备份。备份不包含对端卷、监控历史、系统服务二进制和完整主机配置。

1. 确认事故范围。失去 SSH 连接本身不足以证明旧主已停止。无法确认时保留现有业务容器运行，不晋升备用库。
2. 由值班负责人确认原主已隔离，停止管理写入、构建与调度。记录隔离证据、最后成功备份时间和允许丢失的数据范围。保留原数据。
3. 在隔离环境从异地拉取指定加密包，验证校验值和快照时间。另行取得密钥，恢复到空目录。核对 MongoDB 版本，在空库回放 oplog 并验证所有集合。恢复证书和 Registry 文件，核对权限、凭据、端口和服务版本。
4. 可在实验目录放置与容器架构相同的 server、restored/db.gz、restored/services.tar，执行 bash deploy/pair/isolated-takeover.sh LAB_DIR LOGIN_FILE。测试容器无外部网络。它使用同一恢复库启动两个 API，终止实验主进程，检查备用端的既有会话和新登录。此测试不切换线上流量。
5. 负责人复核后才切换私网入口，按顺序验证登录、项目数量、Agent 重连、镜像读取、日志和部署队列，再恢复写入。切换后如需回退，先隔离新主，核对并恢复新增数据，避免两套控制面同时写入。

## Web 私网入口

在“备份与平台健康”中选择项目、应用和已部署的环境。只有组织、项目、应用和环境一致，且运行目标不同的两个节点可以配对。每对主机按需分配 21000 至 21063 共 64 个回环端口，停用后释放监听。保留 20800、20803、20806 和 20809 四个兼容入口。动态端口通过 20992 和 20993 共用受限 SSH 通道，按应用环境标识隔离。新增入口无须重启服务。通过私网代理或 SSH 转发访问。不要直接公开转发和同步端口。

管理员填写容器 HTTP 端口和无副作用的健康检查路径。健康检查需要返回 2xx。入口在健康副本间轮询，故障后剔除异常副本。只对可并行执行且无需挂载或业务环境变量的无状态镜像开启补副本。网络分区可能让两端同时补副本。数据库、独占消费者和单写任务须保留人工接管，禁止自动补副本。入口不会迁移数据，也不负责 DNS 切换。

## 现有双节点环境升级

先按前文配置双向受限 SSH、控制面备份及卷导出。以下示例从仓库根目录执行。CONTROL 和 PEER 是已校验的 SSH 别名，两个 HOST_ID 是平台主机 ID。现有安装升级二进制应逐台更新，首次安装才使用 install_fleet.py 初始化共享密钥。

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/od-fleet ./cmd/owndock-pair
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/od-events ./cmd/owndock-event-reader
python3 deploy/pair/install_fleet.py /tmp/od-fleet "$ORG" "$CONTROL" "$PEER"
python3 deploy/pair/install_set.py "$PEER" "$CONTROL"
python3 deploy/pair/install_capacity.py "$CONTROL" "$PEER" "$ORG" "$CONTROL_HOST_ID" "$PEER_HOST_ID"
python3 deploy/pair/install_jobs.py "$CONTROL" "$PEER"
python3 deploy/pair/install_events.py "$CONTROL" /tmp/od-events
python3 deploy/pair/install_seal.py "$CONTROL" "$PEER"
```

领取任务前，旧执行器须停止读取 request.json。先把旧加密仓库和专用恢复密钥分别放入控制主机 /var/lib/owndock-legacy/repository 和 /etc/owndock-pair/legacy.key，检查仓库完整性。保留原副本。在控制主机 /var/lib/owndock-control 下执行 python3 /opt/owndock-control/import_history.py，验证并导入 builder-status.json 内记录。检查旧快照恢复成功后，退役旧同步器和调度器，仅保留构建心跳。切换审批前先在控制主机私有目录运行 cloud_events.py preview，确认两端无待发送消息且飞书配置就绪，关闭旧审批轮询再启动 od-cloud-approvals.timer。确认 cloud-audit.json 有 sealed_sha256 后再停旧归档计划。保留旧归档和恢复密钥。

云端备份按回执中的时间和 SHA-256 取回指定归档，校验 Restic、数据库压缩包、配置和镜像仓库归档。恢复校验不写入在线数据库。数据库实际开库验证另行使用隔离演练。审计副本在异地 /var/lib/owndock-seals/verified 下按摘要保存，使用文件系统不可变属性保护。该属性可以由特权管理员解除，需单独监测磁盘容量。

## 有状态服务离线迁移

1. 先做数据库原生备份，停止业务写入并隔离自动重启。全部卷必须为无额外挂载参数的 Docker local 卷且带 net.owndock.pair.backup=approved。运行中挂载、符号链接、设备文件不受支持。
2. 在源主机运行 od-stage-set VOLUME_A VOLUME_B，最多八个卷。记录返回的摘要。源主机暂存文件仅保留最近一组，下一次操作会替换它。
3. 在目标主机运行 python3 /usr/local/bin/od-restore-set SHA256。校验成功后返回原卷到新卷的映射，保留数字属主，不覆盖已有卷。
4. 在隔离环境挂载新卷，核对数据库一致性和业务记录。人工确认旧主已隔离后再切换服务。若目标已经接收写入，回切前须重新同步数据。禁止在网络分区时自动晋升写主。

## 在线增量同步

源端需已启用受限卷导出，目标端已安装 Restic 并有只读导出密钥。先确认两个节点有足够空间。为源端指定一组 1 至 8 个已审批的 local 卷。可使用 net.owndock.pair.backup=approved 标签，或由管理员在源端 /etc/owndock-pair/mirror.org 写入所属组织 ID 并仅指定该组织的受管卷。

```sh
python3 deploy/pair/install_mirror.py "$SOURCE" "$DEST" "$LINUX_RESTIC" VOLUME_A VOLUME_B
ssh "$SOURCE" 'systemctl start od-mirror-source && systemctl enable --now od-mirror-source.timer'
ssh "$DEST" 'systemctl start od-mirror-pull && systemctl enable --now od-mirror-pull.timer'
```

两个任务各自每五分钟运行一次。读取源快照可能跨过一次轮询，实际延迟还取决于卷大小、写入频率和带宽。源端快照完成后更新清单，接收端只取缺少的加密对象。检查目标端 /var/lib/owndock-pair/mirror.json。控制主机的源快照时间或拉取时间超过 20 分钟会显示异常。增量仓库独立于 14 天控制面备份。每天 UTC 首次在线备份按卷组合分组清理。默认保留最近 12 个在线点，以及 24 个小时、7 天、4 周、3 个月的代表快照。规则取并集，Restic 可能额外保留最早的样本。停写快照不自动过期。源端可在 /etc/owndock-pair/mirror.retention 写入一行五个空格分隔的正整数覆盖默认值。卷组合发生变化后应复核旧组占用。

先更新源端并验证清单包含全部保留快照，再更新接收端。接收端需支持 Linux renameat2 和同文件系统硬链接。每次拉取复用已有加密对象，检查仓库结构和历史停写点，再原子交换目录。拉取失败时沿用上一份可用副本。定期检查两端剩余空间，清理期间需要额外空间。

- 在线验证可在目标端执行 python3 /usr/local/bin/od-mirror-restore verify SNAPSHOT。命令使用本地副本，源端离线仍能验证已经收到的快照。
- 计划切换前先暂停源端定时器并等待已有同步结束，完成数据库原生一致性处理、隔离写入、关闭自动重启并停止所有挂载该组卷的写入者。在源端执行 od-mirror-source fenced，记录完整摘要。出现写入者时拒绝发布最终快照。
- 目标端执行 systemctl start od-mirror-pull，核对摘要一致后执行 python3 /usr/local/bin/od-mirror-restore stage SNAPSHOT。仅允许 fenced 快照创建全新、未挂载的卷。人工核对原主隔离、应用数据和目标卷映射后方可放行流量。故障时只有在线副本的情况，需要人工验证数据并决定恢复方案，不会自动晋升。

旧 Webhook 和本地构建接收端按现有配置保留。新运维服务不读取开发机的 SSH 私钥或 GitHub 个人令牌。


### 验证控制面数据库

新备份在加密包内保存数据库、配置、镜像仓库及卷归档的 SHA-256 清单。回读时先校验指定回执和 Restic 数据，再核对清单。旧包仍按原流程验证。自动回读只验证归档，数据库回放需单独演练。

在有 Docker、预置 mongo:7.0.43-jammy 且可信的演练机执行以下命令。参数取自控制主机 cloud-jobs.json 中同一条成功备份记录。脚本通过 SSH 从控制主机读取已核验的数据库流，在无网络的临时副本集中回放 oplog，检查 owndock_demo 的项目及全部集合，退出时删除临时实例和卷。不会切换生产写入。应用自行运行的数据库仍需使用各自的原生备份。

```sh
./verify-database.sh "$CONTROL_SSH_ALIAS" "$STAMP" "$PACKAGE_SHA256"
```

### 业务数据库

控制主机的 root 在 /etc/owndock-pair/databases.json 登记本机 Docker 容器，权限 0600。每个别名对应一个备份范围。别名会显示在 Web，不能包含凭据。只登记可信镜像和当前组织的实例。不要用别名指向另一业务或复用控制库。凭据以只读文件挂入源容器，禁止把密码放在登记文件、命令参数或 Web 中。

```json
{
  "orders": {"engine":"mysql","container":"orders-db","database":"orders","scheduled":true},
  "billing": {"engine":"postgres","container":"billing-db","database":"billing","user":"backup","scheduled":true},
  "catalog": {"engine":"mongo","container":"catalog-rs","database":"catalog","scheduled":false}
}
```

- MySQL 8.4 使用容器内 /run/secrets/owndock.cnf 的 client 配置。仅支持 InnoDB，备份时暂停 DDL，账号须能读取表、触发器、事件及例程。使用单事务导出，不备份账号和全局授权。
- PostgreSQL 16 使用容器内 /run/secrets/owndock.pgpass，权限 0600，连接 127.0.0.1。pg_dump 为单库一致性快照，验证恢复跳过所有者和 ACL。扩展依赖、角色和全局对象须另行管理。
- MongoDB 7 使用容器内 /run/secrets/owndock.yaml 的本机副本集 URI。mongodump --oplog 导出整个副本集，database 仅指定要校验的库。仅登记独享副本集，不支持共享租户、单机或分片。备份期间避免重命名集合或更改权限。
- 组织所有者在运维中心的业务数据库区选择别名，提交备份或验证恢复。scheduled 为 true 时按 UTC 小时每日调度，错过时在当日补一次。历史登记默认 04:00 UTC。新快照保留 1 至 90 天，默认为 14 天。页面仅展示最近 50 条混合任务。保留对应镜像 ID 和恢复密钥的离线副本。单包受 control-store 上传限制，部署前核对临时空间与容量。
- 验证从异地按 SHA-256 拉回快照，解密并恢复到同一 Docker 主机的无网络临时容器。校验结束即销毁临时容器。已停用的源容器仍可按原登记和本地镜像验证。没有自动写入接管。备份与验证均不执行线上覆盖。
- 数据库备份由原生工具保证单库或单副本集一致性。多个数据库之间没有分布式快照。每日调度不是连续日志归档。

#### 在另一台可信 Docker 主机验证指定快照

保留数据库登记、控制主机及其恢复密钥。在演练机预置同版本的可信原生架构镜像，使用已经核对主机指纹的 SSH 别名执行下列命令。控制主机按完整摘要回读、解密和核验归档，经 SSH 将原生备份流发送到演练机的私有临时文件。回放后销毁临时数据库和文件。此路径不依赖源业务容器，仍依赖控制主机。仅在获准接收业务数据的主机执行。

```sh
python3 recover-native.py "$CONTROL_ALIAS" "$SNAPSHOT" postgres billing postgres:16-alpine
```

若要在人工确认后交付原生备份文件，用 root 在控制主机执行以下命令，选择全新的、仅恢复人员可访问的目录。仅在命令成功退出后使用归档。原生文件包含敏感业务数据，恢复前先隔离原写入端并核对备份范围。

```sh
umask 077
set -C
python3 /opt/owndock-control/recover-native.py export "$SNAPSHOT" > "$PRIVATE_DIR/database.dump"
```


### Web 登记与保留计划

组织所有者在备份与平台健康页登记控制主机上的业务容器。创建容器时设置 net.owndock.organization_id 为当前组织 ID，net.owndock.database 为引擎、库名、用户的组合，例如 postgres/billing/backup。数据库引擎使用 postgres、mysql 或 mongo。MySQL 和 MongoDB 的实际连接身份由容器内凭据文件确定。禁止登记共享控制库。提交后在任务中心检查异步结果。修改时可调整每日执行小时、自动开关和新备份保留期，已登记的源身份不能修改。云端任务每轮最多领取一个到期计划。失败任务不会当日无限重试，可手动补做。

异地主机为每份包单独记录过期时间。修改计划不追溯旧包。到期即拒绝通过恢复通道读取，每小时实际清理。飞书复用现有受限通知队列，报告登记、备份、验证的失败或中断，以及随后同一任务的恢复。只发送别名与任务类型。

### 控制主机不可用的独立恢复

事先在独立可信位置保留完整的快照 SHA-256、控制包时间戳、恢复密钥、已核对的异地主机 SSH 指纹、恢复工具和匹配的数据库镜像。演练机需要 Python 3.9+、Docker、Restic 和直达异地仓库的授权 SSH。下列命令不连接原控制主机。未指定 --output 只验证，指定后向全新目录交付解密的已核验文件。应使用加密磁盘并限制文件访问。

```sh
python3 independent-dr.py "$VAULT" "$BUSINESS_PIN" postgres:16-alpine --key "$KEYFILE" --output "$NEW_DIR"
python3 independent-dr.py "$VAULT" "$CONTROL_PIN" mongo:7.0.43-jammy --key "$KEYFILE" --stamp "$STAMP" --output "$NEW_CONTROL_DIR"
```

控制包要求包含 oplog.sha256 清单。控制库回放后仍须手动核对配置、Registry 摘要、服务证书和原主写入隔离，再决定是否启用恢复环境。工具不会自动接管域名或生产写入。

### 指定时间点恢复

pitr.py 为独立数据库实例提供显式开始和结束的日志窗口，和每日逻辑备份分开运行。使用专用私有目录，每个窗口使用新路径。归档包含敏感明文，应存入加密存储。时间为 UTC Unix 秒。源与执行机必须校时，避免在目标秒内混入多笔事务。回放在无网络的新容器内完成，输出新逻辑备份，不写入线上实例。

```sh
cd /var/lib/owndock-control
python3 /opt/owndock-control/pitr.py begin "$ALIAS" "$WINDOW"
python3 /opt/owndock-control/pitr.py finish "$WINDOW"
python3 /opt/owndock-control/pitr.py restore "$WINDOW" "$UTC_SECONDS" "$LOCAL_IMAGE" "$NEW_FILE"
```

- MySQL 8.4 需要 binlog、复制坐标读取与轮转权限，演练机安装同版本 mysqlbinlog。仅适用于独享的单应用库，要求 InnoDB，避免跨库事务和 DDL。按事件时间截断，长事务须额外核对提交边界。
- PostgreSQL 16 使用完整集群物理基线和本地 WAL，要求默认数据目录、postgres 复制权限、无外部表空间、相同架构和大版本。恢复须能读到目标之后的提交。窗口不能跨 WAL 时间线或日志编号高位，最多 64 段。
- MongoDB 7 要求专用副本集，建立基线期间暂停写入，采集窗口不得发生 oplog 覆盖或主节点切换。恢复导出指定库。
- 三种模式均需在源日志淘汰前结束窗口。窗口外、日志不全、校验失败均应停止并重新采集。使用 test-pitr.py postgres mysql mongo 在独立演练机复验。

### 持续归档和隔离恢复实例

在业务数据库计划中启用持续归档。od-recovery.timer 每轮完成后约 30 秒检查一次，约 5 分钟开始轮换。每约 24 小时建立一次基线，每约 5 分钟按游标封存新增的 binlog、WAL 或 oplog。仅已完成校验的窗口允许恢复。在 Web 中选择数据库，再选择本地时间。界面显示时区，后台以 Unix 秒校验窗口、来源及有效期。采集区间、定时快照及其保留分别计算。停用归档不会立即删除历史窗口。

业务库必须是专用、受信任的容器。控制主机在私有目录 recovery-data 保留基线和日志。请使用加密磁盘并监控空间。基线和各段日志分别通过 Restic 加密，沿控制备份 SSH 通道发送并核对摘要。未确认的部分会在下轮重试。每条链按最后一段的结束时间保留，异地包多保留一天，上限 90 天。单个加密包受接收端 1 GiB 上限约束。持续归档需要前述原生工具与权限，PostgreSQL 需 wal_keep_size 至少 64 MB 并根据写入速率提高。MongoDB 的初始备份边界出现写入时本轮将失败。归档错误通过平台告警队列报告。仅对可接受这种开销的库启用。

恢复实例使用执行节点已登记的镜像、无网络、无业务流量，最多 3 个，默认 24 小时自动回收。新版 API 和采集器均支持时，可在创建时选 1、7、14 或 30 天。Web 支持查看、启停和删除，复制实例名后可由授权管理员在主机核对数据。不要直接将恢复实例加入生产网络。接管仍需确认原主禁止写入。指定时间点超出归档时段、原镜像已被清理、WAL 不连续或缺少后续事务都可能导致恢复失败。

### 控制平面隔离接管演练

使用 independent-dr.py 将可信控制包恢复到专用私有目录下的 restored，准备同架构 server 文件和私有登录文件。执行 bash isolated-takeover.sh "$LAB" "$LOGIN" 验证同库主备 API 会话及切回，执行 bash isolated-site-drill.sh "$LAB" "$LOGIN" 验证主 API 和数据库一起不可用后的独立冷恢复。演练只在断网容器内启动，检查仓库数据摘要、控制库、登录、项目读取、备用写入和回迁。不会连接生产 Agent 或修改线上入口。演练结束后清理暂存明文文件。

### 异地增量链恢复

在备用机的 /var/lib/owndock-vault/databases 目录查找对应窗口 ID 的 .pitr 文件。将其中的摘要与受信任的回执核对后，使用独立保管的控制备份密钥和 Restic，在离线恢复机执行以下命令。输出目录必须尚不存在。按链头逐段回溯到基线，验证密文摘要、Restic 快照、原生游标和文件摘要后才会生成恢复目录。

```sh
python3 segments.py "$PIN" "$OUTPUT" --vault "$DATABASES" --key "$KEY" --restic "$RESTIC"
python3 pitr.py restore "$OUTPUT" "$UNIX_SECONDS" "$LOCAL_IMAGE" "$EXPORT"
```

增量链只覆盖最后一次成功封存之前的时间。接收端离线时，异地可用时间以最后发布的链头为准。检查 recovery-data/index.json 的 parts 和 sent 是否相等、pin 和 published 是否相等。恢复需要对应的本地数据库镜像以及原生工具。旧版窗口仍可本地恢复。

### 跨主机隔离演练

人工确认后运行 `python3 cross-site.py "$LAB" "$LOGIN" control-host standby-host --confirm-isolated`。准备独立恢复校验通过的 restored 目录、server.amd64 和两台主机上的 mongo:7.0.43-jammy 镜像。脚本按主、备、回迁顺序在无网络容器内运行，前一实例被确认停止后才启动下一实例。生产主库、入口和 Agent 保持不变。检查脚本清理结果，随后移除本地演练明文。

低内存主机使用 cross-site.py 时，仅在 control-host 上运行限额 108 MiB 的 API。演练数据库在 standby-host 上按阶段从归档重建，通过演练机的临时 SSH Unix 套接字连接，测试机只在演练期间转发连接。回迁包传回 control-host 并验证摘要，数据库仍在 standby-host 的新隔离容器恢复，API 回迁到 control-host。此模式不验证 control-host 承载第二套完整数据库的能力，不能据此认定生产整站已切换。若需整站回迁，先提供有足够独立资源的恢复主机。勿绕过内存检查。

### 小内存主机保护与灾备中心

运行 python3 install_protection.py control-host 为已安装的控制主机更新维护程序。在没有运行备份或恢复时部署。控制主机必须使用 od-cloud-db 容器和 owndock-control.service。每分钟核验进程名、PID 和 cgroup 后，分别将控制数据库和 API 的 OOM 分值调至 -250 和 -150。保护不会禁用内核 OOM 处理。

维护任务共享 maintenance.lock。可用内存先扣除 384 MiB，再按任务预算判断。控制备份需额外 224 MiB，归档和验证至少 192 MiB，PostgreSQL 恢复需 288 MiB，MySQL 和 MongoDB 恢复需 896 MiB。维护目录和 Docker 所在盘至少需 2 GiB 可用。此为准入下限，不是内核硬预留。systemd 限制维护程序使用 224 MiB 内存和 0.6 核，Docker 恢复容器另有独立限额。因容量或锁竞争被拦截的定时备份在约 15 分钟后重试。停止和删除恢复实例不受此限制。任一节点低于阈值或样本过期时，告警队列连续三次异常后发出一次通知，恢复后再通知。

从仓库根目录交叉编译并安装备用私网入口。

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/od-ingress ./cmd/owndock-ingress
python3 deploy/pair/install_ingress.py /tmp/od-ingress control-host standby-host
```

两台主机在 127.0.0.1 上按已启用规则监听原端口加 1000。入口独立于原负载均衡监听，复用 od-fleet 的本机导出和受限对端连接。客户端主动连接备用地址后优先访问本机，探测失败时转对端。传输中断仅重试无请求体的 GET 和 HEAD。无自动 DNS 或公网地址漂移。两台主机的 od-fleet 同时不可用时无法转发。灾备中心汇总控制侧备用入口探测与双机副本状态，接管写入始终需人工确认。

### 小内存双节点恢复验证

先在备用节点准备与备份匹配的本地镜像，再运行 `python3 deploy/pair/install_restore.py "$PEER"`。安装器固定 MySQL 8.4、MongoDB 7.0.43 Jammy、PostgreSQL 16 的本地镜像 ID。若同时存在 PostgreSQL 16 Alpine 和 Bookworm，两个来源的逻辑备份统一用 Bookworm 验证。更新镜像后需重新核对并登记 ID。备用机需有系统 Python、Docker、systemd 和现有受限备份账号。执行器仅监听本地 Unix 套接字。

- 快照恢复验证和时间点恢复自动选择节点。保留实例始终在创建节点启停、查询和删除。网络异常时保留实例 ID，等待下次核对，不会重复提交。备用节点的 od-pitr-expire.timer 每 5 分钟检查一次过期实例，控制机离线期间也可回收。
- 优先选择 30 秒内上报容量的同组织备用机。内存偏低时再等 12 秒复查一次。控制机解密预留 192 MiB 任务空间，备用机预留 PostgreSQL 288 MiB、其他引擎 576 MiB，另保留系统 384 MiB 和磁盘 2 GiB。备用机接收上限为 1 GiB，按实际大小额外预留三倍空间。高压缩比数据可能需要更多磁盘。
- 备用机不可选时，本机仍须通过准入检查。提交后失败或响应丢失不会在其他节点自动重放。恢复容器无外网、无宿主机目录挂载。快照验证完成后立即删除容器及匿名卷，时间点恢复实例则保留至到期或手动删除。连接中断后再次执行前先核对任务及隔离容器状态。
- 时间点恢复要求备用机执行镜像 ID 与基线一致。PostgreSQL 物理恢复不使用逻辑备份的跨发行版映射。MySQL 在控制机使用 /usr/local/bin/mysqlbinlog 按 UTC 截断，备用机只加载已校验的基线和增量 SQL。MongoDB 使用 oplogLimit 停在目标秒之前。
- od-cloud-ops.timer 定时刷新运行状态。od-cloud-capacity.service 常驻，每 8 秒采样，18 秒未完成采样时由 systemd 重启。升级时先更新对端 export，再停用旧的 od-cloud-capacity.timer，启用常驻服务。
- 灾备中心显示最近 200 次结果。接管仍须人工确认。隔离演练脚本自动记录结果，计时包含准备、恢复和清理。旧记录没有计时就不计入平均值。控制 API 升级前可在控制机工作目录创建 legacy-drill-events 标记以启用秒级兼容事件。新版 API 直接读取 drills 字段，升级后可移除标记。

### 恢复实例保留期限

在灾备中心选择数据库、归档时段和恢复时间，再选择保留 1、7、14 或 30 天。默认 1 天，每天为 86400 秒，从开始执行恢复计算。停止和重新启动不会延长保留时间。备份计划和归档保留期单独配置。旧版接口未公布可选期限时，Web 使用默认期限。

运行 `python3 -B test-expiry.py` 可验证过期回收。请在装有 Docker 和本地 busybox:1.37.0 镜像的开发机执行。脚本只对本次生成的两个临时容器执行清理。

### 私网 Go API 在线交接

仅适用于数据库迁移版本完全一致、HTTP 监听 127.0.0.1:18000 的双节点安装。先确认无构建、部署、备份、迁移、终端或其他长会话。Agent 会重新连接。此过程不改变数据库主从关系和接管策略。

1. 核验候选程序摘要，作为 root 安装到 /opt/owndock-control/server.pitr-stage。把 od-api-bridge.service 安装到 /run/systemd/system。运行 prepare-api-bridge.sh 启动仅处理 HTTP 的临时进程。就绪检查失败时停止操作。
2. 将 roll-api.sh、monitored-switch.sh 和 api-probe.py 放入 /run/od-api-roll，仅允许 root 写入。先运行 `bash /run/od-api-roll/roll-api.sh check` 验证临时流量转发和撤回。确认没有遗留 od_api_roll 表。
3. 运行 `systemd-run --wait /bin/bash /run/od-api-roll/monitored-switch.sh`。检查 probe.json 中的采样数和失败数，再核对主进程版本、/readyz、Agent 和业务路由。探测失败需人工复核当前运行版本，避免重复切换。
4. 主进程切换失败时脚本尝试还原旧程序。若主进程仍未就绪，保留临时进程与转发，先修复主进程。用 `curl --interface 127.0.0.2 -fsS http://127.0.0.1:18000/readyz` 绕过转发确认恢复。确认主进程健康、临时规则撤回且临时连接已排空后，停止 od-api-bridge，移除临时单元和启动脚本，归档探测结果。保留原程序用于回退。

### Web 升级与恢复管理

- Web 升级适用于已安装双节点运维服务的私网 API。先更新备用机接收端、控制机的任务服务及支持 idle 的 event-reader。由管理员核对构建来源和摘要，将程序以 root 所有、0755 权限安装为 /opt/owndock-control/server.pitr-stage。在 /var/lib/owndock-control 下运行 `python3 /opt/owndock-control/online.py EXPECTED_SHA256`，用来自可信发布记录的实际摘要替换参数。组织所有者在系统设置中核对摘要后确认。任务遇到内存不足最多等待 48 秒。若进入 check_required，先按上节核对版本、探测和临时转发。避免并行手动交接。
- 时间点恢复实例可以按原期限追加 1、7、14 或 30 天。备用机 Docker 标签保存初始到期时间，续期后按容器 ID 查询 /var/lib/owndock-renewals 中的记录。当前期限内，剩余 24 小时和 1 小时各提醒一次。新建 1 天实例会立即进入第一档。停机实例同样提醒。
- 在控制机工作目录创建 weekly-drills 文件启用低峰演练，移走该文件即可停用。每天 UTC 20 时段检查已启用计划的业务数据库。过去七天没有成功恢复验证时选取最近可用备份，失败后至少等待一天。按任务串行执行，手动请求和备份优先。仅在任务启动之前等待容量恢复。默认不对未登记数据库操作。
- 备用机按需恢复。将匹配的控制程序、standby-check.sh、isolated-takeover.sh 及由可信构建生成的校验清单 program.sha256 放到 root 专用的 /opt/owndock-standby。先更新备用机 control-store，再更新控制机 control-backup。控制机完成异地备份回读校验后同步 verified.receipt。运行 standby-check.sh 复核程序、加密包、镜像和剩余资源。回执与备份同机，独立恢复前仍需比对离线留存的可信摘要。解密密钥单独保管。隔离演练仅操作断网容器。正式接管需要人工确认原主库已经隔离且无法写入，再决定是否开放新入口。

运行 cloud_bridge.py 时，请将控制端的 SSH 别名作为唯一参数传入。构建节点心跳沿用该别名。


## 双节点资源保护

静态和动态入口对没有请求体的 GET 和 HEAD 最多切换一次副本。仅处理收到响应前的传输错误。应用返回的状态码原样传回，写操作和协议升级请求不会自动重放。故障地址在多副本可用时避让 3 秒。代理限制同时执行的 Docker 子进程数量为 2。Go 内存软目标不等于进程常驻内存上限。

双节点安装器启用 od-reclaim.timer，每天按主机时间 04:45 检查。可以用 `/usr/local/bin/od-reclaim --dry-run` 查看候选。清理对象必须有 `net.owndock.disposable=true` 标签。容器须退出超过七天、无挂载且无重启策略。镜像须创建超过七天、无容器引用、无仓库摘要且只有一个 `owndock-disposable:qa-*` 标签。不会删除卷或强制删除资源。带数据卷的演练残留需要人工核对。

升级旧的 19580 入口时，逐台在 root 专用目录 `/var/lib/owndock-pair/rc12` 放置经核对的可执行文件 `candidate`，通过 systemd-run 执行 `roll-entry`。脚本使用临时回环端口 19583 和 19584，依赖 iptables、curl 和 ss。只在上一台的入口检查正常、临时规则已撤销后再操作下一台。旧程序保留为 previous。该脚本不更新其他监听端口或数据库。

每天每台主机最多处理 20 个候选资源。环境变量 OWNDOCK_RECLAIM_LIMIT 可设为 1 到 100。预览使用相同上限，候选数不代表成功删除的数量。

### Optional compact API handoff

On a memory-constrained control host, use a temporary systemd drop-in for
od-api-bridge.service with MemoryMax=112M (MemoryLimit=112M on legacy
systems) and Environment=GOMEMLIMIT=60MiB under [Service]. Reload systemd
and set OWNDOCK_COMPACT_HANDOFF=1 for both online.py and the bridge helper.
Check MemoryMax is 117440512 bytes before proceeding. The helper also checks
the running cgroup limit. This reserves 128 MiB including overhead in addition
to the normal host reserve. Keep the default budget if the limit cannot be
enforced. Wait for an idle window and verify both listeners before switching.
Remove the temporary drop-in after the bridge stops and reload systemd.

### Link recovery and resource limits

Each high-frequency export (3100, 9090, 19610) uses its own supervised
SSH control socket. Other exports retain direct connections. The hourly
od-link-gc timer releases failed per-connection systemd state without
deleting journal records or restarting active units. Preview with
`od-link-gc --dry-run`. The nightly od-reclaim job also retains the two
latest eligible API rollback binaries and skips files changed within seven
days, hard links and active upgrades. Preview with `od-reclaim --dry-run`.

For Git redundancy, supervise a second SSH process on the build host
with the same verified host and `-R 127.0.0.1:19847:127.0.0.1:19846`.
Use BatchMode, ExitOnForwardFailure and server heartbeats on both links.
After verifying both forwards, set `OWNDOCK_WORKER_REF_STANDBY=1` in the
protected refs.env and reload the API via a rolling upgrade. Transient
transport and gateway failures allow one more read within the request
deadline. No build or deployment is resubmitted. System checks expect
anonymous requests to be rejected. They do not verify repository access.
Both forwards still require the build host.

On constrained hosts the optional small HTTP handoff uses
`OWNDOCK_COMPACT_HANDOFF=small`, MemoryMax=88M, MemoryLimit=88M and
GOMEMLIMIT=48MiB for the temporary bridge only. This requires 488 MiB
available including 384 MiB for the host and 16 MiB for helpers. The
running cgroup must enforce 92274688 bytes. Keep normal admission checks,
health probes and rollback instructions above. Do not use this profile
for high concurrency or if the bridge cannot stay within its limit.

### 小内存节点调优

先用 `vmstat 5 12` 对比磁盘读取、CPU 等待和空闲内存。如果主机有较多空闲页，文件缓存却不断缩小，且透明大页整理策略为 `defer`，可在维护窗口短时对比 `/sys/kernel/mm/transparent_hugepage/defrag` 的 `madvise` 模式。该设置影响宿主机上的所有进程。记录原值，确认数据库和业务延迟后再决定是否保留。安装程序不会自动修改内核设置。

规则同步端口 20990 使用独立的 SSH 主连接。应用入口和动态入口 20992 保留独立连接，避免并发请求耗尽单个 SSH 会话配额。跨机就绪探测有独立的 HTTP 连接池，最多保留 8 条空闲连接，14 秒回收。业务请求不使用这个连接池。

清理预览的 `candidate_bytes` 统计候选镜像和文件的逻辑大小，实际释放量受共享层影响。保留最近三个 RC 暂存目录中的服务程序。更早的程序仅在超过七天、没有硬链接、与保留的回退文件逐字节相同且没有正在进行的升级时才可清理。不会移除整个暂存目录。

### 双节点采集与磁盘写入

调度器默认通过本机 Docker Unix 套接字读取 Engine API v1.45。容器、网络或镜像事件让运行列表失效，下一轮重新读取。列表最多保留 15 秒，事件流中断时逐轮查询。每次都复核容器状态和挂载，备用容器的创建及删除仍由 Docker CLI 执行。使用其他 Docker 上下文或不支持该 API 版本时，为服务设置 `OWNDOCK_PAIR_CLI=1`。显式设置 DOCKER_HOST 或 DOCKER_CONTEXT 时自动使用 CLI。

路由目录有变化时立即原子写入，无变化时每 12 秒刷新一次时间戳。探测周期和 45 秒过期判定保持不变。

### 2 GiB 控制节点

定时备份和准入受阻后的重试使用同一个 od-control-backup.service。只有核对到该单元的内核内存上限不超过 128 MiB 时，才按 128 MiB 加 64 MiB 的数据库导出预算计算准入。保留 384 MiB 可用内存和 2 GiB 磁盘底线。执行中的任务不自动重放。检测到 dnf 缓存正在刷新或将于 75 分钟内刷新时，备份延后 15 分钟再检查。其他进程仍可能在备份期间占用内存。

定时备份单独报告连续两次未获准入或最近一次执行失败。异地副本新鲜度单独检查。清理过期包时保留最近已校验的回执所指向的文件。未验证的包不能用于确认接管。

可选的 od-control-cache.timer 用于专用小内存控制库。将 cmd/owndock-control-cache 编译为目标平台的 /opt/owndock-control/control-cache（root 所有，0700），安装同名 service 与 timer 后启用 timer。仅对本机 27137 端口且缓存为 256 MiB 的 WiredTiger 调整至 128 MiB，保留更小的设置，遇到其他自定义值则退出。128 MiB 配置会启用 MongoDB 7 的 tcmallocAggressiveMemoryDecommit 以便及时归还空闲内存。卸载前停用 timer 并恢复原内存归还参数，在线恢复原缓存值或在下次计划重启时恢复启动配置。

容量采集单独使用 od-capacity-link.service 的 SSH 控制连接。连接失效时只重试一次只读容量查询，备份写入和业务转发不使用此连接。

容量采集只传可用内存、CPU 计数与 Docker 所在盘的可用字节。对端失联时移出当前调度报告，下一次有效采样后重新评估。维护任务取实时可用内存与最近 16 秒本机样本的较小值，再扣除任务预算，保留 384 MiB。缺少近期样本时仍检查实时内存。

清理预览使用 `od-reclaim --dry-run`。最近三个版本的暂存目录受保护。更早目录中的 server 只有在超过七天且与保留的回退文件或后续版本的 server-before 逐字节一致时才列入清理。不会删除 server-before。
