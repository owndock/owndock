# Agent 安装、升级与回滚

> 状态：仓库已经提供 Linux/systemd Agent 的确定性版本包、SHA-256 校验、Sigstore keyless 发布签名与离线验签、专用系统账号、安全加固 unit、一次性安全 enrollment、版本化安装、原子升级和本机回滚。首个受保护正式 Tag、真实双主机灰度升级和隔离网络分发验收仍未完成，因此当前制品仍按 pre-release 管理。

这套交付方式解决三个问题：升级不能覆盖唯一可运行版本；配置、机器证书和运行状态不能跟着二进制回滚；启动失败时必须自动恢复上一个二进制。

## 支持边界

当前安装器面向 `amd64` 或 `arm64`、使用 systemd 的 Linux 主机，并要求：

- 首发生产认证候选必须是 Ubuntu Server 24.04 LTS、cgroup v2 与 Docker Engine 29.6.1；
- Docker Engine 已安装，本机存在 `docker` group 和 `/var/run/docker.sock`；启用 managed ingress 时还要求 Docker Compose v2，且宿主 80/443 未被占用；
- 使用 root 执行安装管理器；Agent 进程使用安装器创建的 `owndock-agent` 系统账号；
- Owner 已在控制面为这台 Managed Host 创建尚未过期的一次性 enrollment token；
- 主机终端使用同一个低权限 `owndock-agent` 账号，不允许浏览器选择账号或提升为 root。

加入 `docker` group 通常等价于获得较高的主机控制能力。专用账号和 systemd 沙箱可以减少误用面，但不能把 Docker Socket 变成低权限接口。

## 构建发布包

发布版本不能使用默认的 `dev`：

```bash
make package-agent VERSION=0.1.0 AGENT_GOOS=linux AGENT_GOARCH=amd64
```

正式打包默认拒绝未提交的工作区，避免制品声称来自某个 commit、实际却包含额外修改。开发阶段只验证打包流程时可以显式使用 `ALLOW_DIRTY_RELEASE=1`，此类包不能发布。

输出文件：

```text
dist/owndock-agent_0.1.0_linux_amd64.tar.gz
dist/owndock-agent_0.1.0_linux_amd64.tar.gz.sha256
```

写入系统前可以显式执行主机预检；生产安装和 enrollment 也会自动重复同一检查：

```bash
sudo ./owndock-agentctl preflight
```

成功时只输出操作系统版本、CPU、Docker Engine/API 和布尔能力的 JSON，不输出主机名、Socket 内容、身份或凭据路径。不满足精确首发矩阵时安装会在创建账号或写入系统目录前失败；已安装版本的回滚不受预检阻断，以免在环境漂移时失去恢复路径。正式支持与认证状态见[支持与认证矩阵](../support-matrix.md)。

构建默认嵌入完整 Git SHA 和该 commit 的稳定时间；打包器固定文件顺序、时间、所有者和权限。每个输入都经固定描述符有界双读和路径/身份/元数据复核，archive 摘要直接在压缩字节流写入时计算，避免检查后重新按路径打开；输出目录拒绝符号链接并在原子替换后同步。相同 commit、版本和目标架构会生成相同 archive；包内还保存 Agent 二进制自己的 SHA-256。外层 checksum 用于发现下载损坏，包内 checksum 在切换版本前再次验证二进制。

SHA-256 只能验证文件与发布清单一致，不能单独证明发布者身份。正式 Tag 工作流会使用 GitHub OIDC 的 Sigstore keyless 身份签名统一清单，并精确绑定仓库、工作流和版本；客户必须先验签，再信任 checksum。完整步骤见[Agent 正式发布与制品验签](../security/release-security.md)。本地 `make package-agent` 生成的 checksum 不等于正式发布签名。

## 首次安装

先按[正式发布与制品验签](../security/release-security.md)验证签名身份和下载文件，再解压：

```bash
sha256sum -c owndock-agent_0.1.0_linux_amd64.tar.gz.sha256
tar -xzf owndock-agent_0.1.0_linux_amd64.tar.gz
cd owndock-agent_0.1.0_linux_amd64
sudo ./owndock-agentctl install
```

第一次 `install` 不会在缺少正式配置时启动服务。它会创建专用账号、目录、systemd unit 和版本化二进制。

在控制面中为目标 Managed Host 创建一次性 enrollment token，把它保存到目标主机上仅 root 可读的普通文件。不要把 token 直接写入命令、环境变量、systemd unit 或 Shell history：

```bash
sudo install -o root -g root -m 0600 /secure/input/token \
  /root/owndock-agent-enrollment.token
sudo owndock-agentctl enroll \
  --enrollment-endpoint \
  https://console.example.com/api/v1/agent/enrollments:exchange \
  --control-endpoint \
  https://control.example.com:8443/api/v1/agent/connect \
  --token-file /root/owndock-agent-enrollment.token
```

安装器默认授权部署、Runtime Inventory 和容器终端能力，不授权主机终端或 managed ingress。确实需要网页进入主机 Shell 时，由管理员显式增加 `--enable-host-terminal`；这只授予 Agent 身份能力上限，用户仍必须通过独立 RBAC、重新确认和审计门禁。

为该 Host 启用 managed HTTP/HTTPS 入口时，在首次 enrollment 增加 `--enable-ingress`。安装器会把 `ingress.prepare/commit/abort` 作为不可拆分的一组同时写入机器身份授权和本机配置，启动固定 digest 的独立 Caddy Gateway，再启动 Agent；Gateway 失败时不会以只启动 Agent 的方式伪装成功：

```bash
sudo owndock-agentctl enroll \
  --enrollment-endpoint https://console.example.com/api/v1/agent/enrollments:exchange \
  --control-endpoint https://control.example.com:8443/api/v1/agent/connect \
  --token-file /root/owndock-agent-enrollment.token \
  --enable-ingress
```

如果管理 API 使用企业私有 HTTPS CA，可增加 `--server-ca-file /root/management-ca.pem`。该 CA 只用于验证 enrollment HTTPS Server；控制流使用 Server 在响应中返回并经证书链校验的独立 Agent CA。安装器不支持跳过 TLS 校验、不跟随重定向，也不读取系统代理环境变量，避免 token 被发送到非目标服务。

成功前应保留 token 文件，成功后再删除。Server 只保存 token 的 SHA-256；同一 token 不能换 CSR、instance、版本或能力重新兑换。客户端在发请求前先把 CSR、私钥和非秘密请求元数据写入 `0600` pending；遇到超时、断线或不确定响应时，使用原 token 和完全相同参数重跑同一条 `enroll` 命令，它会复用原 CSR。Server 在 10 分钟内幂等返回同一张证书，不会创建第二个 Identity 或重复审计。收到成功响应后，客户端把响应更新到 pending，再原子安装 CA 和 identity，最后写配置作为完成标记。

如果进程在本地响应持久化后、配置提交前中断，直接执行：

```bash
sudo owndock-agentctl enroll --recover
```

恢复流程不再读取或重用 token，只验证本地 pending 中的证书链、私钥配对、有效期和固定 SPIFFE Organization/Host/Identity/instance，然后完成落盘。安装器随后通过 Agent 二进制读取并验证新配置，只取不含身份、端点或凭据路径的 `managed_ingress` 布尔状态：原 enrollment 选择了 `--enable-ingress` 时会恢复并启动 Gateway；未选择时则不会因恢复命令缺少原参数而改变授权。最后才启动 Agent。损坏、过期、权限过宽或符号链接形式的 token、pending、identity 或配置都会失败关闭。完整身份模型见[首次安全接入](../agent-enrollment.md)。

## 启动主机可观测性 Collector

Agent 运行后会创建 `/run/owndock-agent/telemetry-docker.sock`。版本包同时提供固定 digest 的 Collector Compose 与配置；先创建权限为 `0600` 的非秘密环境文件（ID 仍应按内部标识管理，不要公开）：

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/owndock/collector.env
sudoedit /etc/owndock/collector.env
```

内容必须使用当前 enrollment 的 Organization/Managed Host，并指向 Server 的 Agent mTLS listener：

```dotenv
OWNDOCK_AGENT_METRICS_ENDPOINT=https://control.example.com:8443/api/v1/agent/metrics
OWNDOCK_AGENT_TRACES_ENDPOINT=https://control.example.com:8443/api/v1/agent/traces
OWNDOCK_ORGANIZATION_ID=<enrolled-organization-id>
OWNDOCK_MANAGED_HOST_ID=<enrolled-managed-host-id>
```

验证最终 Compose 后启动：

```bash
sudo docker compose --project-name owndock-collector \
  --env-file /etc/owndock/collector.env \
  -f /opt/owndock-agent/current/owndock-collector.compose.yaml \
  config --quiet
sudo docker compose --project-name owndock-collector \
  --env-file /etc/owndock/collector.env \
  -f /opt/owndock-agent/current/owndock-collector.compose.yaml \
  up --detach --remove-orphans
```

Collector 不挂载 Docker Engine Socket，也不挂载宿主 `/var/lib/docker/containers`。它只能通过 Agent 的按租户过滤只读代理获取受管容器的单次资源统计。容器日志由 Agent 直接按 Organization/Managed Host 过滤并复核完整 Runtime Label，进行 64 KiB 单行上限和预存储脱敏后，以 Agent mTLS 身份发送到 `/api/v1/agent/logs`；Collector 不再具有读取同机非受管容器日志的文件权限。

受管入口 Deployment 会在未显式配置时注入 `OTEL_EXPORTER_OTLP_ENDPOINT=http://owndock-collector:4318` 和 `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`，并始终重建带部署签名的 `OTEL_RESOURCE_ATTRIBUTES`。应用启用 OpenTelemetry HTTP Server Metrics 后，Collector 会把累计 `http.server.request.duration` Histogram 送往同一个 Agent mTLS 指标入口。为保证精确延迟 SLO，Histogram 必须包含 `0.1`、`0.25`、`0.5`、`1`、`2.5`、`5` 秒边界和整数 `http.response.status_code`；Server 仅保留固定 HTTP method 与状态码，丢弃 route、exemplar 和其他高基数属性。没有受管路由时，OwnDock 才用这组应用指标计算可用性和延迟 SLO；存在路由时继续以 Caddy 为准，避免重复计数。

## 文件布局

| 路径 | 所有者与权限 | 用途 |
| --- | --- | --- |
| `/opt/owndock-agent/releases/<version>` | `root:root`, `0755` | 不可变的历史二进制、systemd unit 与包内 checksum |
| `/opt/owndock-agent/current` | root 管理的相对 symlink | 当前二进制，升级和回滚只原子替换它 |
| `/etc/owndock/agent.yaml` | `root:owndock-agent`, `0640` | 只读运行配置 |
| `/etc/owndock/agent-ca.pem` | `root:owndock-agent`, `0640` | 只读 Agent CA 信任根 |
| `/var/lib/owndock-agent/identity/agent-identity.pem` | `owndock-agent`, `0600` | 可由证书轮换原子替换的机器身份 bundle |
| `/var/lib/owndock-agent/instance-id` | `owndock-agent`, `0600` | 安装实例的稳定随机身份；重试时不重新生成 |
| `/var/lib/owndock-agent` | `owndock-agent`, `0700` | 命令结果、部署水位、终端撤销记录、日志游标和轮换状态 |
| `/run/owndock-agent/telemetry-docker.sock` | `owndock-agent:owndock-agent`, `0660` | Collector 使用的默认拒绝、只读 Docker 遥测代理；不暴露 Engine Socket |
| `/etc/systemd/system/owndock-agent.service` | root 管理的 symlink | 跟随 `current` 的版本化安全加固服务单元 |
| `/var/lib/owndock-ingress/data` | `owndock-ingress:owndock-agent`, `0700` | ACME 账号和证书持久状态；不能随普通升级删除 |
| `/var/lib/owndock-ingress/config` | `owndock-ingress:owndock-agent`, `0700` | Caddy 最后成功 autosave，用于 Gateway 重启 resume |
| `/run/owndock-ingress/admin.sock` | `owndock-ingress:owndock-agent`, `0660` | Agent 到 Gateway 的本机管理通道，不监听 TCP admin |
| `/etc/systemd/system/owndock-ingress.service` | root 管理的 symlink | 固定 digest Compose Gateway 的版本化 unit |

配置和 CA 与可写机器身份分开。这样证书轮换只需要写 Agent 私有状态目录，不能覆盖启动配置或改变信任根。

## 升级

在新包目录再次执行：

```bash
sudo ./owndock-agentctl install
```

安装器按以下顺序执行：

1. 校验包内二进制 checksum 和 `-version` 输出；
2. 拒绝用不同内容覆盖已存在的同版本目录；
3. 写入新的 `/opt/owndock-agent/releases/<version>`；
4. 原子切换 `current` symlink；
5. 如果服务原本正在运行，重启并让 Agent 重新执行协议协商；
6. 新版本启动失败时恢复旧 symlink，并重新启动旧版本。

安装器不会只相信 `systemctl restart` 的瞬时返回值。每次启动、升级或回滚后都会等待 3 秒稳定观察窗并再次确认 unit 仍为 active；新进程在启动后立即退出时，会恢复旧 `current` 并验证旧版本确实重新运行。如果新旧版本都无法稳定启动，安装器明确失败并保留现场，不会输出误导性的成功结果。

Linux CI 使用真实 systemd 覆盖首次启动、相邻测试版本升级、启动即崩溃版本的自动恢复、显式回滚和状态文件保留；普通离线安装测试和真实 systemd fixture 都会显式保留 `terminal-executions.json`，防止升级或回滚丢失仍需回收的 Docker exec。fixture 还会确认服务进程不是 root、`ProtectSystem=strict` 阻止写 `/etc`，同时 `/var/lib/owndock-agent` 保持可写。独立的真实 enrollment 进程门禁覆盖 HTTPS 响应丢失后的同 CSR 重试、符号链接拒绝后的无 token 本地恢复，以及 token 不落入状态和日志；其私有材料和请求证据使用固定描述符稳定读取以及目录句柄绑定、不可覆盖并同步文件/目录的 `0600` 写入。两项系统门禁都会先拒绝 runner 上任何既有 OwnDock 路径，再只清理本次创建的固定路径；它们仍不替代真实 Agent 与 Server、Docker Engine 和两台客户等价主机的灰度验收。

升级不会覆盖 `/etc/owndock/agent.yaml`、CA、identity bundle、结果缓存、部署 cutover 水位、Ingress fence、Caddy autosave/证书数据或终端撤销记录。managed ingress 已运行时，安装器会先用新 release 的固定 Compose/boot config 重启并等待 Unix Socket；失败则恢复旧 `current` 并重启旧 Gateway，随后才重启 Agent。协议兼容仍由 Server 的版本协商失败关闭；该路径还需要客户等价 Linux 主机真实执行后才能关闭验收项。

```mermaid
sequenceDiagram
    autonumber
    participant O as 管理员
    participant C as owndock-agentctl
    participant F as 版本目录/current
    participant S as systemd
    participant A as Agent

    O->>C: install 新版本包
    C->>C: 校验 archive 内 SHA-256 与 binary -version
    C->>F: 写 releases/new（不覆盖同版本）
    C->>F: 原子切换 current → new
    C->>S: restart owndock-agent
    alt 新版本启动成功
        S->>A: 使用原配置、身份和状态启动
        A-->>S: 保持运行
    else 启动失败
        C->>F: 恢复 current → previous
        C->>S: restart 旧版本
    end
```

## 回滚

查看当前版本：

```bash
sudo owndock-agentctl status
```

回滚到已经安装并通过 checksum/版本检查的版本：

```bash
sudo owndock-agentctl rollback --version 0.1.0
```

回滚只切换二进制，不回滚配置、机器证书和运行状态。这是有意的安全边界：恢复旧 cutover 水位可能让延迟部署命令覆盖新版本，恢复旧证书可能重新启用已经退出宽限期的机器身份。

安装器不会自动删除旧 release。管理员应在灰度观察期和回滚窗口结束后，只删除既不是 `current`、也不在回滚计划中的目录。

## systemd 安全边界

Agent unit 使用 `NoNewPrivileges`、只读系统文件、私有临时目录/设备、空 capability set、namespace/kernel/control-group 防护、地址族白名单、进程数与文件描述符上限。声明的可写路径只有持久状态 `/var/lib/owndock-agent` 和 systemd 管理的易失运行目录 `/run/owndock-agent`；后者只承载受限遥测 Socket。

Ingress unit 以独立 non-login 账号运行固定 Compose 文件，只写 `/run/owndock-ingress` 和 `/var/lib/owndock-ingress`。Caddy 容器本身为 non-root、只读根、无 Docker Socket，先移除全部 Linux capabilities，再仅加入 `NET_BIND_SERVICE`。这是让带同名文件 capability 的固定上游二进制在 `no-new-privileges` 下可执行所需的最小例外；Caddy 实际仍只监听容器 8080/8443，Docker 仅做精确的宿主 80/443 端口映射。Agent 与 Gateway 共享的只有 Unix Socket group，不共享证书目录。

主机终端也继承这些限制。即使如此，Agent 仍可通过 Docker Socket 管理容器，因此生产开放前仍必须完成真实主机、升级中断、网络分区和秘密扫描验收。
