# 产品定义

OwnDock 是面向缺少专职平台团队的中小型公司的自托管应用交付与运行平台。首要用户是同时承担应用交付职责的开发者和技术负责人。

本文描述已经接受的产品方向，不代表所有能力均已交付。当前代码状态见 [文档导航](../README.md)，公开接口以 [OpenAPI](../../api/openapi.yaml) 为准。

## 首个产品用例

用户可以连接标准 Git 仓库，让 OwnDock 通过受约束 Dockerfile 构建生成 OCI 镜像；也可以直接使用外部 CI 已生成的 OCI 镜像。两条入口都汇入不可变 Release，再由用户选择项目、逻辑环境和 Docker 运行目标，完成部署、状态查看、失败重试和回滚。

首发范围：

- 从安装到首次部署的目标时间不超过 30 分钟；
- 日常部署、状态查看、重试和回滚不要求登录目标主机执行 SSH；
- Release 固定 OCI image digest，不把浮动 tag 当作不可变版本；
- 首发只支持 Docker Engine；
- 内置构建只支持标准 Git HTTPS/SSH、固定 Commit、Dockerfile、隔离 Build Worker/BuildKit 和 Registry push；
- 不提供任意 YAML/Shell 流水线，也不在 API Server 或生产 Runtime Target 上构建客户源码；
- Kubernetes 和其他运行时通过后续适配器扩展。

当前代码已经实现外部 OCI 镜像的 digest-bound Artifact 登记、Registry manifest 完整性探测、Evidence Job 与审计原子提交，以及 Artifact → Release → Deployment 主链；同时已实现 Source Repository/Repository Credential 的安全登记、受限连接探测、平台签名 Webhook 入队、精确 Git checkout、rootless BuildKit 构建、认证 Registry push、OwnDock Build Artifact 和幂等 Release 交接、development 显式自动部署，以及有界脱敏 Build 日志。完整故障与攻击系统验收前仍属于 pre-release。

应用可访问性由独立的 `ApplicationRoute` 产品边界承担，而不是从容器名称或 `ExposedPorts` 推断。目标形态提供推荐的 Agent managed HTTP/HTTPS ingress 和显式 external 模式；前者负责 hostname、证书状态、路由切换与回滚，后者只证明容器交付。Route desired-state API、MongoDB 持久化、Agent 三阶段完整配置与 fence、固定 Caddy Gateway，以及 Server 的持久 cutover/Route observation/Deployment `committing`/drain/retire 编排已经实现，Linux-kernel 容器中的真实 Caddy/Engine/Worker 组合门禁也已通过。原生 systemd 主机、自动 HTTPS 和客户等价流量验收尚未完成；`pending` Route 或单纯容器成功仍不能宣称用户流量已自动低停机切换，详见 [Application ingress](../delivery/application-ingress.md)。

产品首版同时支持 `zh-CN` 与 `en-US`。API 保持英文机器字段和稳定 error/status/action code，后端按请求语言生成安全错误文案；控制台、未来的客户 CLI、官网和客户文档在展示层本地化，详细边界见[多语言与本地化](localization.md)。

## 产品模型

```text
Installation
    └── Organization
          ├── Users / Role Bindings
          ├── Templates
          ├── Managed Hosts
          │     ├── Agent Identities
          │     └── Host Terminal Sessions
          └── Projects
                ├── Source Repositories
                ├── Applications
                │     ├── Build Configurations
                │     │     └── Builds
                │     │           └── Artifacts
                │     └── Releases
                ├── Environments
                ├── Runtime Targets
                ├── Application Routes
                ├── Registry Credentials（anonymous/basic）
                └── Deployments
                      └── Container Terminal Sessions

Template --optional snapshot--> Application
Source Repository 1 --* Build Configuration
Build Configuration 1 --* Build Trigger
Build Configuration 1 --* Build Hook
Build Configuration 1 --* Build 1 --0..1 Artifact
External CI --register digest--> Artifact
Artifact 1 --0..1 Release
Application 1 --* Release
Release 1 --* Deployment *--1 Environment
Deployment *--1 Runtime Target
Application Route *--1 Application / Environment / Runtime Target
Runtime Target *--1 Managed Host
Terminal Session *--1 Managed Host
Container Terminal Session *--1 Deployment
```

首版一个安装实例对应一个 Organization。Managed Host 是 Organization 纳管的实际 Linux 主机；Agent Identity 是 agent 模式 Host 当前获准出站连接的机器身份。Project 是源码、Application、构建、Release、Environment、Runtime Target、Deployment 和项目级凭据的授权、查询与名称隔离边界。Project 通过 Runtime Target 获得某台 Host 上 Docker Engine 的部署入口，不自动获得主机级权限。

控制台提供 Organization 全局资源搜索，后端只在调用者当前可访问的 Project 范围内聚合 Project、Application、Environment 和 Runtime Target；Managed Host 结果还要求独立的主机读取权限。搜索有长度、类型和结果数量上限，只匹配资源名称并返回安全状态，不索引或返回 Endpoint、凭据、变量和 Secret 引用。

### Managed Host 与 Agent Identity

Managed Host 支持 `agent` 和 `direct` 两种连接模式。Agent 模式适合内网主机：Agent 使用一次性 enrollment 获取绑定 Host 和安装 instance 的 mTLS 客户端证书，后续主动出站连接。Direct 模式由 Server 连接受保护的 Docker API。两种模式不会静默回退或混用。

完成 enrollment 只代表机器身份已建立；只有版本协商、心跳和能力验证成功后，Host 才能标记在线并参与部署。Project 的 Runtime Target 权限不会自动授予主机终端权限。

### Template

Template 是可选的 Application 创建预设。目录同时包含社区内置模板和 Organization Owner 管理的版本化自定义模板；实例化时复制配置快照，Template 后续修改不会自动改变已有 Application。复杂继承、自动同步和模板市场不进入当前边界。

### Application

Application 是 Project 内长期存在、可多次发布的软件服务身份，不等同于源码仓库、镜像、Release 或某次 Deployment。

### Source Repository、Build 与 Artifact

Source Repository 保存平台无关的 Git HTTPS/SSH 地址，并通过 ID 关联只含外部秘密引用的 Repository Credential。Owner/Maintainer 可以显式探测连接：系统只列出远端引用，验证默认分支、HTTPS TLS 或固定 SSH Host Key，然后保存不含原始错误的安全状态。私有仓库读取凭据与 Webhook 秘密分开：前者允许 OwnDock 读取代码，后者只用于验证“何时触发构建”的通知。通俗解释、当前规则和安全隔离见 [Source Repository 使用说明](../delivery/source-repositories.md) 与 [Git-to-Deploy 产品边界](git-to-deploy.md)。

Build Configuration 属于 Application，声明 Source Repository、Dockerfile、构建上下文、精确允许 ref、目标 Registry、单一平台、资源/超时/并发、Release 运行规格、自动 Release 意图和可选 development 自动部署目标。它是可修改的版本化配方。Build 固定完整 Commit SHA 和触发时的非秘密配置快照；手动、独立 Trigger Token 与 GitHub/GitLab/Gitea/Forgejo Webhook 自动触发和幂等创建已实现。Build 状态机、协作取消、不可变重试、Mongo queue/lease/heartbeat/失联接管/generation fence 也已进入控制面。Trigger Token 与 Build Hook 都固定绑定配置并可进一步收窄 ref，不能让外部调用覆盖仓库或构建目标。独立 Build Worker 已实现固定 Git、HTTPS/SSH 临时凭据、Commit 二次验证、有界工作区、rootless BuildKit 与认证 Registry push；推送得到的真实 digest 会在 fence 下原子形成 Artifact 和成功 Build。

外部 CI 则直接登记它已推送的完整 digest。Server 回读并哈希精确 Registry manifest，Artifact 标记为 `external/declared`，不伪造 Build/Build Configuration、OwnDock Provenance 或平台签名；随后自动排入适用的 Evidence Job。两种 Artifact 都按 `source_artifact_id` 幂等创建不可变 Release，再按 Artifact/Environment/Runtime Target 幂等创建普通 Deployment；OwnDock Build 协调失败只重试交接、不重新构建。

Registry Credential 显式区分 `anonymous` 与 `basic`。公开 Registry 不需要虚假账号，也不会触发秘密读取；私有 Registry 的用户名和外部密码引用必须同时存在，执行失败不会降级为匿名。统一规则见 [Registry 连接与认证](../delivery/registry-connections.md)。

Git checkout、不可信 Dockerfile 和 BuildKit 缓存必须位于隔离 Build Boundary，不能写入 MongoDB、进入 API Server，或挂载生产 Runtime Target 的 Docker Socket 和数据卷。

### Release

Release 是 Application 的不可变可部署版本，来源可以是 Build Artifact，也可以是外部 CI 镜像；至少固定 OCI image digest、端口、健康检查、资源和配置声明。任何修改都产生新 Release，Environment 相关秘密和值不以明文写入 Release。

### Environment 与 Runtime Target

Environment 表示 dev、staging、prod 等逻辑阶段。Runtime Target 表示 Project 被允许使用的 Docker Engine 运行目标，必须绑定同一 Organization 的 Managed Host，并使用与 Host 一致的 `agent` 或 `direct` 连接模式。逻辑 Environment、物理 Host 和部署入口必须保持独立。

### Deployment

Deployment 是把一个 Release 交付到 Environment 和 Runtime Target 的不可变操作记录。相同幂等键不能创建重复操作；重试和回滚都创建新 Deployment，并保留来源关系和原始结果。Maintainer/Owner 可为 development 显式开启构建成功自动部署，规则进入不可变 Build/Artifact 快照并继续走相同的就绪检查、Worker 和审计链路；staging/production 首版只能人工触发。

### Terminal Session

Terminal Session 是短期、可审计的受控操作，不是通用 Docker Proxy 或任意 SSH。容器会话固定到 Deployment 当前成功切流实例；主机会话固定到 Organization 的 Managed Host。策略控制角色、环境/目标范围、idle/max timeout、撤权宽限和并发。当前已实现控制面、REST、同域 WSS、活动连接周期复核，以及 direct/Agent 两种连接模式的受限容器与主机终端；仓内双真实 Server/反向代理门禁已验证不同实例上的 WSS/固定 Host Key SSH PTY 共同观察 MongoDB 策略撤权。真实远程 Linux/SSH、多主机故障、客户代理和完整浏览器验收仍在后续阶段，详见[安全终端会话](../operations/terminal-sessions.md)。

## 身份与权限

首版提供本地 bootstrap Owner，并采用以下内置角色：

| 角色 | 核心权限 |
| --- | --- |
| Owner | Organization 设置、成员、主机、凭据和全部 Project |
| Maintainer | Project 管理、源码/Registry 凭据、构建规则、Runtime Target、部署和回滚 |
| Developer | Application、Build Configuration、构建/取消/重试、Release、部署和状态查看 |
| Viewer | 只读查看资源、状态和允许公开的审计信息 |

Owner 是 Organization 全局角色并隐式访问全部 Project；受邀用户默认没有 Project 权限，必须显式绑定为 Maintainer、Developer 或 Viewer。Project 角色不写入 Session，每次请求实时解析，因此降权和移除立即生效。所有写操作和权限变更都必须形成基础审计事件。审计中心支持 Project、操作人、动作、资源、请求 ID 与时间范围的服务端精确筛选、稳定游标分页，以及最多 1,000 条的已审计 NDJSON 导出；非 Owner 必须选择当前仍有权访问的 Project。组织资料可由所有已登录成员读取，名称只允许 Owner 通过版本校验修改，并与审计事件在同一事务提交。Owner 可签发一次显示、短时有效的本地密码重置链接；完成重置会消费 Token 并撤销用户全部 Session。可选 OIDC 使用 Code + PKCE/nonce，只绑定已预先创建、邮箱已验证的用户，不做 JIT 建号；停用用户同时失去本地和 SSO 访问。主机终端属于独立的 Organization 高权限，不因 Maintainer 拥有 Project Runtime Target 而自动获得。

## 商业边界

产品监控、Project 级可用性/响应时间 SLO 与错误预算、集中日志和 Trace 的采集、存储、权限与脱敏技术边界见[产品可观测性技术栈](../product-observability-stack.md)。监控总览与服务表使用授权 Application Route 的精确计数器增量和合并直方图桶计算请求量、5xx 比例、流量及 P50/P95/P99，并返回可读 Application 名称；图表采样仅用于趋势展示。SLO 支持 Application 与可选 Environment 范围、1/7/30 日滚动窗口和版本化审计修改；可用性按请求/5xx 精确增量计算，响应时间目标按固定导出直方图边界统计阈值内外的请求数，不会通过图表采样或 P95 曲线近似错误预算。缺失遥测、Provider 故障、路由集合截断或异常计数不会被解释为健康。告警规则可引用现有 SLO，并使用 `5m+1h`、`30m+6h` 或 `2h+24h` 短/长窗口组合；仅当两个窗口同时超过预算消耗阈值时打开事件，任一窗口恢复后进入现有恢复与通知流程。Project Maintainer 还可安排最长 30 天、最多提前一年的版本化维护窗口，并按 Application、Environment 和 Runtime Target 缩小范围；窗口只抑制匹配的新建事件和静默到期后的重新打开，不会删除、恢复或改写已有事件与指标证据。创建与修改写入审计，窗口结束 90 天后才清理其控制记录。

OwnDock 采用 Open Core：

- 社区核心：单 Organization、标准 Git HTTPS/SSH、Deploy Key/PAT、Dockerfile 单 Build Worker、外部 OCI 镜像、Docker 多目标部署、本地账号、基础 RBAC/审计、基础安全终端，以及联网 Registry 的单节点安装；
- 商业扩展：GitHub/GitLab OAuth/App 仓库发现、分布式构建、审批与供应链治理、SSO/OIDC、自定义策略、终端录像/合规留存、高可用、灾备、受支持的私有镜像同步/完全隔离安装包和企业支持。

社区核心必须能够独立完成 Git-to-Deploy、外部镜像部署和受权限控制的基础终端用例，不能反向依赖商业模块。
