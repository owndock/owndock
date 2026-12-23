# Build Configuration 使用说明

Build Configuration 是 Application 下的一份“构建配方”。它说明以后从哪个已登记的 Git 仓库读取代码、使用哪个 Dockerfile、把镜像推到哪里，以及单次构建最多可以占用多少资源。

保存或修改 Build Configuration **不会立即构建镜像**。触发 API 会创建不可变 Build，并复制当时的完整配置快照，因此以后修改配方不会改变历史 Build。独立 Build Worker 已交付受控源码检出、rootless BuildKit 构建、认证 Registry push，以及 Artifact/Release 交接。

## 它连接哪些资源

```mermaid
flowchart LR
    P[Project] --> A[Application]
    A --> C[Build Configuration]
    C --> S[Source Repository]
    C --> R[Registry Credential]
    C -->|触发时复制快照| B[Build]
    B --> O[OCI Artifact]
    O --> L[Release]
    C -.development 自动部署规则.-> D[Deployment]
    L --> D
```

- Source Repository 决定代码来源和默认分支；
- Registry Credential 决定 OwnDock 是否有权限推送镜像；
- `image_repository` 决定镜像推送位置，例如 `registry.example.com/team/api`；
- 三者必须属于同一个 Project；Build Configuration 还必须属于路径中的 Application。

`image_repository` 不能带 `:tag` 或 `@digest`。Tag 和 digest 属于构建结果，不属于可修改的构建配方。Registry Credential 的 server 必须与镜像仓库域名一致，避免把一套凭据意外发送给另一个 Registry。

## Dockerfile 和构建上下文

两个路径都以仓库根目录为基准：

```json
{
  "context_path": "services/api",
  "dockerfile_path": "services/api/Dockerfile"
}
```

- 仓库根目录写作 `.`；
- 路径必须是规范的相对路径；
- 不接受绝对路径、反斜杠、`..` 路径穿越或 context 之外的 Dockerfile；
- checkout 后仍需由隔离 Build Worker 检查符号链接，API 校验不能替代文件系统边界。

## 允许触发的 Git ref

`allowed_refs` 使用完整且精确的 Git ref：

```json
{
  "allowed_refs": [
    "refs/heads/main",
    "refs/tags/v1.0.0"
  ]
}
```

首版不接受 `*` 通配符。省略时默认只允许 Source Repository 的默认分支。分支和 Tag 都可能移动；触发 Build 时会解析并固定完整 Commit SHA。

## 默认资源限制

| 配置 | 默认值 | 当前允许范围 |
| --- | ---: | ---: |
| CPU | 2000 milli CPU | 100～16000 |
| 内存 | 2 GiB | 128 MiB～32 GiB |
| 临时磁盘 | 10 GiB | 1～200 GiB |
| 超时 | 1800 秒 | 60～7200 秒 |
| 同配置并发 | 1 | 1～4 |
| 目标平台 | `linux/amd64` | `linux/amd64`、`linux/arm64` |
| 自动创建 Release | `true` | `true`、`false` |

这些字段进入版本化契约和 MongoDB，并由隔离 Worker 执行。构建资源限制与 Release 运行资源是两组不同配置：前者限制 BuildKit 任务，后者限制最终应用容器。

## Release 运行规格

`release_runtime_spec` 会进入 Build 的不可变快照和 Artifact，并用于自动创建 Release：

```json
{
  "auto_create_release": true,
  "release_runtime_spec": {
    "ports": [{"name":"http","container_port":8080,"protocol":"tcp"}],
    "environment_keys": ["DATABASE_URL"],
    "resources": {"cpu_milli":500,"memory_bytes":268435456},
    "health_check": {
      "command": ["CMD-SHELL", "wget -qO- http://127.0.0.1:8080/health || exit 1"],
      "interval_seconds": 30,
      "timeout_seconds": 5,
      "retries": 3,
      "start_period_seconds": 10
    }
  }
}
```

省略运行规格时使用 500 milli CPU、256 MiB 内存、无端口和无健康检查的安全默认值。`environment_keys` 只声明名称，不保存值；真正的值或 `secret://` 引用在部署时由 Environment 提供。

## 自动部署规则

首版默认仍由人创建 Deployment。Maintainer/Owner 可以在配方中增加 `automatic_deployments`，让成功 Artifact 创建 Release 后继续为 development 环境创建普通 Deployment：

```json
{
  "auto_create_release": true,
  "automatic_deployments": [
    {"environment_id":"development-1","runtime_target_id":"target-1"}
  ]
}
```

规则最多 8 个且组合不能重复；Environment、Runtime Target 和配方必须同属一个 Project。列表非空时必须开启 `auto_create_release`。staging 和 production 首版强制人工触发，后端会拒绝绕过。规则同样进入 Build 与 Artifact 的不可变快照，详细权限、重试和时序见[自动部署规则](automatic-deployments.md)。

创建或更新时可以省略整组 `resources`；创建省略时使用默认值。如果提交 `resources`，必须同时给出 CPU、内存和磁盘三个字段。PATCH 中显式提交的空路径、零值或不完整资源不会被默认值静默替换。

## 更新和并发保护

更新使用 `PATCH`，并必须提交当前 `expected_version`：

```json
{
  "expected_version": 3,
  "timeout_seconds": 1200
}
```

如果另一位用户已经更新过该配置，服务返回 `409 version_conflict`。客户端应重新读取最新配置，让用户确认后再提交，不能静默覆盖别人的修改。

```mermaid
sequenceDiagram
    autonumber
    actor D as Developer
    participant API as OwnDock API
    participant B as Build UseCase
    participant DB as MongoDB

    D->>API: PATCH configuration(expected_version=3)
    API->>B: 校验权限和 Project/Application
    B->>B: 校验 Source、Registry、路径、ref 和资源边界
    B->>DB: 条件更新 version=3 → version=4 + Audit
    alt 已被其他用户更新
        DB-->>B: version conflict
        API-->>D: 409 version_conflict
    else 更新成功
        API-->>D: version=4 的安全配置
    end
```

Owner、Maintainer 和 Developer 可以创建或修改；Viewer 可以读取。创建和更新都写入基础审计事件。配置不保存 Git Token、Deploy Key、Registry 密码、源码或构建缓存。

## API

```text
GET/POST /api/v1/projects/{project_id}/applications/{application_id}/build-configurations
GET/PATCH /api/v1/projects/{project_id}/applications/{application_id}/build-configurations/{build_configuration_id}
```

当前 API 是 pre-release。触发、状态推进、取消、重试、有界 Build 日志、Artifact 与 Release 交接已经开放。使用方式见[手动触发 Build](builds.md)、[Build 日志](build-logs.md)与[Artifact 与 Release 交接](artifacts.md)。

## Dockerfile checks and approval

Upgrade all build workers before enabling pipeline edits on the API. Older workers can ignore the checks. Drain active builds before switching workers.

For a Git repository with named Dockerfile stages, set the following configuration field.

```json
{"pipeline":{"checks":["lint","test"],"target":"runtime","args":{"APP_MODE":"ci"}}}
```

Each check runs as a separate BuildKit target without exporting an image. A failed check stops the build before publication. The final solve exports the selected target, or the default stage when target is empty. An empty checks list skips pre-publication checks. Build arguments are public and persisted with the configuration snapshot. Never put credentials or secrets in them.

### 并行检查、条件与审批

升级时先暂停触发，等待正在运行的构建结束。更新所有执行节点和 API 后再启用规则。旧执行节点可能忽略审批和条件，待审批构建未处理前不要回滚到旧版本。

```json
{
  "pipeline": {
    "approval": true,
    "checks": ["lint", "test", "docs"],
    "rules": {
      "test": {"parallel": true, "when": "branch", "retries": 1},
      "docs": {"when": "tag"}
    },
    "target": "runtime",
    "args": {"APP_MODE": "ci"}
  }
}
```

启用审批后，每次构建都先进入队列。维护者或所有者在构建详情核对提交后批准，或取消本次构建。审批写入 `build.approved` 审计事件。整次重试会产生新构建，需重新审批。构建审批与生产部署审批独立。

分支构建并行运行 lint 和 test，跳过 docs。标签构建先运行 lint，再运行 docs。条件只控制独立检查，最终镜像依赖的 Dockerfile 阶段仍由 BuildKit 执行。勾选“加入上一组并行”可连续加入同一组，首项必须单独起组。每条流水线最多 8 个检查，组内检查全部通过或跳过后进入下一组。单项允许额外重试 0 至 2 次，共用构建超时。网络策略拒绝、认证失败、资源超限和取消不重试。检查脚本应能安全重复执行。

### 组合条件

流水线的 `limit` 设置每组并发上限，可选 1 至 8，默认 2。小型执行节点建议先保留默认值。每项检查可组合以下条件。

| 字段 | 示例 | 作用 |
| --- | --- | --- |
| when | branch | 仅分支，或用 tag 限定标签 |
| include | main,qa/* | 匹配任意一个短名称，星号可跨目录 |
| exclude | qa/private/* | 命中时跳过，优先于匹配规则 |
| sources | manual,webhook | 手动或 Git 推送，也可选 schedule、trigger_api、retry |

未设置的条件不限制执行。不同字段同时生效。名称列表最多 8 项，使用英文逗号分隔。整条流水线重试会保留原触发方式对应的检查，并额外运行匹配 retry 的检查。旧重试记录缺少原触发来源时，保守执行所有符合名称和类型条件的检查。

## Managed ingress deployments

The optional strategy field on a deployment or an automatic deployment rule accepts blue_green and canary. Omit it for existing behavior. Upgrade agents, workers and server before enabling strategies in the Web. Automatic rules still accept only development environments. Production approval and retry requirements remain in force.

Use a standard deployment first. Both strategies require an Agent with managed ingress, a previously committed route on the same host and target, and a candidate that serves GET / with HTTP 200–399. The private probe requires the expected response marker and reads up to 4 KiB. An existing route cannot be renamed during a rollout.

Blue-green checks the candidate privately before switching all traffic. Canary uses private checks, 10%, 50%, then full traffic. Each stage including full traffic receives three probes two seconds apart. Failure during preparation triggers restoration of the committed routes before candidate cleanup. If the gateway is unreachable, restoration can require retries. Once committed, rollback is a separate deployment. These probes do not evaluate aggregate user traffic or error budgets.

Run `sh deploy/rollout_integration_test.sh` from the repository root with Docker, Go, shasum and the pinned Caddy image available locally. The test uses an internal Docker network without publishing ports. It exercises a startup failure, an HTTP 503 after reaching 10%, successful promotion and a blue-green switch back.

### Custom rollout policy

Set rollout on a deployment or an automatic deployment rule. Upgrade Agents, workers and the API before using this field. For example, the following fragment checks 5xx responses and P95 at 7%, 33% and 100%.

```json
{
  "strategy": "canary",
  "rollout": {
    "steps": "7,33",
    "seconds": 60,
    "error_bps": 125,
    "p95_ms": 450,
    "minimum": 10
  }
}
```

Use one to five increasing whole percentages below 100. The final step is implicit. Blue-green accepts no intermediate percentages. Each traffic stage lasts 4–180 seconds with a 360-second total budget, excluding private preflight and drain time. With a metric threshold enabled, set at least 45 seconds per stage and a minimum request count. Use a window long enough for several scrapes. The Agent continues HTTP checks during this time. Omit both thresholds for HTTP-only checks.

Upgrade the collector with the Agent before setting thresholds. Public requests pass through a loopback listener per deployment. The managed listener still provides route totals. The server filters by organization, managed host, hostname and deployment alias. Private probes bypass the deployment listener. Estimated counts use Prometheus counter increases. Insufficient data or a breach aborts promotion.

Maintainers can set `rollout.watch` to true with thresholds. After success the worker checks non-overlapping windows of `seconds`. The report compares the current window with the previous deployment during the window preceding request creation. Only enabled metrics are shown. Missing samples reset the breach count. Two consecutive breaches of the same type request an audited rollback to the previous successful release for that slot. Production requires approval. Any newer deployment sequence ends the watch. Rollbacks do not inherit the policy.

## Revision history and scheduled builds

Edits retain up to 20 previous configurations. A maintainer can PATCH with `expected_version` and `restore_version` to create a new revision from a retained snapshot. References are checked again. History starts with the first edit after the upgrade.

Schedules use a fixed interval of 1 to 43,200 minutes or a numeric five-field UTC Cron expression with minutes set to zero. A delayed run skips missed slots and advances to the next future occurrence. Each run resolves the configured Git ref even if its commit has not changed. A build with trigger `schedule` can also trigger development deployment when enabled. Disable the schedule before retiring its credentials. The worker advances the schedule in the same transaction as build creation and audit recording.

## Runtime resources

Use an upgraded Agent for project runtime inventory operations. Create local Docker volumes and bridge networks on the target that runs the application. Manual deployments and automatic deployment rules accept up to eight named volumes under /data or /mnt and eight additional networks. Paths must be distinct and cannot overlap. Use unique names within each resource type. Legacy singular fields still work. Do not combine singular and plural forms of the same resource. Upgrade the Agent before using arrays.

Each automatic target has its own bindings in the build snapshot. The artifact carries these through to development deployment. Retry and rollback retain the source deployment's bindings. A rollback does not restore the volume contents. Only maintainers and owners can change a configuration with attached resources.

```json
{"bindings":{"volumes":[{"volume":"assets","path":"/data/assets","read_only":true},{"volume":"cache","path":"/mnt/cache"}],"networks":["frontend","backend"]}}
```

Select read-only access when writes are unnecessary. A live network connection change applies to that container only. Redeploy with the desired bindings to persist changes or unmount a volume. The Agent checks resource ownership and uses non-forced deletion. Back up data before deleting an unused volume.
