# 本地用户邀请

OwnDock 不开放公开注册。首个 Owner 通过 bootstrap 创建后，由 Owner 邀请同一 Organization 的其他本地用户；受邀者自己设置密码，再由 Owner 或 Project Maintainer 按 [Project 成员与权限](project-members.md) 分配 Project 角色。

## 为什么不用管理员代设密码

如果管理员创建账号时直接填写成员密码，管理员就会知道一份可登录的长期凭据，成员还需要通过聊天或邮件传递它。一次性邀请把这两个风险拆开：

- Owner 只填写成员邮箱；
- OwnDock 只在创建响应中显示一次随机邀请 Token，数据库只保存 SHA-256 哈希；
- 成员使用 Token 设置自己的密码；
- Token 成功使用、过期或被撤销后不能再次创建账号；
- 新账号只获得 Organization `viewer` 身份，不会自动访问任何 Project。

```mermaid
sequenceDiagram
    autonumber
    actor O as Owner
    participant API as OwnDock API
    participant M as MongoDB
    actor U as Invited user

    O->>API: POST /auth/invitations（email）
    API->>M: 保存 Token hash、24h 到期时间和 Audit
    API-->>O: 201 + 只显示一次的 Token
    O-->>U: 通过受信任渠道发送邀请链接/Token
    U->>API: POST /auth/invitations:accept（Token + 姓名 + 自设密码）
    API->>M: 事务消费邀请、创建 Viewer 用户/Session 和 Audit
    API-->>U: 201 + Bearer Session
    U->>API: 重放同一 Token
    API-->>U: 401 invalid_invitation
```

## Owner 创建邀请

```http
POST /api/v1/auth/invitations
Authorization: Bearer <owner-session>
Content-Type: application/json

{"email":"developer@example.com"}
```

成功响应带 `Cache-Control: no-store`，并包含一次显示的 `token`。前端可以提供一次复制按钮，但不能把 Token 写入 Local Storage、分析事件、错误上报或普通日志。默认有效期为 24 小时，可通过 `security.user_invitation_ttl` 在 15 分钟到 7 天之间调整。

Owner 可以查看安全元数据或撤销仍处于 active 的邀请：

```text
GET  /api/v1/auth/invitations
POST /api/v1/auth/invitations/{invitation_id}:revoke
```

列表不会返回明文 Token 或 `token_hash`。状态包括 `active`、`accepted` 和 `revoked`；MongoDB TTL 只清理已经到期且仍 active 的邀请，accepted/revoked 元数据和审计记录不会因为原到期时间被自动删除。

## 成员接受邀请

```http
POST /api/v1/auth/invitations:accept
Content-Type: application/json

{
  "token":"<one-time-token>",
  "display_name":"王小明",
  "password":"<member-selected-password>"
}
```

这个接口不接受已有用户 Session。成功时会在同一 MongoDB 事务中：

1. 条件消费仍 active、未过期、版本匹配的邀请；
2. 创建同一 Organization 内唯一邮箱、带可读姓名的 Viewer 用户；
3. 使用 Argon2id 保存密码哈希；
4. 创建受活跃 Session 上限治理的 Bearer Session；
5. 写入 `identity.invitation_accept` 审计事件。

无效、过期、已撤销、已接受或邮箱已经存在的邀请统一返回 `401 invalid_invitation`，避免匿名调用方用错误差异探测账号。密码不符合 12～128 字符规则时返回普通字段校验错误。

## 用户自行修改密码

已登录用户也可以通过 `PUT /api/v1/auth/me` 修改自己的可读姓名。姓名为 2～80 个字符，更新会写入 `identity.profile_update` 审计；邮箱和角色不能由这个接口修改。后续认证、成员列表、审计和运维记录会使用新姓名。

已登录用户可以提交当前密码和新密码：

```http
PUT /api/v1/auth/password
Authorization: Bearer <current-session>
Content-Type: application/json

{"current_password":"<current-password>","new_password":"<new-password>"}
```

服务端重新校验当前密码，新密码必须为 12～128 个字符且不能与当前密码相同。成功时，密码 hash 更新、其他 Session 删除和 `identity.password_changed` 审计在同一 MongoDB 事务中提交；响应返回 `revoked_sessions` 数量并固定为 `Cache-Control: no-store`。当前 Session 保留，其他设备和客户端立即失效。登录写 Session 时以校验过的旧 password hash 作为并发条件，因此密码轮换提交后，并发的旧密码登录不能补写 Session。

当前密码错误返回 `403 current_password_invalid`；并发密码修改返回 `409 password_conflict`，客户端必须重新输入当前密码。

```mermaid
sequenceDiagram
    autonumber
    actor U as Current user
    participant API as Identity API
    participant DB as MongoDB Transaction
    participant A as Audit Store

    U->>API: PUT /auth/password<br/>current + new password
    API->>API: Authenticate current Bearer Session
    API->>API: Verify current hash and hash new password
    API->>DB: Conditional update by old password hash
    DB->>DB: Keep current Session; delete all other user Sessions
    API->>A: identity.password_changed
    DB-->>API: Commit atomically
    API-->>U: revoked_sessions
```

## Owner 辅助密码恢复

成员忘记密码时，Owner 可在成员管理中签发一次性重置链接。默认有效期为 30 分钟，可通过 `security.password_reset_ttl` 在 15 分钟到 24 小时之间调整：

```text
POST /api/v1/auth/users/{user_id}/password-resets
POST /api/v1/auth/password-resets:complete
```

签发接口只允许 Owner 操作同一 Organization 用户；明文 Token 只在 `no-store` 响应中出现一次，数据库只保存 SHA-256 哈希。为同一用户再次签发会立刻撤销此前 active 的链接。Web 把 Token 放在 URL fragment 中，浏览器不会在页面请求中发送它。

完成重置会在一个 MongoDB 事务中条件消费未过期 Token、以旧密码哈希防止并发覆盖、写入新 Argon2id 哈希、递增 Session revision、删除该用户全部 Session，并记录 `identity.password_reset_complete`。无效、过期、撤销、已使用和并发失效统一返回 `401 invalid_password_reset`。签发与完成分别记录审计。完成后不自动登录，用户必须用新密码重新认证。

### 唯一 Owner 的离线恢复

如果唯一 Owner 已无法登录，安装运维人员可在 Server 主机上使用同一个受限配置签发一次性链接，无需开放匿名账号枚举或邮件接口：

```bash
./owndock recover-owner \
  -conf /etc/owndock/config.yaml \
  -email owner@example.com \
  -web-origin https://ops.example.com
```

该命令要求 Product 和 MongoDB 已启用，只接受 Organization Owner，使用现有 `security.password_reset_ttl`，并输出一次 JSON，其中 `reset_url` 的 Token 位于 fragment。若省略 `-web-origin`，输出相对路径 `/reset-password#token=...`。明文链接不会写入应用日志；终端输出仍属于 Secret，必须通过批准的保密渠道交付，禁止进入工单、Shell 调试日志或共享剪贴板历史。

离线签发会撤销该用户之前的 active 重置链接，并记录 `identity.password_reset_operator_create`，操作者标记为 `system:operator-recovery`。用户完成重置后，所有旧 Session 仍按上述事务流程立即失效。命令需要读取 MongoDB 凭据，因此只应在受审计的 Server 运维边界内执行，不能封装成公网接口。

## 用户元数据

Owner 可以读取 Organization 的安全用户列表：

```text
GET /api/v1/auth/users
```

响应只包含 ID、Organization ID、姓名、规范化邮箱、Organization 角色和创建时间，不包含密码哈希、Session Token 或邀请 Token。姓名用于成员列表、当前账号和审计操作者展示，避免把内部用户 ID 暴露为主要身份；旧账号没有姓名时安全回退到邮箱。当前本地邀请用户的 Organization 角色固定为 Viewer；实际开发、维护或只读权限由 Project Member 绑定决定。Owner 是唯一的 Organization 全局管理角色。

## Owner 管理成员会话

账号疑似泄漏、成员离职或设备丢失时，Owner 可以查看同一 Organization 用户的活跃会话安全摘要，并撤销一个或全部会话：

```text
GET    /api/v1/auth/users/{user_id}/sessions
DELETE /api/v1/auth/users/{user_id}/sessions/{session_id}
DELETE /api/v1/auth/users/{user_id}/sessions
```

列表只包含 Session ID、创建时间和过期时间，不返回 Bearer Token 或 `token_hash`，响应固定为 `Cache-Control: no-store`。单个撤销和全部撤销分别形成 `identity.session_revoke_admin` 与 `identity.session_revoke_all_admin` 审计事件，并和 Session 删除在同一 MongoDB 事务中提交。不存在或属于其他 Organization 的用户统一返回 404。

管理员入口不能撤销当前 Owner 自己正在使用的 Session，也不能通过“全部撤销”把当前 Owner 踢下线；Owner 应使用普通自助 Session 接口选择自己的其他会话，或调用 logout 结束当前会话。这个约束避免误操作中断唯一的管理入口。

## 成员停用与恢复

仅撤销 Session 不能完成离职或账号泄漏处置，因为用户仍可用原密码再次登录。Owner 可停用同一 Organization 内的非 Owner 用户，并在需要时恢复：

```text
POST /api/v1/auth/users/{user_id}:disable
POST /api/v1/auth/users/{user_id}:enable
```

停用与以下操作在一个 MongoDB 事务中完成：标记用户为 `disabled`、记录操作者和时间、递增 Session revision、撤销全部 Session、撤销全部 active 密码重置链接，并写入 `identity.user_disable` 审计。登录、Bearer Session 认证、Terminal Session 复核和密码重置完成都会拒绝已停用用户；并发登录写 Session 时也会再次检查停用状态，避免检查与提交之间的竞态。

恢复只清除停用状态并写入 `identity.user_enable` 审计，不恢复任何旧 Session 或重置链接，用户必须重新登录。Owner 账号不能通过这组接口停用，避免锁死 Organization。重复停用或恢复为幂等成功；并发状态变化返回 `409 user_status_conflict`，客户端应刷新成员列表。

```mermaid
sequenceDiagram
    autonumber
    actor O as Owner
    participant API as Identity API
    participant M as MongoDB Transaction
    participant A as Audit Store
    actor U as Organization user

    O->>API: GET /auth/users/{user}/sessions
    API->>M: 校验同 Organization 并查询未过期 Session
    M-->>O: 安全会话摘要（无 Token/hash）
    O->>API: DELETE /auth/users/{user}/sessions
    API->>M: 开始事务并删除该 user 的全部 Session
    API->>A: identity.session_revoke_all_admin
    M-->>API: 提交
    API-->>O: revoked_sessions 数量
    U->>API: 使用旧 Bearer Token 请求
    API-->>U: 401 unauthenticated
```

## Organization 单点登录（OIDC）

安装运维人员可以启用一个标准 OpenID Connect Provider。OwnDock 使用 Authorization Code、PKCE S256、`state` 和 `nonce`；浏览器中的流程数据放在 10 分钟有效的签名 `HttpOnly`、`SameSite=Lax` Cookie 中。回调成功后只把 2 分钟有效、一次消费的交换 Token 放入固定 `/login` 页面的 fragment，Bearer Token 不进入 URL。

```yaml
security:
  oidc:
    enabled: true
    provider_name: Company SSO
    issuer: https://identity.example.com
    client_id: owndock
    client_secret_file: /run/secrets/owndock-oidc-client-secret
    redirect_url: https://ops.example.com/api/v1/auth/oidc/callback
    web_login_url: https://ops.example.com/login
```

`issuer` 必须是精确 HTTPS URL；回调和登录页必须同源，生产环境必须使用 HTTPS（仅 loopback 本地开发允许 HTTP）。Client Secret 只从绝对路径的有界普通文件读取，不写入配置、数据库或 API 响应。Provider discovery、授权端点和 Token 端点不使用进程环境中的代理，拒绝重定向，并要求 TLS 1.2 以上。

SSO 不自动创建用户。Owner 仍先通过邀请创建成员；用户第一次 SSO 登录时，ID Token 必须包含与现有用户完全匹配的规范化邮箱，并且 `email_verified=true`，随后 OwnDock 把 Provider 的 `issuer + subject` 固定绑定到该用户。以后以该稳定 subject 登录，不因 Provider 邮箱显示变化而换绑。一个 Provider subject 或一个用户不能绑定到不同身份；停用用户会同时阻断本地登录、SSO 登录和现有 Session。

公开浏览器流程为：

```text
GET  /api/v1/auth/oidc
GET  /api/v1/auth/oidc/start
GET  /api/v1/auth/oidc/callback
POST /api/v1/auth/oidc/exchange
```

配置发现接口在关闭时只返回 `enabled=false`。Web 会立即从地址栏清除回调 fragment，再原子消费交换 Token；过期、重放和畸形 Token 统一返回 `401 invalid_oidc_exchange`。首次绑定和每次成功登录分别记录 `identity.oidc_bind` 与 `identity.oidc_login` 审计。保留本地密码登录，便于 Provider 故障时按安装方策略恢复访问。

## 当前边界

- 不发送邮件；Owner 需要通过自己信任的渠道传递一次性 Token；
- 不开放公开注册、管理员代设密码或可回读密码；
- 已支持非 Owner 成员的停用/恢复；停用立即阻断登录与旧会话，恢复不会复活旧凭据；
- 已支持 Owner 辅助及安装运维人员离线签发的一次性密码恢复；暂不支持邮件自助找回和外部身份自助恢复；
- 已支持安装级单 Provider OIDC 登录和现有用户预配绑定；不支持公开注册、JIT 自动建号、SCIM、多 Provider 或 IdP 发起登录；
- 邀请完成账号创建，不等于已经获得 Project 权限；未绑定时 Project 列表为空，绑定、改角色或移除在下一次请求立即生效。
