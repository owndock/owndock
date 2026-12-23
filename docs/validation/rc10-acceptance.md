# Community RC.10 验收记录

本次使用 [后端 RC.10](https://github.com/owndock/owndock/releases/tag/v0.1.0-rc.10) 和 [Web RC.10](https://github.com/owndock/owndock-web/releases/tag/v0.1.0-rc.10)。候选安装器包含后续修复，原标签和镜像保持不变。生产验收待完成。

| 组件 | 验收版本 |
| --- | --- |
| 后端 | `f3a67d6062e93b77f67273fde43dbdf75ec0af13` |
| Web | `91daeb09d95475537c80e76c9807ce6ac14515ed` |
| Server 镜像 | `sha256:f4be504f0dcd6635f49137276c6df1413fc94d17f64a24f2d87f4592456cc9f1` |

## 安装与升级

- [基础安装](https://github.com/owndock/owndock/actions/runs/51316431012)在 amd64 和 arm64 上通过公网下载、签名验证、RC.9 → RC.10 → RC.9 和登录检查。
- [完整安装](https://github.com/owndock/owndock/actions/runs/51321270781)使用候选安装器 7cb9234。Ubuntu 24.04 的 amd64、arm64 两个任务均通过 RC.9 安装、RC.10 在线升级和回退 RC.9。每一步校验 Web 与 API 版本、10 个服务的运行状态、构建组件镜像和 Registry 未认证响应。升级和回退后均可使用原账号登录。
- 在 Docker Desktop 隔离环境使用 RC.10 镜像、本地集成标签和独立网段。启用 Registry HTTPS、Agent 双向 TLS、构建凭据、Loki 和 Prometheus。未覆盖可选异地备份与供应链服务。

复测时，在 main 上手动运行 community-release-compatibility 工作流，选择 full 并填写 v0.1.0-rc.10。完整模式对两个版本使用同一工作流提交的安装器，各版本镜像单独验签。基础模式使用各发布标签的安装脚本。

## 从 Git 推送到回滚

真实私有仓库两次推送均收到 HTTP 202。BuildKit 从 Git 构建，推送到独立 HTTPS Registry，Agent 在隔离 Docker 主机部署。每次检查容器健康、镜像摘要和应用版本响应。

| 操作 | 镜像 SHA-256 前 12 位 | 应用响应 |
| --- | --- | --- |
| 第一次推送 | 89a86b4da5f7 | 版本 A |
| 第二次推送 | 61f70a445257 | 版本 B |
| 调用部署回滚接口 | 89a86b4da5f7 | 版本 A |

本次为验收仓库单独配置读取凭据。首次构建被出口网关拒绝，放行 Docker Hub 实际使用的 production.cloudfront.docker.com:443 后重测通过。临时 Webhook 已删除，转发已关闭。

项目日志接口返回 7 条事件。安装节点采集器后，监控接口返回 CPU、内存、网络收发和磁盘读写共 6 类指标。此次应用直接检查容器响应，未验证托管入口的 HTTP 错误率和延迟。

## 隔离故障演练

同一台物理机内运行 3 台虚拟机。数值均为单次观察结果，不代表生产可用性承诺。

| 场景 | 观察结果 |
| --- | --- |
| 选中的虚拟机断电 | 0.65 秒接管，3.75 秒恢复，原磁盘标记一致 |
| 模拟一个站点的两台虚拟机同时下线 | 0.35 秒移除故障站点，剩余节点继续响应 |
| 临时 HTTPS 入口失效 | 3.11 秒自动切换，恢复后 6 次请求覆盖 3 个节点，两个重启节点均保留原磁盘 |

## 正式版前

在独立故障域验证生产入口切换、数据库故障转移、对象存储恢复和数据一致性。保留原始证据，按[发布条件](../release-readiness.md)完成独立复核和签名。当前记录不用于签发稳定标签。
