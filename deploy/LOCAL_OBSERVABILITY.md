# 本地日志和监控

在后端项目根目录执行 `docker compose -f deploy/local-observability.compose.yaml up -d`。首次启动需等待 Loki 初始化。用以下命令确认服务返回 HTTP 200。

```sh
curl -fsS http://127.0.0.1:3100/ready
curl -fsS http://127.0.0.1:9090/-/ready
curl -fsS http://127.0.0.1:8000/readyz
```

本机 API 使用 configs/local-dev.yaml。Loki 和 Prometheus 只绑定回环地址，数据保存在 Docker 命名卷中，保留期设置为 30 天。Docker 启动后两项服务会自动重启，手动停止的服务除外。

Loki 保存节点上报的运行日志。Prometheus 接收 OpenTelemetry 指标。项目需要在线节点、日志采集和指标采集器才会产生数据。查询时选择对应的组织、项目和时间范围。验收环境使用独立组织，日常项目看不到验收数据。

本地配置请复制 `configs/local-dev.example.yaml` 到 `configs/local-dev.yaml`，将 Registry 三个文件路径改为本机绝对路径。请勿提交本地配置。
