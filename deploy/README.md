# 0waf 部署与运维手册

本手册是 0waf 单节点部署与运维的权威入口。架构约束摘要见 [docs/06-deployment-and-operations.md](../docs/06-deployment-and-operations.md)，组件契约见 [docs/03-nginx-module.md](../docs/03-nginx-module.md)、[docs/04-go-control-plane.md](../docs/04-go-control-plane.md) 与 [docs/05-detection-and-rules.md](../docs/05-detection-and-rules.md)。

## 1. 支持范围

- 版本：`v0.2.1`；支持 `linux/amd64` 与 `linux/arm64`；
- 部署形态：Docker Compose 单容器 appliance，`network_mode: host`，不使用端口映射；
- 前置条件：Docker Engine 与 Docker Compose v2（`docker compose version` 可用）；
- 发布镜像：`docker.io/0waf/0waf:v0.2.1`；不使用 Docker Official Images；
- 镜像组成：固定版本 `0waf/libwaf` 基础镜像（NGINX 1.30.9 + 静态链接的 `ngx_http_waf_module.so`，无 `libwaf.so`）+ 从固定版本 `0waf/libwaf-tools` 复制的 `waf-eval` + `wafd` + Web 控制台 + GeoIP 数据；
- 不提供宿主机直装脚本、systemd unit 或主机预检脚本；不要将 `wafd`、NGINX 或 `/etc/waf` 直接安装到宿主机；
- 不支持多节点、HA、远程 Agent、enroll、mTLS 或跨节点 CC/封禁同步；
- 规则不内置于镜像，由官方托管规则服务通过签名 feed 或离线规则包交付；离线导入支持无签名最小全量规则包与签名 feed 规则包（签名包使用已配置公钥验签并执行 `sequence` 防回滚）；规则服务不提供自托管镜像。

发布契约通过 `libwaf.lock.json` 固定 `0waf/libwaf` 与 `0waf/libwaf-tools` 的版本、digest 与 `contract.json` 哈希：

- `0waf/libwaf@sha256:41c3b4238a406514427dbf88c4537b4810940ab474919ebcd1d2b05a6ad1192e`
- `0waf/libwaf-tools@sha256:5936977f4443e981567c50555bc7a460411d2dfdbd98c5ce27a40c49b0af7b53`

`docker/Dockerfile` 默认使用上述 digest，可在本地通过 `--build-arg` 覆盖；`python3 scripts/check-libwaf-lock.py` 在 CI 中校验锁文件与 Dockerfile 默认值一致。

## 2. 快速部署

### 2.1 使用发布镜像

直接用 `docker run` 启动时同样必须使用 host 网络，不要加 `-p` 端口映射：

```bash
docker run -d \
  --name 0waf \
  --restart unless-stopped \
  --network host \
  -v waf-etc:/etc/waf \
  -v waf-lib:/var/lib/waf \
  -v waf-log:/var/log/waf \
  -e WAF_RULE_FEED_URL="${WAF_RULE_FEED_URL:-}" \
  -e WAF_RULE_FEED_TOKEN="${WAF_RULE_FEED_TOKEN:-}" \
  -e WAF_RULE_FEED_PUBLIC_KEY="${WAF_RULE_FEED_PUBLIC_KEY:-}" \
  0waf/0waf:v0.2.1
docker exec 0waf cat /var/lib/waf/initial-admin-password
curl -fsS http://127.0.0.1:8443/healthz
```

仓库的 `compose.yaml` 默认引用本地镜像 `0waf:latest`，并已透传全部规则 feed 环境变量（默认空值，不写死 token 或公钥）；`WAF_RULE_FEED_URL` 未设置时回退到内置默认地址 `https://0waf.seclover.com/api/v1/feed/latest`。使用已发布镜像时，添加一个 Compose 覆盖文件固定镜像版本：

```yaml
# compose.release.yaml
services:
  waf:
    image: 0waf/0waf:v0.2.1
```

```bash
export WAF_RULE_FEED_URL="<deployer-provided-rule-feed-url>"
export WAF_RULE_FEED_PUBLIC_KEY="<deployer-provided-ed25519-public-key>"
# 可选：export WAF_RULE_FEED_INTERVAL=24h   # 或 off
# token 为敏感值，建议通过临时环境变量或 Compose secret 注入，不要提交：
# export WAF_RULE_FEED_TOKEN="<subscription-token>"
docker compose -f compose.yaml -f compose.release.yaml up -d
docker compose ps
docker compose logs -f waf
```

### 2.2 从源码构建本地镜像

```bash
docker build -f docker/Dockerfile -t 0waf:latest .
docker compose up -d
```

构建默认使用 `libwaf.lock.json` 固定的 `0waf/libwaf` 与 `0waf/libwaf-tools` digest。本地开发可覆盖：

```bash
docker build \
  --build-arg LIBWAF_IMAGE=0waf/libwaf:<tag-or-digest> \
  --build-arg LIBWAF_TOOLS_IMAGE=0waf/libwaf-tools:<tag-or-digest> \
  --build-arg WAF_RULE_FEED_DEFAULT_PUBLIC_KEY=<hex-or-base64> \
  --build-arg WAF_RULE_FEED_DEFAULT_KEY_ID=v1 \
  -f docker/Dockerfile -t 0waf:latest .
```

`WAF_RULE_FEED_DEFAULT_PUBLIC_KEY` 仅用于正式发布构建注入官方 Ed25519 公钥（单行 hex/base64，不接受 PEM；不传则公开构建无默认公钥并 fail-closed）。`WAF_RULE_FEED_DEFAULT_KEY_ID` 缺省为 `v1`。运行期仍可用 `WAF_RULE_FEED_PUBLIC_KEY`/`WAF_RULE_FEED_PUBLIC_KEYS` 覆盖或追加公钥。

构建期可选设置 `HTTP_PROXY`、`HTTPS_PROXY`、`NO_PROXY`（只传给构建，不要写进仓库），以及 `GEOIP_DB_URL`、`GEOIP_DB_SHA256` 覆盖 GeoIP 下载源与校验值。

### 2.3 启动后检查

```bash
docker compose ps
curl -fsS http://127.0.0.1:8443/healthz
curl -fsS http://127.0.0.1:18080/__waf/status
```

- Web 控制台：默认 `http://127.0.0.1:8443`；远程访问需显式配置受信 HTTPS 反向代理；
- 健康检查：`/healthz`；
- 诊断状态：`127.0.0.1:18080/__waf/status`；
- Prometheus 指标：`127.0.0.1:18080/__waf/metrics`（仅回环）。

控制面默认仅监听 `127.0.0.1:8443`，`WAF_COOKIE_SECURE` 默认 `true`。需要远程访问时显式设置非回环 `WAF_CONTROL_LISTEN`，同时保持认证启用和 Secure Cookie，并通过 `WAF_CONTROL_TRUSTED_PROXIES` 列出实际终止 HTTPS 的反向代理 CIDR；否则 `wafd validate` 拒绝启动。控制面会拒绝非回环明文请求（HTTP 426），并仅在 HTTPS（直连 TLS 或受信代理 `X-Forwarded-Proto: https`）下发送 HSTS。

若必须在受信任网络中通过明文 HTTP 访问控制台，可显式设置 `WAF_CONTROL_ALLOW_INSECURE=true`（**默认关闭**）并将 `WAF_COOKIE_SECURE` 设为 `false`。该开关仅放宽 `cookie_secure` 与 `trusted_proxies` 校验并关闭运行时 426 拦截；认证仍必须启用。开启后启动日志会打印显著 WARN，请仅限受信任网络使用。

## 3. 容器拓扑与启动行为

### 3.1 进程与账户

入口脚本 `/usr/local/bin/waf-entrypoint` 按以下顺序启动并监管：

```text
wafd logd (waf)
  -> nginx (master root，workers www-data，仅附加组 waf-events)
  -> wafd deployer (root，主组 waf)
  -> wafd control (waf)
```

本地 socket：

- `/run/waf-events/events.sock`：`waf:waf-events 0660`，父目录 `waf:waf-events 2750`，NGINX worker 可写事件但不可替换 socket；
- `/run/waf-log/forward.sock`：`waf:waf 0660`，父目录 `waf:waf 0750`，`control`/`deployer`/入口脚本投递审计与运维日志的内部 Unix datagram 入口；NGINX worker 不可访问；
- `/run/waf-log/control.sock`：`waf:waf 0600`，父目录 `waf:waf 0750`，仅控制面与 root 诊断使用并对 `SO_PEERCRED` 校验 UID，用于查询状态、应用 syslog 配置与测试发送；
- `/run/waf/deployer.sock`：`root:waf 0660`，父目录 `/run/waf` 为 `root:waf 0750`，仅 root 与 `waf` 可访问；
- `/run/waf-ban/ban.sock`：`root:waf 0660`，父目录 `root:waf 0750`；由 NGINX master 绑定监听，worker 0 继承 fd 接收，封禁管理热更新使用。

固定账户为 `waf`（999:999）与 `www-data`（33:33），另有专用组 `waf-events`。`www-data` 不属于控制面组 `waf`，仅加入 `waf-events` 以写入事件 socket。NGINX worker 不以 root 运行。任一子进程异常退出会使入口以非零状态结束容器，由 `restart: unless-stopped` 重启；`SIGTERM`/`SIGINT` 优雅停止子进程。

### 3.2 每次启动的行为

1. 修复持久卷目录所有权与权限；
2. 根据环境变量与默认值生成 `/etc/waf/waf.yaml`（`root:waf 0440`），并执行 `wafd validate`；手工修改会在重启时被覆盖；
3. 若 `/var/lib/waf/admin-password.phc` 不存在，则使用 `WAFD_ADMIN_PASSWORD` 或生成 32 字节随机密码，写入哈希文件与一次性明文文件 `/var/lib/waf/initial-admin-password`（均 `root:root 0600`）；首次成功登录后由控制面自动删除明文文件；
4. 若 `/etc/waf/cert-master.key` 不存在，则生成 32 字节主密钥（`waf:waf 0400`）；
5. 校验配置后先启动 `logd` 并等待 `/run/waf-events/events.sock`、`/run/waf-log/forward.sock` 与 `/run/waf-log/control.sock` 就绪；`logd` 在启用外发前读取 `waf.yaml` 基线，并只读查询 `control.db` 中已保存的 UI syslog 覆盖；
6. 若 `/etc/waf/nginx/active.conf` 不存在，生成引导 Pack v2、包含回环诊断 server 的 `active.conf`，重新生成 `nginx.conf`（临时目录位于 `/run/waf-nginx`），并执行 `nginx -t`；持久卷中的旧版 `active.conf` 会迁移已知的旧 socket 路径；
7. 启动 NGINX、`deployer`、`control` 并等待就绪；`control` 启动后校准持久化 syslog 覆盖；
8. 规则目录为空时正常启动并提示“未加载漏洞规则”；已配置 `WAF_RULE_FEED_URL` 且提供了可用公钥时，`wafd control` 自动尝试一次在线 feed（失败或未配置公钥时保持空规则并记录状态，不会跳过验签）。

当前源码生成的 NGINX 包装配置包含 `client_body_buffer_size 1m`：每个活跃上传请求最多在内存中缓冲 1 MiB，超过后继续使用临时文件；并发 N 个大请求时应按约 N × 1 MiB 评估 worker 内存。该默认值自 `0waf/0waf:v0.1.1` 镜像起生效，`v0.1.0` 镜像不包含此改动。

从 `0waf/0waf:v0.2.1` 起，检测模块将运行期解码、匹配与 Body 窗口缓冲限制在有界 worker 内存内，并在检查结束后归还临时页面；启动期规则编译也避免将一次性编译内存留在 master 中。实际 RSS 仍取决于并发请求、Body 大小/窗口配置、规则数量与站点设置，容量评估应结合 `client_body_buffer_size`、`waf_body_stream_limit`、`waf_body_window` 和压测峰值，而不是只参考空闲占用。

容器健康检查读取入口生成的 `/run/waf/control-health-url`，与 `WAF_CONTROL_LISTEN`/`WAF_CONTROL_PORT` 保持同步（`interval 10s`、`timeout 3s`、`retries 5`、`start_period 20s`）。

## 4. 网络、端口与防火墙

- `compose.yaml` 固定 `network_mode: host`，没有 `ports:` 映射；容器与宿主机共享网络命名空间；
- 控制面默认监听 `127.0.0.1:8443`（`WAF_CONTROL_LISTEN` 或 `WAF_CONTROL_PORT` 可调整）；
- 非回环控制面监听要求 `control.auth.enabled=true`、`control.auth.cookie_secure=true` 与 `WAF_CONTROL_TRUSTED_PROXIES`/`control.trusted_proxies` 非空；远程明文 HTTP 会被拒绝。反向代理必须覆盖或追加 `X-Forwarded-For`/`Forwarded` 并设置 `X-Forwarded-Proto: https`；显式开启 `WAF_CONTROL_ALLOW_INSECURE=true`（默认关闭）时，仅放宽 `cookie_secure`/`trusted_proxies` 与运行时 426 拦截，认证仍不可关闭；
- 诊断 server 只监听 `127.0.0.1:18080`（`WAF_STATUS_PORT` 可调整），提供 `/__waf/status` 与 `/__waf/metrics`；
- 在控制台创建 HTTP/HTTPS 监听器后，直接绑定宿主机地址与端口（例如 `80`/`443`），无需重建容器或修改端口映射；
- host 网络保留真实客户端源 IP，不使用 `remote_ip` 或 Docker 网桥网关变通方案；
- `WAF_TRUSTED_PROXIES` 只作用于业务 NGINX 数据面；控制面的可信反向代理必须使用独立的 `WAF_CONTROL_TRUSTED_PROXIES`（`control.trusted_proxies`）。未列入控制面受信列表的直连请求会忽略 `X-Forwarded-For`/`Forwarded`；登录锁定与审计使用解析后的真实客户端 IP，直连回环地址保留独立本地恢复桶；
- 容器不挂载 Docker socket，不依赖宿主机 NGINX 或宿主机服务管理器；
- 不要把控制面或诊断端口暴露到不可信网络；诊断端口只应允许本机访问。

## 5. 环境变量

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `WAFD_ADMIN_PASSWORD` | 空 | 无持久化哈希时首次启动的管理员密码；不记录到日志或镜像 |
| `WAF_CONTROL_PORT` | `8443` | `WAF_CONTROL_LISTEN` 为空时控制面端口 |
| `WAF_CONTROL_LISTEN` | 空（`127.0.0.1:$WAF_CONTROL_PORT`） | 显式控制面监听 `host:port`；设置后优先于 `WAF_CONTROL_PORT`。非回环地址要求认证、Secure Cookie 与 `WAF_CONTROL_TRUSTED_PROXIES` |
| `WAF_CONTROL_TRUSTED_PROXIES` | 空 | 逗号分隔的控制面 HTTPS 反向代理 CIDR；仅来自这些对端的转发头用于真实客户端 IP、登录锁定/审计与 TLS 判定 |
| `WAF_CONTROL_ALLOW_INSECURE` | `false` | 受信任网络中明文 HTTP 暴露控制面的逃生开关；仅放宽 `cookie_secure`/`trusted_proxies` 与 426 拦截，认证仍必须启用。生产环境不应开启 |
| `WAF_STATUS_PORT` | `18080` | 回环诊断端口 `127.0.0.1:$WAF_STATUS_PORT` |
| `WAF_COOKIE_SECURE` | `true`（Compose/入口） | 会话 Cookie `Secure` 标志；仅回环明文调试可显式设为 `false` |
| `WAF_AUDIT_RETENTION_DAYS` | `90` | 审计日志保留天数（1–3650）；后台维护定期清理并告警 |
| `WAF_AUDIT_MAX_ROWS` | `200000` | 审计日志行数上限（1000–1000000）；超限时删除最旧行并告警 |
| `WAF_LOG_REQUEST_SAMPLES` | `true`（Compose/入口） | 是否存储有界、脱敏的 `request.body_excerpt`；`false` 清除已存 body 摘录 |
| `WAF_EVENT_DATABASE` | 空（`/var/lib/waf/events.db`） | 可选事件库绝对路径；用于为控制库与事件库分配独立卷或文件系统 quota |
| `WAF_LOG_MAX_DB_BYTES` | `268435456`（256 MiB） | 事件库目标字节上限（主库 + 有界 WAL）；写入前检查并驱逐最旧事件，无法容纳时丢弃并计数 |
| `WAF_LOG_MAX_EVENT_ROWS` | `200000` | 事件库行数上限；超限时驱逐最旧事件并计数 |
| `WAF_NGINX_STATUS_URL` | 派生为 `http://127.0.0.1:${WAF_STATUS_PORT}/__waf/status` | deployer 与漂移检查使用的状态 URL；必须为 `http(s)` |
| `WAF_GEOIP_DB` | 空 | 空使用内嵌 DB-IP Lite；绝对路径覆盖；`off`/`false`/`disabled`/`none` 关闭 GeoIP |
| `WAF_TRUSTED_PROXIES` | 空 | 逗号分隔的业务 NGINX 数据面可信代理 CIDR；与控制面 `WAF_CONTROL_TRUSTED_PROXIES` 独立 |
| `WAF_RULE_FEED_URL` | 空（内置默认 `https://0waf.seclover.com/api/v1/feed/latest`） | 默认规则 feed 地址；未设置时回退到内置官方地址。控制面保存的 URL 覆盖优先于此默认值 |
| `WAF_RULE_FEED_TOKEN` | 空 | 一次性 bootstrap 订阅 token：仅在数据库尚无 token 时使用，用主密钥派生密钥加密存入 SQLite；不写入 `waf.yaml`、不记录日志、只写不回显（状态只显示掩码）。清除方式见下方说明 |
| `WAF_RULE_FEED_PUBLIC_KEY` | 空 | Ed25519 验签公钥（64 位 hex、base64 或 PKIX PEM）。公开构建不内置默认公钥；未配置时在线 feed 验签 fail-closed |
| `WAF_RULE_FEED_PUBLIC_KEYS` | 空 | 额外可信公钥列表，逗号分隔的 `key_id=public_key`，用于多公钥/换钥 |
| `WAF_RULE_FEED_KEY_ID` | 空 | `WAF_RULE_FEED_PUBLIC_KEY` 对应的 `key_id`；为空时使用 `v1` 或构建注入的默认值 |
| `WAF_RULE_FEED_INTERVAL` | 空（wafd 默认 `24h`） | 定时检查周期；设为 `off`（也接受 `disabled`/`false`/`0`）关闭；其余为 1s–168h 的 Go duration |
| `WAF_RULE_FEED_ALLOW_INSECURE` | 空（默认 `false`） | 仅允许回环地址（`localhost`/`127.0.0.1`/`::1`）上的明文 HTTP feed，用于本地测试；非回环 HTTP 仍被拒绝 |
| `WAF_SYSLOG_ENABLED` | `false` | 启用远程 syslog 外发；需同时设置 `WAF_SYSLOG_TRANSPORT` 与 `WAF_SYSLOG_ADDRESS`（或通过 UI 保存覆盖） |
| `WAF_SYSLOG_TRANSPORT` | 空 | `udp` / `tcp` / `tls`；启用时必填，不隐式选择明文 UDP |
| `WAF_SYSLOG_ADDRESS` | 空 | 目标 `host:port`（端口显式；IPv6 使用 `[addr]:port`）；启用时必填 |
| `WAF_SYSLOG_FACILITY` | `local0` | RFC 5424 facility 名称（`kern`…`local7`） |
| `WAF_SYSLOG_HOSTNAME` | 空 | RFC 5424 HOSTNAME 覆盖；空使用容器 hostname |
| `WAF_SYSLOG_MAX_MESSAGE_BYTES` | `33792` | 单条 RFC 5424 消息上限（512–65535；UDP 不超过 65507）；超限整条丢弃并计数 |
| `WAF_SYSLOG_TIMEOUT` | `5s` | dial / TLS 握手 / write 超时（Go duration，100ms–30s） |
| `WAF_SYSLOG_QUEUE_CAPACITY` | `2048` | 每个启用来源的队列条数上限（1–65536） |
| `WAF_SYSLOG_QUEUE_MAX_BYTES` | `8388608` | 每个启用来源的队列字节上限（64 KiB–256 MiB，且不小于消息上限） |
| `WAF_SYSLOG_SOURCE_EVENTS` | `true` | WAF 安全事件来源开关（启用 syslog 后默认开启） |
| `WAF_SYSLOG_SOURCE_AUDIT` | `false` | 审计日志来源开关（默认关闭） |
| `WAF_SYSLOG_SOURCE_OPS` | `false` | 运维日志总开关（默认关闭） |
| `WAF_SYSLOG_OPS_MIN_LEVEL` | `info` | 运维日志过滤级别：`debug`/`info`/`warn`/`error` |
| `WAF_SYSLOG_OPS_WAFD` | `true` | 运维日志子项：`control`/`deployer`/`logd` 进程日志（运维总开关开启后生效） |
| `WAF_SYSLOG_OPS_NGINX` | `true` | 运维日志子项：NGINX 错误日志文件（访问日志保持关闭） |
| `WAF_SYSLOG_OPS_ENTRYPOINT` | `true` | 运维日志子项：容器入口脚本日志 |
| `WAF_SYSLOG_TLS_SERVER_NAME` | 空 | TLS 证书校验/SNI 主机名覆盖；空使用目标地址中的主机名/IP |
| `WAF_SYSLOG_TLS_CA_FILE` | 空 | 可选自定义 CA 文件绝对路径；空使用系统根证书 |
| `WAF_SYSLOG_TLS_CLIENT_CERT_FILE` | 空 | 可选 mTLS 客户端证书文件绝对路径；须与私钥同时配置 |
| `WAF_SYSLOG_TLS_CLIENT_KEY_FILE` | 空 | 可选 mTLS 客户端私钥文件绝对路径；须与证书同时配置 |
| `WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY` | `false` | 显式跳过 TLS 证书/主机名校验（仅 `transport=tls` 可用；开启时 UI 与日志告警） |
| `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` | 空 | 可选构建期代理参数；不要提交真实代理地址 |
| `LIBWAF_IMAGE` / `LIBWAF_TOOLS_IMAGE` | 见 `libwaf.lock.json`（默认已按 digest 固定） | Docker 构建参数；发布构建与 CI 校验锁文件 digest |
| `GEOIP_DB_URL` / `GEOIP_DB_SHA256` | 见 `docker/Dockerfile` | Docker 构建参数：GeoIP 下载地址与固定 SHA-256 |
| `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY` / `WAF_RULE_FEED_DEFAULT_KEY_ID` | 空 / `v1` | Docker 构建参数：正式发布构建注入默认 Ed25519 公钥（单行 hex/base64）与 `key_id`；空值保持无默认公钥 |

说明：

- 规则 feed 环境变量由 `wafd control` 启动时直接读取，不会写入入口生成的 `/etc/waf/waf.yaml`；`compose.yaml` 已默认透传上述 7 个变量（均为空值）。
- `WAF_RULE_FEED_TOKEN` 只用于首次无已存 token 时的 bootstrap（或等价于 `PUT /api/v1/rule-feed` 的 `token` 字段）。清除已存 token 可调用 `DELETE /api/v1/rule-feed/token`，或 `PUT /api/v1/rule-feed` 传 `{"token":""}`；如果 Compose/环境仍设置 `WAF_RULE_FEED_TOKEN`，请同步取消设置，否则下次启动会重新引导。
- 公开构建不包含默认公钥；必须通过 `WAF_RULE_FEED_PUBLIC_KEY`/`WAF_RULE_FEED_PUBLIC_KEYS` 或 `control.rule_feed` 提供，否则在线验签 fail-closed（检查失败并保留现有规则）。正式发布构建通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY`/`WAF_RULE_FEED_DEFAULT_KEY_ID` 构建参数注入默认公钥。
- `WAF_RULE_FEED_INTERVAL` 为空时默认 24 小时（带抖动）；可设为 `off` 关闭定时检查。当前周期在启动时由环境变量/配置决定，控制面 API 不热更新该值。
- `WAF_RULE_FEED_ALLOW_INSECURE` 仅用于回环地址上的本地 HTTP 测试；即使开启，非回环明文 HTTP URL 仍会被拒绝。
- `WAF_SYSLOG_*` 由入口脚本严格校验并写入 `/etc/waf/waf.yaml`（不是直接由 `wafd` 读取）；`WAF_SYSLOG_TLS_*` 只接受已挂载文件的路径，不接受/不记录证书或私钥内容。
- Web 控制台保存的 syslog 覆盖持久化在 `control.db`（`syslog_config` 单例行），优先于上述环境/YAML 基线；`DELETE /api/v1/syslog` 清除覆盖并恢复基线。修改后由 `wafd control` 经本地 `control.sock` 实时应用到 `logd`，不触发 NGINX reload。
- 测试脚本还会使用 `WAF_E2E_IMAGE`（复用预构建镜像）、`GEOIP_DB`（GeoIP E2E 指定数据库）与 `LIBWAF_TOOLS_DIR`（真实工具目录），这些不是生产部署变量。

### 5.1 规则 feed 与 GeoIP 的 Compose 覆盖示例

```yaml
# compose.override.yaml
services:
  waf:
    environment:
      WAF_RULE_FEED_URL: "${WAF_RULE_FEED_URL:-}"
      WAF_RULE_FEED_TOKEN: "${WAF_RULE_FEED_TOKEN:-}"
      WAF_RULE_FEED_PUBLIC_KEY: "${WAF_RULE_FEED_PUBLIC_KEY:-}"
      WAF_RULE_FEED_PUBLIC_KEYS: "${WAF_RULE_FEED_PUBLIC_KEYS:-}"
      WAF_RULE_FEED_KEY_ID: "${WAF_RULE_FEED_KEY_ID:-}"
      WAF_RULE_FEED_INTERVAL: "${WAF_RULE_FEED_INTERVAL:-}"
      WAF_RULE_FEED_ALLOW_INSECURE: "${WAF_RULE_FEED_ALLOW_INSECURE:-}"
      WAF_GEOIP_DB: "${WAF_GEOIP_DB:-}"
```

## 6. 持久化卷与权限

| Compose 卷 | 容器路径 | 内容 |
| --- | --- | --- |
| `waf-etc` | `/etc/waf` | 生成的 `waf.yaml`、NGINX 包装文件/`active.conf`/`sites/`/历史、Pack、证书、GeoIP、`cert-master.key` |
| `waf-lib` | `/var/lib/waf` | `control.db`、`events.db`、`artifacts/`（含 `pages/`）、管理员密码哈希/初始密码、`backups/` |
| `waf-log` | `/var/log/waf` | 事件归档 `events/` |

`control.db` 与 `events.db` 默认位于 `waf-lib` 同一卷。若需要更细的磁盘隔离，可挂载独立卷并通过 `WAF_EVENT_DATABASE` 指定事件库路径，同时配合文件系统 quota 与 `logd.max_database_bytes`/`max_event_rows`：

```yaml
services:
  waf:
    environment:
      WAF_EVENT_DATABASE: /var/lib/waf/events/events.db
    volumes:
      - waf-events:/var/lib/waf/events
volumes:
  waf-events:
```

入口会创建并收紧事件库目录/文件权限（`waf:waf`、文件 `0600`）。审计日志默认保留 90 天、最多 200,000 行，容器可通过 `WAF_AUDIT_RETENTION_DAYS`/`WAF_AUDIT_MAX_ROWS` 调整。

权限基线：

- `/etc/waf`：`root:waf 0750`；`waf.yaml` `root:waf 0440`；其余配置与 Pack `0640`；证书私钥 `0600`；
- `/var/lib/waf`、`/var/log/waf`：`waf:waf 0750`；`control.db`、`events.db`（含 WAL/SHM）与 `ban-state.bin` 为 `0600 waf:waf`；`admin-password.phc` 与尚未删除的 `initial-admin-password` 为 `root:root 0600`；
- `/run/waf`：`root:waf 0750`；`deployer.sock` `root:waf 0660`；`deployer.secret` 与 `nginx-master.pid` 为 `root:waf 0640`；`control-health-url` 为 `root:waf 0440`；
- `/run/waf-log`：`waf:waf 0750`；`forward.sock` 为 `waf:waf 0660`（root 与 `waf` 可写，NGINX worker 不可访问）；`control.sock` 为 `waf:waf 0600`；
- `/run/waf-events`：`waf:waf-events 2750`；`events.sock` `waf:waf-events 0660`；
- `/run/waf-ban`：`root:waf 0750`；`ban.sock` `root:waf 0660`（master 绑定，worker 0 继承 fd）；
- `/run/waf-nginx`：`root:www-data 0710`；其下 `client_body_temp`、`proxy_temp`、`fastcgi_temp`、`uwsgi_temp`、`scgi_temp` 为 `www-data:www-data 0700`；
- NGINX master 以 root 读取配置、Pack、证书、GeoIP、拦截页面与 ban 状态快照，并绑定 `/run/waf-ban/ban.sock`；worker `www-data` 不具有 `waf` 组权限，无法读取 `/etc/waf`、`/var/lib/waf`、初始密码，也无法访问 `/run/waf` 部署器 socket、`/run/waf-ban` 管理 socket 目录；worker 0 仅通过继承的 fd 接收 ban 管理连接，worker 只能访问事件 socket 和自身临时目录；
- 部署器服务端通过 `SO_PEERCRED` 按 `allowed_uids`/`allowed_gids` 限制调用方，控制面客户端校验服务端 UID 与响应的 HMAC-SHA256 认证（`deployer.auth_secret_file`，容器入口每次启动生成 `/run/waf/deployer.secret`）；
- 封禁管理客户端校验 `SO_PEERCRED` UID 与 socket 属主，并验证 ban 服务端 peer PID 等于 `nginx.ban_master_pid_file`（容器为 `/run/waf/nginx-master.pid`）所记录的 NGINX master PID；
- `/etc/waf/cert-master.key` 为 `waf:waf 0400`，必须与普通备份分开保存；
- 入口脚本每次启动修正卷权限；
- 不要手工编辑正在使用的 `/etc/waf/nginx/active.conf` 或 `/etc/waf/waf.yaml`；所有站点变更都通过控制台/API 完成。

## 7. 首次登录与基础操作

### 7.1 获取初始管理员密码

默认管理员用户名为 `admin`：

```bash
docker compose exec waf cat /var/lib/waf/initial-admin-password
```

- 若设置了 `WAFD_ADMIN_PASSWORD`，初始密码为该值；
- 未设置时生成随机密码；
- 初始明文仅写入 `/var/lib/waf/initial-admin-password`（`root:root 0600`），不打印到日志；只有 root/运维可读，NGINX worker 与控制面进程均不可读；
- 首次成功登录后控制面自动删除该一次性明文文件，重启不会重新生成；如密码丢失，可在停止服务后删除 `/var/lib/waf/admin-password.phc` 并设置 `WAFD_ADMIN_PASSWORD` 重新初始化。

### 7.2 添加监听器与站点

1. 登录控制台，打开**监听器**，创建 HTTP 或 HTTPS 监听器（可选绑定地址、端口与 HTTP/2）。尚无站点绑定时该端口返回占位 `404`。
2. 打开**防护站点**，创建站点：
   - 填写精确域名 Host、选择监听器；
   - 配置单一上游池（地址必须带端口）与回源 `Host`（留空使用 `$host`）；
   - 选择 HTTP 或 HTTPS 回源；HTTPS 回源默认校验证书与 SNI；
   - 绑定 HTTPS 监听器时选择已导入证书；
   - 选择策略模式：默认 `observe`，先观察再切换 `enforce`；
   - 按需配置白名单、例外、GeoIP、HTTP 限制、CC、Body 与自定义规则。
3. 保存后控制面编译 Pack v2 与 NGINX 配置，部署器执行 `nginx -t`、原子安装、reload 并回读 `/__waf/status`；成功后站点立即生效。

基础验证：

```bash
curl -i -H 'Host: app.example.test' http://127.0.0.1/
curl -i -H 'Host: app.example.test' 'http://127.0.0.1/?id=1%20union%20select%201'
```

站点处于 `observe` 时，攻击请求允许并记录事件；切换到 `enforce` 后按策略返回阻断状态（默认 `403`）或自定义拦截页面。

### 7.3 无规则启动

0waf 不内置漏洞规则。首次启动且未配置规则源/未离线导入时：

- 实例正常启动，控制面与数据面可用；
- 控制面状态提示“未加载漏洞规则”；规则 feed 配置、手动检查与离线导入 API 可用，Web 控制台“规则更新”页面提供配置、检查、离线导入与回滚入口；
- 通用检测器按站点策略仍工作；漏洞规则阶段为空，不会凭空产生规则命中。

## 8. 配置生效、回滚与漂移

### 8.1 保存即生效

以下操作共用同一原子管线：

- 监听器创建/修改/删除；
- 站点创建/修改/删除、整站历史回滚；
- 证书轮换或重新物化（被活动站点引用时）；
- 全局拦截页面保存；
- 事件一键创建例外；
- 在线规则 feed 更新、手动回滚与运行时规则目录离线导入（均已接入同一管线）。

管线步骤：

1. 控制面校验候选状态、地址/端口/Host 冲突、HTTPS/证书兼容与引用；
2. 重组全部站点 Pack v2、`active.conf` 与 `sites/<site-id>.conf`；
3. 写入内容寻址制品并调用本地部署器；
4. 部署器暂存、执行 `nginx -t`、原子安装、reload；
5. 轮询 `/__waf/status`，确认组合 `config_sha256` 与 `pack_id`；
6. 确认一致后提交站点版本/监听器变更/`apply_records`/审计。

失败时部署器恢复上一 `active.conf`、站点配置与证书并重新 reload；控制面不提交新版本，前端保留输入。

### 8.2 回滚

- **站点整体回滚**：站点“历史版本”中执行“恢复此版本并生效”，或调用 `POST /api/v1/sites/{site_id}/revisions/{revision}/activate`（带 `If-Match`）。历史版本不覆写，激活后生成新 revision。
- **紧急停用**：将站点切换为 `observe` 并保存，或回滚到上一稳定版本。
- **规则回滚**：本地保留最近 5 个已应用版本；调用 `POST /api/v1/rule-feed/rollback` 提交 `history_id` 或 `sequence` 显式回滚（写审计；Web 控制台“规则更新”页提供二次确认操作），仍走包校验/签名复核、兼容性、Pack 编译与原子应用。在线自动更新不降级，回滚也不会降低已接受的 feed `sequence` 水印。
- **配置备份恢复**：见第 14 节。

### 8.3 状态与漂移

```bash
curl -fsS http://127.0.0.1:8443/healthz
curl -fsS http://127.0.0.1:8443/api/v1/system/status
curl -fsS http://127.0.0.1:8443/api/v1/system/deployer
docker compose exec waf wafd validate --config /etc/waf/waf.yaml
```

`GET /api/v1/system/deployer` 返回部署器 socket 状态与只读漂移：

- `in_sync`：运行态配置与 Pack 匹配最近成功 apply；
- `propagating`：部署器正在 apply；
- `drifted`：观察到的配置或 Pack 不一致；
- `unknown`：状态未配置、无生效记录或 `/__waf/status` 不可用/无效。

漂移检查只读，不自动覆盖或修复。出现 `drifted` 时检查 `active_config_sha256`/`observed_config_sha256` 与 `active_pack_sha256`/`observed_pack_id`，通过重新保存配置或恢复预期状态处理。

## 9. 规则更新、订阅与离线导入

### 9.1 规则交付模型

- 0waf 镜像与公开仓库不含漏洞规则；
- 官方托管规则服务是唯一规则维护/发布/订阅渠道；不发布自托管镜像或源码；
- 101 条基准规则及其更新永久免费；
- 新规则统一 Apache-2.0；按**规则版本**默认 30 天（服务端可配置）订阅窗口，到期后自动进入免费集合；
- 订阅只控制窗口期下载权限，不改变版权或 Apache-2.0 许可；
- 规则 ID 不复用；下架优先标记 `deprecated`；移除仍被站点引用的 ID 会被拒绝。

### 9.2 配置规则源、公钥与订阅 token

- 默认 feed 地址通过 `WAF_RULE_FEED_URL` 或 `control.rule_feed.url` 配置，二者均未设置时使用内置官方地址 `https://0waf.seclover.com/api/v1/feed/latest`；`PUT /api/v1/rule-feed` 可配置/清除控制面 URL 覆盖，覆盖值优先于环境变量默认值；
- 公钥通过 `WAF_RULE_FEED_PUBLIC_KEY`（配合 `WAF_RULE_FEED_KEY_ID`，默认 `v1`）、`WAF_RULE_FEED_PUBLIC_KEYS`（逗号分隔的 `key_id=public_key`）或 `control.rule_feed` 配置，支持 hex/base64/PKIX PEM 的 Ed25519 公钥；公开构建不带默认公钥，未配置时在线验签 fail-closed，正式发布构建可用 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY` 构建参数注入默认公钥；
- `WAF_RULE_FEED_ALLOW_INSECURE` 默认 `false`，仅允许回环地址（`localhost`/`127.0.0.1`/`::1`）上的明文 HTTP 测试 feed；非回环 HTTP 仍被拒绝，重定向也不会降级到不安全目标；
- 订阅 token 通过 `PUT /api/v1/rule-feed` 的 `token` 字段配置/替换/清除，或通过 `WAF_RULE_FEED_TOKEN` 在数据库尚无 token 时一次性引导；使用主密钥派生密钥以 AES-256-GCM 加密存入 SQLite；
- token 只写不回显（状态仅显示掩码，例如 `****abcd`），日志、事件与错误信息脱敏；清除方式：`DELETE /api/v1/rule-feed/token` 或 `PUT /api/v1/rule-feed` 传 `{"token":""}`；如环境仍设置 `WAF_RULE_FEED_TOKEN`，请同步取消设置，否则下次启动会再次引导；
- 主密钥不可用（例如独立运行的配置未设置 `control.certificates.master_key_file`）时，token 配置返回 503，环境 token 引导失败并继续运行；已存 token 无法解密时状态报告不可用，检查安全地回退为免费 feed，不跳过在线签名校验；
- 访问 feed 时使用 `Authorization: Bearer <token>`；无 token、token 无效或过期时，feed 返回免费规则；有效订阅 token 返回全部已发布规则的最新完整快照。

### 9.3 首次拉取、定时、手动检查与离线导入

- **首次启动**：规则目录为空且已配置 feed 时自动请求一次免费规则；成功则验签并应用；未配置公钥、拉取失败或返回空结果时保持当前/空规则并记录错误状态；
- **定时检查**：默认每 24 小时（带抖动）；由 `WAF_RULE_FEED_INTERVAL` 或 `control.rule_feed.interval` 在启动时配置，可设为 `off` 关闭，其他 Go duration 范围为 1s–168h（控制面 API 不热更新周期）；
- **手动检查**：`POST /api/v1/rule-feed/check`；状态与历史见 `GET /api/v1/rule-feed`；配置见 `PUT /api/v1/rule-feed`；清除 token 见 `DELETE /api/v1/rule-feed/token`；手动回滚见 `POST /api/v1/rule-feed/rollback`（启用认证时均需管理员会话与 CSRF）；
- **离线导入**：`PUT/POST /api/v1/rule-catalog` 提交最小全量规则包或签名 feed 规则包（格式见 [docs/05-detection-and-rules.md](../docs/05-detection-and-rules.md)）；签名包使用已配置公钥校验 Ed25519、`key_id` 与 `sequence` 防回滚；导入会重组 Pack、走部署器校验/回滚、写入审计与历史，并保留在线 feed 的 `sequence` 防回滚水印。

### 9.4 校验、应用与失败处理

在线 feed 更新时按顺序校验：

1. TLS 与来源；
2. 规则包 schema；
3. SHA-256 与 `ruleset_version`；
4. Ed25519 签名与 `key_id`（使用配置或构建注入的公钥；未配置则 fail-closed）；
5. `sequence` 单调递增防回滚；
6. 规则引用兼容性（禁止移除仍被站点引用的规则 ID）；
7. Pack v2 编译与 `nginx -t`；
8. 原子应用、`/__waf/status` 回读确认与审计。

离线 `/api/v1/rule-catalog` 导入在签名 feed 规则包场景额外执行 Ed25519、`key_id` 与 `sequence` 防回滚校验；无签名最小规则包执行 schema、引用兼容性、Pack 编译与部署校验。任何一步失败都保留当前规则与当前配置，不删除已安装规则。

### 9.5 回滚与订阅失效

- 控制 SQLite 保留最近 5 个已应用历史快照（在线 feed 快照或其合并结果、离线导入包）及元数据；
- 管理员可通过 `POST /api/v1/rule-feed/rollback` 提交 `history_id` 或 `sequence` 显式回滚，操作写审计，并重新校验存储包、元数据与在线/签名离线 feed 签名；Web 控制台“规则更新”页提供二次确认；
- 在线自动更新不会降级 `sequence`，手动回滚也不会降低已接受的 `sequence` 水印；
- 订阅失效不会删除已安装规则，当前规则继续生效；状态通过 `subscription_hint` 等字段提示订阅过期/降级；
- 满 30 天的免费规则与 101 条基准规则仍可通过同一 feed 更新；
- v0.1 订阅由服务方管理员手工开通/延期/禁用，不接真实支付；规则服务已提供管理员登录与订阅用户中心；订阅者账号密码登录、自助 token 管理与真实支付属于后续项。

### 9.6 当前版本实现说明

当前公开仓库快照已经实现：

- 空规则目录启动、`runtime_rule_catalog` 单例与 `GET/PUT/POST /api/v1/rule-catalog` 离线导入最小全量规则包或签名 feed 规则包；
- 在线签名 feed 客户端：`WAF_RULE_FEED_*` 环境变量/`control.rule_feed` 配置、Ed25519 验签、`key_id` 选择、`sequence` 防回滚、免费/订阅快照合并、离线规则保留与失败保留旧规则；
- 首次空规则自动检查、默认 24h/可设 `off` 的定时检查、手动检查，以及最近 5 版历史与手动回滚 API；
- 订阅 token 的 `WAF_RULE_FEED_TOKEN` 一次性引导、`PUT /api/v1/rule-feed` 写入/替换/清除、`DELETE /api/v1/rule-feed/token` 清除、主密钥派生密钥 AES-256-GCM 加密落库与掩码/日志脱敏；
- Web 控制台“规则更新”页面（`/rule-feed`）：状态与历史、规则源/URL 与 token（只写掩码）、手动检查、离线导入与确认回滚；空规则时在总览与防护策略页显示提示；
- 所有规则变更复用同一 Pack 编译、部署器 `nginx -t`/原子应用/失败回滚、`/__waf/status` 回读确认与审计链路；
- `compose.yaml` 默认透传全部 7 个 `WAF_RULE_FEED_*` 变量（空值），`docker/entrypoint.sh` 不把 token 写入 `waf.yaml` 或日志。

公开仓库的构建与契约项已就绪：固定 digest 记录在 `libwaf.lock.json`，正式发布构建通过
`WAF_RULE_FEED_DEFAULT_PUBLIC_KEY` / `WAF_RULE_FEED_DEFAULT_KEY_ID` 构建参数注入官方公钥
（`key_id=v1`，公钥 hex `efef9068ccd6decabffd3512201951d6f8e77a7821de4cea690c0d3a4c4fe07c`）。

状态记录见 [docs/09-current-state-and-contracts.md](../docs/09-current-state-and-contracts.md)。

## 10. GeoIP 配置与许可

### 10.1 默认行为

- 镜像内嵌 DB-IP Lite `dbip-country.mmdb`（来自 ip-location-db），安装到 `/etc/waf/geoip/ip-country.mmdb`；
- 许可：CC BY 4.0；必须保留归属 **IP Geolocation by DB-IP (https://db-ip.com)**；
- 归属与许可声明位于镜像 `/usr/share/doc/0waf/geoip-NOTICE.txt`，再分发镜像时必须保留；
- 构建阶段下载数据库并按固定 SHA-256 校验；`.mmdb` 不提交到 Git，构建上下文忽略 `*.mmdb`；
- 当前构建参数与校验值记录在 [docker/geoip/README.md](../docker/geoip/README.md)。

### 10.2 覆盖路径或挂载自有数据库

`WAF_GEOIP_DB` 行为：

- 空：使用 `/etc/waf/geoip/ip-country.mmdb`；
- 绝对路径：使用该路径的 `.mmdb`；入口会检查其为可读绝对普通文件；
- `off`、`false`、`disabled`、`none`：关闭 GeoIP。

挂载示例：

```yaml
services:
  waf:
    volumes:
      - ./geoip/ip-country.mmdb:/etc/waf/geoip/override.mmdb:ro
    environment:
      WAF_GEOIP_DB: /etc/waf/geoip/override.mmdb
```

说明：

- 自定义数据库必须为兼容的 Country 或 City MMDB，并提供 `country.iso_code`；
- 入口检测到覆盖路径不存在/不可读时会记录警告并关闭 GeoIP；若生成的配置指向损坏的 MMDB，`nginx -t` 会失败并阻止生效；
- 站点启用 GeoIP 策略时应确保数据库可读；
- 升级已有 `/etc/waf` 命名卷时，新镜像的 `/etc/waf/geoip/ip-country.mmdb` 可能被旧卷遮蔽；可从新镜像复制该文件、显式挂载数据库，或设置 `WAF_GEOIP_DB=off`；
- 当前不向源站注入国家 Header；GeoIP 仅用于策略判断、事件与状态/指标。

## 11. 证书与主密钥

### 11.1 导入与使用

- 在“证书”页或 `POST /api/v1/certificates` 导入 PEM 证书链与私钥（控制台使用 `name`、`certificate_pem`、`private_key_pem`）；
- 控制面解析并校验 PEM 链、证书与私钥匹配、SAN 与有效期状态（`valid`/`expired`/`not_yet_valid`）；
- 私钥使用 AES-256-GCM 加密存入 `control.db`，物化到 `/var/lib/waf/artifacts/certs`，由部署器安装到 `/etc/waf/certs/<cert_id>/`；
- 仅当站点绑定至少一个 HTTPS 监听器时才可选择证书；纯 HTTP 站点携带证书会被拒绝；
- 私钥材料不出现在 API 响应、事件、审计日志或控制台输出中；
- 被活动站点引用的证书不能删除；轮换/重新物化会立即重放全局生效管线，失败恢复旧记录、旧物化文件与旧安装文件。

### 11.2 外部证书更新 API Key

- 在证书页或 `GET/PUT/DELETE /api/v1/certificates/api-key` 配置/清除外部 API Key（需要管理员会话与 CSRF）；
- API Key 必须为 32–256 个可见 ASCII 字符、不能含空白或控制字符，且至少包含 8 种不同字符；控制台“生成”按钮创建 32 字节（256 位）随机值，后端拒绝弱 Key；
- 仅保存 SHA-256 哈希，不返回明文；由于要求 256 位级高熵随机 Key，SHA-256 已足以抵抗离线预映像搜索，且避免与轮换的证书主密钥耦合导致 Key 失效；
- 同一客户端每分钟连续失败 5 次后临时锁定 5 分钟，返回 HTTP 429 与 `Retry-After` 并记录告警日志（不含 Key）；全局另有每分钟失败上限。锁定按解析后的真实客户端 IP 隔离并自动过期；
- 外部调用方使用 `X-API-Key`（无需 Cookie/CSRF）调用：
  - `POST /api/v1/certificates`，请求体包含 `name`、`cert`、`privkey`；
  - `PATCH /api/v1/certificates/{id}`（仅接受 `X-API-Key`），请求体包含 `cert`、`privkey`，可选 `name`；若上传证书与现有证书完全一致（证书链 SHA-256 相同且私钥匹配），幂等返回 200，不重复写库、不重新物化、不触发站点重载；仅当证书内容变化但 `not_after` 不晚于现有证书时返回 400；
- 外部更新成功后，如证书被活动站点引用，立即走生效管线。

### 11.3 主密钥

- 首次启动生成 `/etc/waf/cert-master.key`（`waf:waf 0400`）；
- 主密钥丢失会使 `control.db` 中加密私钥无法解密；请单独、加密备份，不要放入普通卷备份压缩包；
- 离线轮换（先停止 `wafd control`）：

```bash
wafd rotate-master-key --config /etc/waf/waf.yaml --new-master-key-file /path/to/new.key
```

该命令在一个 SQLite 事务中重加密所有证书私钥、重新加密已保存的规则 feed 订阅 token（新密文、nonce、派生密钥 fingerprint/version），并写审计，不修改两个密钥文件；stdout 摘要包含 `rule_feed_token_rotated`。token 无法解密/校验、数据库更新或审计写入失败时整笔回滚，证书与 token 均保持原样。

## 12. 封禁配置与热更新

- 控制台“封禁”菜单包含：
  - **封禁列表**：手动/自动封禁、添加手动 IP/CIDR、手动/自动解封；
  - **封禁配置**：唯一全局自动封禁策略（开关、阈值、窗口、分档时长、`ban_scope`）。
- 事件详情页可“封禁来源 IP”，默认封禁当前站点 24 小时，可选全局。

语义：

- 自动封禁默认关闭；关闭时 WAF/CC 仍按策略拦截，但停止自动累计/触发/执行并清除自动运行态；手动封禁继续生效；
- 仅统计 `enforce` 站点中 `waf_common`/`waf_vuln` 的实际阻断；CC、手动封禁、`observe`、内部错误不计入；
- 按 `Asia/Shanghai` 自然日计算当日第 N 次触发，取 `tiers_seconds` 对应档位，超过最高档保持最高档，次日重置；
- 控制台自动封禁列表只展示当前生效条目并显示开始/到期时间，到期后自动移除；数据面仍保留当日计数至次日用于同日分档升级；
- `ban_scope=site`（默认）只封触发站点；`global` 封全部站点；
- 白名单 `bypass_ban` 按站点跳过自动封禁判定/计数，不豁免手动封禁；手动封禁优先于白名单；
- 封禁配置与手动规则通过 `/run/waf-ban/ban.sock` 热更新共享内存，不触发 NGINX reload；
- 自动运行态约每 1 秒持久化到 `control.db` 与 `/var/lib/waf/ban-state.bin`；保存站点/reload 前与正常关闭时主动刷盘；非正常崩溃最多可能丢失最近约 1 秒自动触发；
- 自动封禁表满时 fail-open（递增 `waf_ban_zone_full_total`），不会按站点 `fail_mode=closed` 阻断整站；可增大 `ban_zone_size`；
- 相关接口：`GET/POST /api/v1/bans`、`GET/PATCH/DELETE /api/v1/bans/{id}`、`GET /api/v1/bans/active`、`POST /api/v1/bans/active/unban`、`GET/PUT /api/v1/ban-policy`。

## 13. 事件、日志与指标

### 13.1 事件

- NGINX worker 向 `/run/waf-events/events.sock` 发送非阻塞、有界 schema v1 JSON 事件；
- `wafd logd` 校验、脱敏并写入 `/var/lib/waf/events.db`（WAL）与 `/var/log/waf/events` 下按站点/UTC 日期划分的 `JSONL.zstd` 归档；
- 默认：事件库保留 30 天、归档保留 180 天、磁盘水位 90%、事件库上限 256 MiB / 200,000 行；每次写入前检查事件库所在文件系统水位与配额，超限时驱逐最旧行、回退到仅归档（归档也有水位检查），无法写入则丢弃并计数；
- 控制台“攻击日志 → 保留设置”可配置事件库与归档保留天数（0–3650，0 表示不按时间清理）；保存/恢复默认通过 `GET/PUT/DELETE /api/v1/events/retention` 持久化到 `control.db` 并经本地控制 socket 热应用到 `logd`，写入审计日志；`logd` 重启时会读取该覆盖；
- 控制台“攻击日志 → 归档文件”通过 `GET /api/v1/events/archives` 分页列出归档文件（支持按站点筛选），通过 `GET /api/v1/events/archives/{site_id}/{filename}` 下载原始 `JSONL.zst`；下载仅接受登录管理员会话并记录 `event_archive.download` 审计；
- `logd` 统计包含 `database_bytes`、`database_rows`、`db_watermark_dropped`、`db_quota_dropped`、`db_capacity_evicted`，每 5 分钟输出 `logd stats` 结构化日志并在关闭时输出最终统计，可对接日志告警；底层 `events.db` 默认与 `control.db` 同卷，关键部署可通过独立挂载/卷或宿主机文件系统 quota 限制 `/var/lib/waf` 的事件库路径，并监控剩余空间；
- 事件失败不改变请求判定；
- 事件证据（安全 Header 白名单、脱敏 Query、可选 `body_excerpt`、`hits[].matched_text`）在 32 KiB 事件上限内显式标记截断；不保存完整 Body、Cookie 或 Authorization；
- 事件详情可在“添加白名单”下方预览并提交误报反馈。预览由控制面从事件重建，浏览器不能修改证据；最终报文不包含 Host、客户端 IP、站点/事件/请求 ID 或请求头。反馈固定发往官方 `https://0waf.seclover.com/api/v1/feedback`，不从 `WAF_RULE_FEED_URL` 推导，也不支持运行时改写目标；可选联系邮箱不验证归属且不会自动发信。官方端匿名提交、按解析来源 IPv4 地址或 IPv6 `/64` 持久化限流（每滚动小时 30 次），报告 429/503 时控制面原样提示且不会在后台排队重发；
- `WAF_LOG_REQUEST_SAMPLES=false` 禁用存储的 body 摘录；`logd.request_samples` 与 `max_request_sample_bytes` 控制存储，单事件摘录硬上限 2 KiB；
- 查询/导出/统计接口：`/api/v1/events`、`/events/{id}`、`/events/export`、`/events/stats` 及站点级对应接口；
- 真实请求流量采样：`wafd control` 每 15 秒读取回环 `/__waf/metrics` 的 `waf_requests_total`，按 UTC 分钟聚合存入 `control.db`（约 32 天，`samples` 标记覆盖次数），通过 `GET /api/v1/traffic/stats` 提供聚合与采样状态；采样失败或未覆盖时段保留为缺口（`samples=0`），不伪造 0 请求，也不影响 WAF 判定；
- 事件丢失可在 `/__waf/status` 的 `event_dropped_total` 与 `waf_event_dropped_total{reason}` 观测。

### 13.2 状态与 Prometheus 指标

```bash
curl -sS http://127.0.0.1:${WAF_STATUS_PORT:-18080}/__waf/status
curl -sS http://127.0.0.1:${WAF_STATUS_PORT:-18080}/__waf/metrics
```

- `/__waf/status` 返回 Pack/config/Body/CC/封禁/GeoIP/事件/metrics 运行状态；
- `/__waf/metrics` 输出 Prometheus 文本；只监听回环，Prometheus 必须同机抓取或通过受保护本地代理；
- 控制面只从本机回环读取 `/__waf/metrics` 的 `waf_requests_total` 用于总览真实流量采样（不新增监听端口或外部请求）；完整指标仍由 Prometheus 同机抓取；
- 指标名、标签与语义见 [docs/03-nginx-module.md](../docs/03-nginx-module.md) 第 12 节；
- 示例文件：[prometheus/scrape.example.yml](prometheus/scrape.example.yml) 使用 `127.0.0.1:18080` 作为占位符，请替换为实际 `WAF_STATUS_PORT`；[prometheus/waf-alerts.yml](prometheus/waf-alerts.yml) 提供入门告警规则（阈值需按实际流量调整）；
- 禁止将 `rule_id`、路径、Query、客户端 IP、Header、Cookie、Body、User-Agent 或 request ID 作为指标 label；
- `waf_ban_rejections_total{site,kind}`、`waf_auto_ban_triggered_total{site,tier}`、`waf_ban_zone_full_total` 等封禁指标与 `/__waf/status` 的 `ban_zone_*`、`ban_policy_*`、`ban_sync_revision`、`ban_zone_epoch` 配合观测；
- `waf_pack_load_failures_total` 与 `waf_policy_reload_failures_total` 有意省略：失败发生在 master 提供指标之前，请检查 `nginx -t`、master 错误日志、deployer 状态与漂移。

### 13.3 日志外发（Syslog）

- **来源与默认开关**：三类来源独立控制——WAF 安全事件（`sources.events=true`，默认开启）、审计日志（`sources.audit=false`，默认关闭）、运维日志（`sources.ops.enabled=false`，默认关闭；其子项 `wafd`/`nginx`/`entrypoint` 默认开启，仅在总开关打开后生效）。全局 `syslog.enabled` 默认 `false`。
- **运维日志范围**：`wafd control`/`deployer`/`logd` 的 `slog`、容器入口脚本日志（经 `wafd log-send`）、`/etc/waf/nginx/error.log`；NGINX `access_log` 保持关闭。运维日志最小级别由 `sources.ops.min_level` 过滤。
- **协议**：RFC 5424，`APP-NAME=0waf`，`MSGID` 为 `waf-event`/`audit-event`/`ops-log`/`syslog-test`；`MSG` 为 JSON envelope `{format_version:1, kind, ts, source, data}`。WAF 事件的 `data` 为脱敏后的 schema v1 事件；审计为提交后脱敏记录；运维为 `{level,pid,msg,fields}`。日志记录脱敏 URL 查询串、Bearer/Basic/JWT、PEM 私钥块及敏感键值。
- **队列与故障隔离**：事件/审计/运维分来源队列（默认各 2048 条、8 MiB），单发送器公平轮询；满队驱逐该来源最旧消息并计数；编码超限整条丢弃并计数；跨配置切换丢弃旧目标未发消息并计数（`config_change_dropped`）。UDP 为 best-effort；TCP/TLS 断连后按 1s→30s 退避重连。运维/入口/NGINX 日志只在本地写入与外部投递之间异步旁路，故障不改变 WAF 判定、本地事件/审计存储与查询；首期不做持久化 spool 或历史回补。
- **TLS**：默认验证服务端证书和主机名（TLS 1.2+）；CA/客户端证书/私钥为绝对路径并须由运维只读挂载、`waf` 可读；客户端证书与私钥必须成对配置；私钥要求普通非符号链接文件、模式不大于 `0640` 且 owner 可读，内容永不写入日志/API/数据库。`tls.insecure_skip_verify=true`（环境变量 `WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY=true`）允许显式跳过证书/主机名校验，仅 `transport=tls` 可设；默认 `false`，开启时 UI、启动/应用日志输出 `WARN`。
- **UI 与 API**：Web 控制台系统区“日志外发”页面（`/syslog`）与 `GET/PUT/DELETE /api/v1/syslog`、`POST /api/v1/syslog/test`；`GET /api/v1/system/status` 返回 `syslog` 摘要。UI 覆盖保存在 `control.db` 的 `syslog_config` 表（含 TLS 路径，不含密钥内容），保存后实时应用到 `logd`；保存失败保留旧运行配置与表单输入，`DELETE /api/v1/syslog` 恢复 `waf.yaml`/环境基线。
- **启动与重启**：`logd` 启动时先按基线初始化并只读读取 `control.db` 覆盖；覆盖损坏或 TLS 文件缺失时以“外发禁用”启动并显示错误，不向基线目标误发；`control` 启动后再次校准。UI 修改立即生效，无需重启；容器重启后基于持久化覆盖继续生效。
- **观测**：`logd stats`（每 5 分钟与关闭时）包含 `syslog` 对象（连接状态、末尾错误、各来源 `sent`/`failed`/`queue_dropped`/`oversized_dropped`/队列深度与字节、`ingest_rejected`、`config_change_dropped`）；`GET /api/v1/syslog` 与 `/syslog` 页面展示同样信息。
- **Compose 示例**：

```yaml
services:
  waf:
    environment:
      WAF_SYSLOG_ENABLED: "true"
      WAF_SYSLOG_TRANSPORT: "tls"
      WAF_SYSLOG_ADDRESS: "siem.example:6514"
      WAF_SYSLOG_TLS_CA_FILE: "/run/secrets/syslog-ca.pem"
      # 仅 WAF 安全事件默认开启；需审计时：
      # WAF_SYSLOG_SOURCE_AUDIT: "true"
    volumes:
      - "/secure/path/syslog-ca.pem:/run/secrets/syslog-ca.pem:ro"
```

若需使用 mTLS，额外只读挂载客户端证书与私钥并设置 `WAF_SYSLOG_TLS_CLIENT_CERT_FILE`/`WAF_SYSLOG_TLS_CLIENT_KEY_FILE`；跳过校验必须在 UI 中确认，或在 Compose 显式设置 `WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY: "true"` 并接受风险。

## 14. 备份、恢复、升级与重置

### 14.1 一致性备份

最直接的方式是停止容器后用 `docker cp` 复制三个卷：

```bash
docker compose stop
cid="$(docker compose ps -aq waf)"
docker cp "$cid:/var/lib/waf" ./waf-lib-backup
docker cp "$cid:/etc/waf" ./waf-etc-backup
docker cp "$cid:/var/log/waf" ./waf-log-backup
docker compose start
```

备份包含数据库、证书、`cert-master.key`、管理员密码哈希与（首次登录前仍存在的）初始密码文件，必须按敏感数据保护，并将主密钥单独加密保存。

Web 控制台保存的 syslog UI 覆盖随 `control.db` 备份/恢复；TLS CA、客户端证书与私钥由运维单独管理，不进入数据库或镜像，需另行备份。

使用仓库脚本可以生成带清单与完整性校验的分阶段备份：

```bash
scripts/waf-backup.sh \
  --backup-dir /path/to/new-backup \
  --config /etc/waf/waf.yaml \
  --control-db /var/lib/waf/control.db \
  --events-db /var/lib/waf/events.db \
  --artifacts-dir /var/lib/waf/artifacts \
  --etc-waf-dir /etc/waf
```

脚本特性：

- 使用 Python `sqlite3` Online Backup API 生成一致的 SQLite 副本，包含已提交 WAL 状态；
- 写入 `manifest.json`，记录文件路径、大小、模式与 SHA-256，并校验 SQLite 完整性；
- 拒绝符号链接、路径逃逸、非空目标与不支持的文件；
- 只备份 `/etc/waf` 中的 `packs/`、`certs/`、`geoip/` 与 `nginx/`（`active.conf`、`history/`、`sites/`，排除 `staging/`），**不会隐式包含主密钥**；
- 完整备份必须包含 `--artifacts-dir /var/lib/waf/artifacts`，否则恢复后拦截页面缺失可能导致 `nginx -t` 失败。

### 14.2 恢复

先停止容器，再将备份恢复到目标目录：

```bash
scripts/waf-restore.sh --backup-dir /path/to/backup --target /path/to/restore-root
```

恢复到现有布局或 `/` 需要显式 `--allow-overwrite`，且必须先停止服务：

```bash
scripts/waf-restore.sh --backup-dir /path/to/backup --target / --allow-overwrite
```

脚本会先校验 manifest、全部相对路径、文件大小与 SHA-256、SQLite 完整性，再原子写入目标；不满足条件时拒绝覆盖。恢复后启动容器并验证：

```bash
docker compose up -d
curl -fsS http://127.0.0.1:8443/healthz
docker compose exec waf wafd validate --config /etc/waf/waf.yaml
curl -fsS http://127.0.0.1:8443/api/v1/system/deployer
```

### 14.3 升级

1. 备份 `/var/lib/waf`、`/etc/waf`、`/var/log/waf`（或使用 `scripts/waf-backup.sh`）；
2. 准备新的固定版本镜像 tag/digest；
3. 保留命名卷，重建容器：

```bash
docker compose -f compose.yaml -f compose.release.yaml up -d
```

4. 检查 `/healthz`、控制台登录、`/__waf/status`、`/api/v1/system/deployer` 与站点请求；
5. 查看 `GET /api/v1/rule-feed`，确认规则目录、订阅状态与历史版本符合预期。

兼容性说明：

- 预发布阶段 SQLite schema 与持久化数据不保证跨版本兼容；升级到 `v0.2.1` 前仍应备份（`control.db` 会自动迁移新增 `event_retention_config` 表）；
- `v0.1.3` 起控制面默认仅监听 `127.0.0.1:8443` 且 `WAF_COOKIE_SECURE=true`；远程访问需显式配置 `WAF_CONTROL_LISTEN`、启用认证、保持 Secure Cookie，并配置 `WAF_CONTROL_TRUSTED_PROXIES`；受信任网络中的明文 HTTP 例外需显式开启 `WAF_CONTROL_ALLOW_INSECURE=true`（默认关闭）；
- 首次成功登录后会删除 `/var/lib/waf/initial-admin-password`，升级后请先读取该一次性密码；ban socket 改为 `/run/waf-ban/ban.sock` 并由 NGINX master 绑定，升级前应完成卷备份；
- 旧卷不兼容时，先归档卷数据，再恢复匹配版本的备份或重新创建全新卷；
- 升级已有 `/etc/waf` 卷时注意镜像内新增文件（特别是 GeoIP）可能被旧卷遮蔽。

### 14.4 重置

```bash
docker compose down       # 删除容器，保留卷
docker compose down -v    # 删除容器与所有命名卷（数据库、证书、规则包、凭据、主密钥）
```

重置不可恢复；执行前确认已完成备份。

## 15. 验收、演练与排障

### 15.1 本地验收与演练

```bash
python3 scripts/acceptance.py --quick
python3 scripts/acceptance.py --help
bash scripts/check-dependencies.sh
go test -count=1 ./...
bash scripts/check-public-boundary.sh
bash tests/ops/backup_restore.sh
bash scripts/ops-drill.sh
python3 scripts/e2e-phase0.py
python3 scripts/e2e-docker.py --require
python3 scripts/e2e-geoip.py --require
python3 scripts/e2e-syslog.py --require
```

说明：

- 容器 E2E 需要 Docker/Compose 与固定版本基础镜像；未设置 `WAF_E2E_IMAGE` 时会构建镜像；
- Phase 0 的真实 `waf-eval`/`waf-pack-check` 通过 `LIBWAF_TOOLS_DIR` 或本地固定 `0waf/libwaf-tools:v0.1.6` 镜像提供；本地未配置工具时显式 `SKIP`，要求真实工具的发布/验收环境缺失即失败；公开仓库基础 CI 不依赖该镜像；
- 缺少条件时脚本输出显式 `SKIP` 并以 0 退出；带 `--require` 时失败；
- `scripts/check-dependencies.sh` 现在默认要求 `govulncheck` 可执行，缺失即失败并返回非零；CI/发布任务安装固定版本 `golang.org/x/vuln/cmd/govulncheck@v1.11.0` 并执行 `--require-govulncheck`。仅本地无工具时可显式加 `--allow-missing-govulncheck`；
- `SKIP` 不计为通过；不要将未运行的检查写成已通过；
- 完整测试分层见 [tests/README.md](../tests/README.md)，交付验证见 [docs/07-delivery-and-verification.md](../docs/07-delivery-and-verification.md)。

### 15.2 故障排查

| 现象 | 检查项 |
| --- | --- |
| 容器立即退出 | `docker compose logs waf`；检查 `wafd validate`、`nginx -t` 与基础镜像是否完整 |
| `/healthz` 失败 | 检查 `WAF_CONTROL_LISTEN`/`WAF_CONTROL_PORT`、宿主机端口占用、控制日志与 `/run/waf/control-health-url` |
| 控制面返回 426/无法远程登录 | 远程监听需认证启用、`WAF_COOKIE_SECURE=true` 和 `WAF_CONTROL_TRUSTED_PROXIES`；确认反代来源在 CIDR 内且发送 `X-Forwarded-Proto: https`；本机可直连回环恢复；如为受信任网络明文调试，可显式开启 `WAF_CONTROL_ALLOW_INSECURE=true` |
| 监听器保存 409 | 检查监听器地址/端口冲突、通配与具体绑定冲突、与 `WAF_STATUS_PORT` 冲突，或是否仍被站点引用 |
| 站点保存 409 | 检查同一监听器重复 Host、HTTPS 证书选择、纯 HTTP 站点携带证书、上游/自定义配置校验 |
| 保存 503 | 检查同一容器内 `wafd deployer` socket、`/run/waf/deployer.sock` 权限与部署器日志 |
| 重载/观察失败 | 检查 `nginx -t`、reload 输出与 `/__waf/status`；部署器应恢复旧配置与证书 |
| 漂移 `drifted` | 比较 `active_config_sha256`/`observed_config_sha256` 与 `active_pack_sha256`/`observed_pack_id`；重新保存或恢复预期状态 |
| 站点 502 | 检查上游地址、端口、网络可达性、HTTPS 回源校验与 NGINX 错误日志 |
| 所有站点请求 403 | 检查站点模式、`block_level`、白名单/例外、Host/监听器绑定、规则与手动封禁 |
| 规则为空或未自动更新 | 查看 `GET /api/v1/rule-feed` 的 `configured`/`public_key_configured`/`interval`/`last_error`；确认 `WAF_RULE_FEED_URL` 与公钥已配置、周期未设为 `off`，并检查网络/TLS/签名/`sequence` 校验日志；必要时运行手动检查或导入 `/api/v1/rule-catalog` 规则包 |
| 订阅过期/更新失败 | 已安装规则应继续生效；检查 `GET /api/v1/rule-feed` 的 `has_token`/`token_available`/`token_error`/`subscription_hint`、token 是否有效及主密钥是否匹配；确认未删除已安装规则 |
| 事件缺失 | 检查 `/run/waf-events/events.sock` 权限（`waf:waf-events 0660`）、`www-data` 是否在 `waf-events` 组、`logd` 日志、磁盘空间与 `logd.disk_watermark_percent`/`max_database_bytes`/`max_event_rows`；查看 `logd stats` 的 `db_watermark_dropped`、`db_quota_dropped`、`db_capacity_evicted`；事件丢失不改变判定 |
| 审计日志增长或清理 | 检查 `control.audit.retention_days`/`max_rows`（容器 `WAF_AUDIT_RETENTION_DAYS`/`WAF_AUDIT_MAX_ROWS`）及控制日志中的审计保留告警；未认证失败与无会话登出按类别采样聚合 |
| 日志外发未连接或无日志 | 查看 `/syslog` 或 `GET /api/v1/syslog` 的 `runtime.connected`/`last_error`、`source` 与来源开关；检查 `WAF_SYSLOG_ENABLED`/`TRANSPORT`/`ADDRESS`、目标防火墙、`/run/waf-log/control.sock` 与 `forward.sock` 权限、`logd stats` 的 `syslog` 对象；默认仅发送 WAF 安全事件，审计/运维需显式开启 |
| Syslog TLS 校验失败 | 检查 `WAF_SYSLOG_TLS_CA_FILE`/`server_name`、目标主机名与 SAN；如需显式跳过校验，仅在 `transport=tls` 下设置 `insecure_skip_verify`/`WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY`，并确认已接受中间人风险；私钥须为普通非符号链接文件、模式≤`0640`、`waf` 可读 |
| Syslog 队列/超长丢弃 | 查看 `/syslog` 各来源的 `queue_dropped`/`oversized_dropped`/`config_change_dropped` 与队列深度；增大 `queue_capacity`/`queue_max_bytes` 或 `max_message_bytes`（UDP 不得超过 65507）；确认远端可达且未频繁重连 |
| 封禁不生效 | 确认 `waf_ban_zone` 已配置、`/run/waf-ban` 为 `root:waf 0750`、`ban.sock` 为 `root:waf 0660`、`nginx.ban_master_pid_file` 与控制面 sync 无错误；自动封禁需启用且站点为 `enforce`，触发请求来自 common/vuln 实际阻断（CC 不计入） |
| 封禁表满/状态短暂丢失 | 查看 `ban_zone_full_total` 与 `waf_ban_zone_full_total`，适当增大 `ban_zone_size`；非常规崩溃可能丢失最近约 1 秒自动触发 |
| GeoIP 全部 `unknown` 或禁用 | 确认 `WAF_GEOIP_DB` 未设为 `off`；覆盖时检查绝对路径、只读挂载与 `/__waf/status` 的 `geoip_loaded` |
| 数据库/备份恢复失败 | 确认目标为空或显式 `--allow-overwrite`、服务已停止、manifest 与文件哈希匹配、artifacts 已包含在备份中 |
| 模块加载失败 | 检查基础镜像 NGINX 版本、模块路径与 `nginx -t` 错误；不要用不匹配的 NGINX 替换基础镜像组件 |
| 旧卷升级异常 | 检查旧 `/etc/waf` 是否遮蔽新镜像内嵌 GeoIP/配置；归档旧卷、恢复匹配备份或重新创建卷 |
| 检查配置 | `docker compose exec waf cat /etc/waf/waf.yaml` 与 `/etc/waf/nginx/active.conf`；注意 `waf.yaml` 重启会重新生成 |

## 16. 相关文档

- [docs/03-nginx-module.md](../docs/03-nginx-module.md)：NGINX 指令、状态与指标；
- [docs/04-go-control-plane.md](../docs/04-go-control-plane.md)：控制面 API、认证、部署器与规则更新；
- [docs/05-detection-and-rules.md](../docs/05-detection-and-rules.md)：检测、规则与 Pack v2；
- [docs/06-deployment-and-operations.md](../docs/06-deployment-and-operations.md)：部署架构与约束摘要；
- [docs/09-current-state-and-contracts.md](../docs/09-current-state-and-contracts.md)：当前状态、已知边界与风险；
- [docker/geoip/README.md](../docker/geoip/README.md)：GeoIP 数据来源、许可与更新；
- [web/README.md](../web/README.md)、[tests/README.md](../tests/README.md)：Web 与测试说明。
