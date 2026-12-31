# 06 部署与运维

本文是部署架构与运维约束摘要。实际环境变量、首次启动、备份恢复、升级、证书、规则源、GeoIP、指标与排障命令以 [deploy/README.md](../deploy/README.md) 为权威运维手册；编排与镜像定义见 [compose.yaml](../compose.yaml) 与 [docker/Dockerfile](../docker/Dockerfile)。

## 1. 支持范围与约束

- 唯一受支持的部署形态：**Docker Compose 单容器 appliance**；
- 平台：`linux/amd64` 与 `linux/arm64`；版本 `v0.1.11`；
- 前置条件：Docker Engine、Docker Compose v2、可用端口（控制面 `8443`、回环诊断 `18080`、业务端口按需）；
- 容器使用 `network_mode: host`，不配置端口映射；业务监听器由控制台创建并直接绑定宿主机端口；
- 单容器内由入口脚本监管 `wafd logd`、NGINX、`wafd deployer` 与 `wafd control`；
- 镜像使用固定版本 `0waf/libwaf` 与 `0waf/libwaf-tools` 基础镜像，不包含检测核心源码或 C/NGINX 编译阶段；发布镜像名 `0waf/0waf`，不使用 Docker Official Images；
- 不提供宿主机直装（systemd/tmpfiles）或主机预检脚本；不要把 `wafd`、NGINX 或 WAF 目录直接安装到宿主机；
- 不提供多节点、HA、远程 Agent、enroll、mTLS 或跨节点 CC/封禁同步；
- 不从网络文件系统运行 SQLite；不支持无持久卷运行。

## 2. 镜像与交付布局

发布镜像 `0waf/0waf:v0.1.11` 组合以下产物：

- `0waf/libwaf` 基础镜像：固定版本 NGINX 1.30.9 与静态链接的 `ngx_http_waf_module.so`；不含 `libwaf.so`；
- `0waf/libwaf-tools`：提供 `/usr/local/bin/waf-eval`（运行镜像不包含 `waf-pack-check`）；
- Go 控制面 `wafd`：`CGO_ENABLED=0` 静态构建；
- Web 控制台：构建到 `/usr/share/waf/web`，由 `wafd control --ui-dir` 托管；
- 内嵌 GeoIP：DB-IP Lite `dbip-country.mmdb`，安装到 `/etc/waf/geoip/ip-country.mmdb`；
- 入口脚本、固定账户 `waf`（999:999）与 `www-data`（33:33）、目录与权限、GeoIP 归属声明。

`libwaf.lock.json` 固定基础镜像与工具镜像的版本、digest 与 `contract.json` 哈希；`docker/Dockerfile` 默认使用锁定的 digest，`scripts/check-libwaf-lock.py` 在 CI 校验，正式发布构建通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY` 注入官方公钥。

## 3. 容器拓扑与启动顺序

入口脚本按以下顺序启动并监管：

```text
wafd logd (waf)
  -> nginx (master root, workers www-data，仅附加组 waf-events)
  -> wafd deployer (root，主组 waf)
  -> wafd control (waf)
```

启动行为：

- 每次启动修复持久卷所有权与权限；
- 根据环境变量与默认值生成 `/etc/waf/waf.yaml`（`root:waf 0440`）并执行 `wafd validate`；手工修改会在重启时被覆盖；
- 启动 `logd` 并等待事件、内部日志与控制 socket 就绪；`logd` 会加载 syslog 基线并只读查询 `control.db` 中保存的 UI 覆盖（若覆盖损坏或 TLS 文件不可用，则以“外发禁用”启动并保留错误状态，避免误发到基线目标）；
- 首次启动若不存在管理员哈希，则使用 `WAFD_ADMIN_PASSWORD` 或生成随机密码，写入 `/var/lib/waf/admin-password.phc` 与 `/var/lib/waf/initial-admin-password`（均 `root:root 0600`）；首次成功登录后控制面自动删除一次性明文文件；
- 首次启动若不存在证书主密钥，则生成 `/etc/waf/cert-master.key`（`0400 waf:waf`）；
- 若不存在 `active.conf`，创建引导用 Pack v2、包含回环诊断 server 的 `active.conf` 与包装文件 `nginx.conf`，并执行 `nginx -t`；
- 规则目录为空时仍正常启动并提示“未加载漏洞规则”；已配置 `WAF_RULE_FEED_URL` 且提供可用验签公钥时，`wafd control` 自动尝试一次在线 feed；未配置公钥或拉取失败时保持空规则并记录状态；
- 任一子进程异常退出会使容器非零退出，由 `restart: unless-stopped` 重启；`SIGTERM`/`SIGINT` 触发优雅关闭。

## 4. 网络、端口与防火墙

- `compose.yaml` 使用 host 网络，无端口映射；真实客户端源 IP 由内核保留；
- 控制面默认仅监听 `127.0.0.1:8443`（`WAF_CONTROL_LISTEN` 或 `WAF_CONTROL_PORT` 可调整）；Web 控制台与 API 共用该端口。非回环监听必须同时启用认证、`WAF_COOKIE_SECURE=true` 并配置 `WAF_CONTROL_TRUSTED_PROXIES`；远程明文请求返回 426，仅在 HTTPS（直连 TLS 或受信代理 `X-Forwarded-Proto: https`）下发送 HSTS。受信任网络中的明文 HTTP 例外需显式开启 `WAF_CONTROL_ALLOW_INSECURE=true`（默认关闭），该开关仅放宽传输层要求、认证仍不可关闭；
- 专用回环诊断监听 `127.0.0.1:18080`（`WAF_STATUS_PORT` 可调整），只提供 `/__waf/status` 与 `/__waf/metrics`；
- 业务监听器由控制台创建，直接绑定宿主机地址/端口（如 `80`/`443`）；
- 公网只应暴露业务监听器；控制面与诊断端口应通过防火墙/VPN 或前置 HTTPS 反向代理限制。控制面代理 CIDR 使用独立于业务数据面的 `WAF_CONTROL_TRUSTED_PROXIES`；
- 在每个生成的 `active.conf` 中，`nginx.status_listen` 都是必填的 loopback 地址；业务站点不占用诊断路径。

## 5. 持久化卷与权限

| Compose 卷 | 容器路径 | 内容 |
| --- | --- | --- |
| `waf-etc` | `/etc/waf` | 生成的 `waf.yaml`、NGINX 包装文件/`active.conf`/`sites/`/历史、Pack、证书、GeoIP、`cert-master.key` |
| `waf-lib` | `/var/lib/waf` | `control.db`、`events.db`、`artifacts/`（含拦截页面 `pages/`）、管理员哈希/初始密码、备份目录 |
| `waf-log` | `/var/log/waf` | 事件归档 `events/` |

`control.db` 与 `events.db` 默认位于 `waf-lib` 同一卷。若需要更细的磁盘隔离，可为事件库挂载独立卷并通过 `WAF_EVENT_DATABASE` 指定绝对路径（例如 `/var/lib/waf/events/events.db`），同时配合文件系统 quota 与 `logd.max_database_bytes`/`max_event_rows` 使用；入口会创建并收紧事件库目录/文件权限。审计日志默认保留 90 天、最多 200,000 行，容器可通过 `WAF_AUDIT_RETENTION_DAYS`/`WAF_AUDIT_MAX_ROWS` 调整。

权限基线：

- `/etc/waf` 为 `root:waf 0750`；`waf.yaml` 为 `root:waf 0440`；其余配置与 Pack `0640`；证书私钥 `0600`；
- `/var/lib/waf`、`/var/log/waf` 为 `waf:waf 0750`；`control.db`、`events.db`（含 WAL/SHM）与 `ban-state.bin` 为 `waf:waf 0600`；`admin-password.phc` 与首次登录前的 `initial-admin-password` 为 `root:root 0600`；
- `/run/waf` 为 `root:waf 0750`；`deployer.sock` 为 `root:waf 0660`；`deployer.secret` 与 `nginx-master.pid` 为 `root:waf 0640`；
- `/run/waf-events` 为 `waf:waf-events 2750`，`events.sock` 为 `waf:waf-events 0660`；
- `/run/waf-log` 为 `waf:waf 0750`，`forward.sock` 为 `waf:waf 0660`（仅 root/`waf` 可写审计与运维日志），`control.sock` 为 `waf:waf 0600`（校验 `SO_PEERCRED`）；
- `/run/waf-ban` 为 `root:waf 0750`，`ban.sock` 为 `root:waf 0660`（NGINX master 绑定，worker 0 继承 fd）；
- `/run/waf-nginx` 为 `root:www-data 0710`，其下临时子目录为 `www-data:www-data 0700`；
- NGINX master 以 root 读取配置、Pack、证书、GeoIP 与拦截页面；worker `www-data` 不属于 `waf` 组，无法读取 `/etc/waf`、`/var/lib/waf`、初始密码或访问 `/run/waf` 下的部署器 socket 与认证密钥；
- 自定义拦截页面写入 `/var/lib/waf/artifacts/pages/sha256-<hash>.html`，完整备份必须包含 artifacts 目录；
- 入口脚本每次启动修复卷权限；新镜像升级已有 `/etc/waf` 卷时，旧卷可能遮蔽镜像内新增文件（见 GeoIP 说明）。

## 6. 配置与生效模型

- 监听器、站点配置、证书轮换、全局拦截页面与事件例外均通过统一生效管线：校验 → 编译 Pack v2 与 NGINX 配置 → 部署器暂存 → `nginx -t` → 原子安装 → reload → 回读 `/__waf/status` → 提交数据库与审计；
- 站点配置使用不可变版本，`active_revision` 指向当前生效版本；历史版本可整体回滚为新版本；
- 失败时部署器恢复上一 `active.conf`、站点文件与证书，控制面不提交新版本；前端保留输入；
- 封禁规则与自动策略通过 `/run/waf-ban/ban.sock` 热更新共享内存，不触发 reload、不生成站点版本；
- 在线规则更新与离线 `/api/v1/rule-catalog` 导入通过同一 Pack/部署链路应用，失败保留旧规则；控制 SQLite 保留最近 5 个已应用版本供手动回滚；
- 运行态漂移通过 `/api/v1/system/deployer` 只读展示：`in_sync`/`propagating`/`drifted`/`unknown`；控制面不会自动覆盖漂移配置。

## 7. 证书与密钥

- 通过控制台或 API 导入 PEM 证书链与私钥，校验链格式、私钥匹配、SAN 与有效期状态；
- 私钥在 `control.db` 中以 AES-256-GCM 加密存储，实例化到 artifacts 目录后由部署器安装到 `/etc/waf/certs/<cert_id>/`；
- 证书或私钥不进入 API 响应、事件、审计日志或控制台输出；
- 仅当站点绑定 HTTPS 监听器时允许选择证书；被活动站点引用的证书不能删除，轮换/重新物化会立即走生效管线并在失败时回滚；
- 外部证书更新可使用 `X-API-Key` 调用 `POST /api/v1/certificates` 与 `PATCH /api/v1/certificates/{id}`；Key 必须为 32–256 个可见 ASCII 字符且至少 8 种不同字符，仅存 SHA-256 哈希，连续失败按真实客户端 IP 临时锁定并告警；`PATCH` 对相同证书幂等返回 200，仅拒绝内容变化但到期时间未晚于当前证书的更新；
- 控制台“接口导入”说明中的示例使用当前页面 origin 补全完整 API URL；PATCH 示例提供已有证书选择并补全证书 ID，始终保留 `<API_KEY>` 占位，不展示真实 Key、证书或私钥；
- 主密钥 `/etc/waf/cert-master.key` 丢失会导致已存私钥不可用，必须单独、加密备份；
- 离线轮换主密钥使用 `wafd rotate-master-key --config <path> --new-master-key-file <path>`（需先停 control）；同一事务会重加密证书私钥与已保存的规则 feed token，任一失败全部回滚。

## 8. 规则源、订阅 token 与 GeoIP

### 8.1 规则源

- 0waf 不内置漏洞规则；首次启动规则目录为空并提示；
- `WAF_RULE_FEED_URL` 或 `control.rule_feed.url` 配置默认 feed，二者均未设置时使用内置官方地址 `https://0waf.seclover.com/api/v1/feed/latest`；控制面 URL 覆盖优先；
- `compose.yaml` 默认透传全部 7 个 `WAF_RULE_FEED_*` 变量（默认空值：`URL`、`TOKEN`、`PUBLIC_KEY`、`PUBLIC_KEYS`、`KEY_ID`、`INTERVAL`、`ALLOW_INSECURE`）；`wafd control` 启动时读取，不写入 `waf.yaml`；
- 配置 feed 且规则为空时，首次启动自动请求一次免费 feed；需要配置或构建注入 Ed25519 公钥，未配置时在线验签 fail-closed，失败/返回空保持空规则；
- 支持手动检查（`POST /api/v1/rule-feed/check`）与默认 24 小时定时检查（`WAF_RULE_FEED_INTERVAL` 可设 `off` 或 1s–168h；启动时读取，不热更新）；
- 订阅 token 通过 `PUT /api/v1/rule-feed` 或 `WAF_RULE_FEED_TOKEN`（仅在无已存 token 时一次性引导）配置，使用主密钥派生密钥 AES-256-GCM 加密落库、只写不回显、日志脱敏；`DELETE /api/v1/rule-feed/token` 或 `PUT` 传空字符串清除（如仍设置环境变量需同步取消，避免重启后重新引导）；以 `Authorization: Bearer` 访问 feed；
- 规则 feed URL 中的 userinfo 与查询参数不会进入 `last_error`、审计、日志、状态展示或前端错误提示（统一脱敏为 `[REDACTED]`）；不要把秘密放在 URL 查询串，仍应使用 `Authorization: Bearer`；
- `WAF_RULE_FEED_ALLOW_INSECURE` 仅允许回环地址上的明文 HTTP 本地测试 feed，非回环 HTTP 仍被拒绝；
- 订阅失效保留已安装规则；免费规则与基准规则继续更新；
- 在线规则包 Ed25519 签名，含 `key_id`、`sequence` 防回滚与 `ruleset_version`；校验失败保留旧规则；
- 移除仍被站点引用的规则 ID 会拒绝应用；规则 ID 不复用；最近 5 版支持通过 `POST /api/v1/rule-feed/rollback` 手动回滚，且不降低已接受 `sequence` 水印；
- 离线导入通过 `PUT/POST /api/v1/rule-catalog` 提交最小全量规则包或签名 feed 规则包（签名包校验 Ed25519 与 `sequence` 防回滚），并记录历史供回滚；
- v0.1 订阅由服务方管理员手工开通/延期/禁用，不接真实支付；规则服务已提供管理员登录与订阅用户中心；订阅者账号密码登录、自助 token 管理与真实支付属于后续项。

上述在线 feed 客户端、定时/手动检查、token 加密存储、历史回滚、Web 控制台规则更新页面、签名离线包导入、`libwaf.lock.json` digest 锁定与发布构建默认公钥注入均已实现；生产托管域名/TLS/密钥 secret 由部署流程配置。已实现与待办清单见 [09-current-state-and-contracts.md](09-current-state-and-contracts.md)。

### 8.2 GeoIP

- 默认内嵌 DB-IP Lite `dbip-country.mmdb`，路径 `/etc/waf/geoip/ip-country.mmdb`；
- 归属：**IP Geolocation by DB-IP (https://db-ip.com)**，许可 CC BY 4.0；声明文件位于镜像 `/usr/share/doc/0waf/geoip-NOTICE.txt`；
- `WAF_GEOIP_DB`：空使用内嵌；路径使用覆盖；`off`/`false`/`disabled`/`none` 关闭；
- 可挂载用户自己的 `.mmdb`（需提供 `country.iso_code`）；挂载或覆盖示例见 [deploy/README.md](../deploy/README.md)；
- 缺失/损坏数据库在配置校验（`nginx -t`）阶段失败；`.mmdb` 不提交到 Git；
- 升级已有 `/etc/waf` 卷时，确认实例内实际可读的数据库路径，必要时从新镜像复制或显式挂载。

## 9. 观测、备份与升级

- 控制面健康检查：`GET /healthz`；系统状态与漂移：`GET /api/v1/system/status`、`/api/v1/system/deployer`；
- NGINX 诊断：`/__waf/status` 与 `/__waf/metrics`，仅回环；Prometheus 示例见 `deploy/prometheus/`；
- 事件：`/run/waf-events/events.sock` 非阻塞进入 `logd`，事件库默认保留 30 天、上限 256 MiB / 200,000 行，归档默认 180 天，磁盘水位默认 90%；写入前执行水位与配额检查，超限驱逐/丢弃并计数，事件丢失不改变请求判定；
- 日志外发：通过 Web 控制台“日志外发”页（`/syslog`）或 `WAF_SYSLOG_*` 启用远程 Syslog；WAF 安全事件默认外发，审计与运维日志默认关闭。协议为 RFC 5424 + JSON，三类来源独立有界队列；TLS 默认校验服务端证书与主机名，支持自定义 CA/mTLS，`tls.insecure_skip_verify` 默认关闭且显式开启时告警。外发失败不影响本地事件/审计与拦截；详见 [deploy/README.md](../deploy/README.md) 第 13.3 节；
- 审计：默认保留 90 天、最多 200,000 行，后台任务按保留期与行数上限清理并在清理/达上限时告警；未认证失败与无会话登出聚合采样，已认证管理员操作完整记录；
- 备份：停止容器后用 `docker cp` 复制三个卷，或运行 `scripts/waf-backup.sh`（要求显式指定配置、控制库，以及可选的 events 库、artifacts 与 etc-waf 目录）；备份包含敏感数据，主密钥应单独保存；
- 恢复：停止服务后使用 `scripts/waf-restore.sh --backup-dir ... --target ...` 恢复到暂存目录或显式允许覆盖；恢复前会校验 manifest、文件哈希与 SQLite 完整性；
- 升级：备份 → 拉取/构建固定版本镜像 → 保留命名卷重建容器 → 验证 `/healthz`、站点生效与漂移；不兼容 schema 的旧卷应归档后重建或恢复匹配备份；
- 重置：`docker compose down -v` 会删除所有卷、数据库、证书与主密钥。

完整命令、环境变量表与故障排查见 [deploy/README.md](../deploy/README.md)。

## 10. 单节点限制与安全基线

- 无 HA、多节点、远程 Agent、跨节点 CC 或封禁同步；
- 单管理员，无 RBAC/多租户；控制面默认仅回环，公网访问时必须通过受信 HTTPS 反向代理并保持认证与 `WAF_COOKIE_SECURE=true`；
- 控制面与部署器/封禁通道只使用本地 Unix socket；部署器校验客户端 peer credentials 并由控制面校验服务端 UID 与响应 HMAC，封禁通道由控制面校验服务端 peer UID 与受信 NGINX master PID 的父子关系；
- NGINX worker 不以 root 运行；容器不挂载 Docker socket；
- 不保存完整 Body、Cookie、Authorization 或完整原始 Header 到事件；`body_excerpt` 默认受 `WAF_LOG_REQUEST_SAMPLES` 与体量上限控制；
- 订阅 token 与证书私钥不进入日志、事件、审计或 API 回显；规则 feed URL 查询串在错误/界面中脱敏；
- Syslog 外发只使用 `DecodeEvent` 之后已脱敏的事件与提交后脱敏审计记录；运维/入口/NGINX 日志在投递前脱敏敏感键、URL 查询串、Bearer/JWT 与 PEM 私钥块；`/run/waf-log` 仅 `waf`/root 可访问；TLS 私钥内容不进入日志/API/DB，显式跳过 TLS 校验时会在 UI/日志告警；
- 控制台/API 默认发送 CSP、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`，HTTPS 场景发送 HSTS；基础镜像与 GitHub Actions 在仓库中固定 digest/commit SHA；
- 规则包必须验签；不要绕过失败保护或手工编辑生效中的 NGINX 配置；
- 保持基础镜像、NGINX、系统运行库与 Go/前端依赖更新，并在发布前执行 [07-delivery-and-verification.md](07-delivery-and-verification.md) 中的检查。

## 11. 相关文档

- [deploy/README.md](../deploy/README.md)：部署与运维权威手册；
- [03-nginx-module.md](03-nginx-module.md)：NGINX 模块指令、状态与指标；
- [04-go-control-plane.md](04-go-control-plane.md)：控制面 API、认证、部署器与规则更新；
- [05-detection-and-rules.md](05-detection-and-rules.md)：检测、规则与 Pack v2；
- [07-delivery-and-verification.md](07-delivery-and-verification.md)：验证命令与发布门禁；
- [09-current-state-and-contracts.md](09-current-state-and-contracts.md)：当前状态与已知边界；
- [docker/geoip/README.md](../docker/geoip/README.md)：GeoIP 数据来源、许可与升级步骤。
