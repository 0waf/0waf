# 04 Go 控制面设计

## 1. 进程形态

`wafd` 是单个 Go 二进制，通过子命令承担不同角色：

```text
wafd control           # API、Web 控制台托管、领域服务、编码器、生效协调、规则更新客户端
wafd deployer          # 本地部署器：nginx -t、原子安装、reload、状态回读
wafd logd              # 事件/审计/运维日志汇聚、脱敏、SQLite/归档与 syslog 外发
wafd log-send          # 内部一次性运维日志投递辅助命令
wafd validate          # 只读配置预检
wafd pack              # 确定性 Pack v2 编译 CLI
wafd rotate-master-key # 离线轮换证书主密钥
wafd hash-password     # 离线生成 Argon2id 密码哈希
wafd prune-sessions    # 离线清理过期会话
wafd revoke-sessions   # 离线撤销全部会话
wafd help              # 用法
```

策略离线仿真与单规则评估由固定镜像提供的 `waf-eval` 完成，不是 `wafd` 子命令。`wafd control` 通过 `control.waf_eval` 调用它，在创建/修改全局自定义规则时做真实引擎校验，并支持控制台在线测试单条规则。

### 进程权限

| 进程 | 运行用户 | 权限边界 |
| --- | --- | --- |
| `wafd control` | `waf` | 控制 SQLite、`/var/lib/waf/artifacts`、配置模板、规则更新客户端、syslog 控制面 API；不直接 reload NGINX |
| `wafd deployer` | `root`（主组 `waf`） | `/etc/waf`、Pack、`nginx -t`、reload、证书安装 |
| `wafd logd` | `waf` | 事件 socket、内部日志 ingress/control socket、事件 SQLite、归档与 syslog 外发 |
| NGINX master | `root` | 绑定端口、加载证书与模块 |
| NGINX worker | `www-data`（仅附加组 `waf-events`） | 处理请求、临时代理文件；不属于控制面组 `waf` |

控制面只以固定参数调用配置的 `waf-eval` 路径，不经过 shell。部署器只执行固定路径的 `nginx`、`nginx -t`/`-s reload` 与状态读取。

## 2. 共享配置

配置文件为 YAML（JSON 对象也可用），由所有 `wafd` 角色共享。加载器严格拒绝未知字段、多个 YAML 文档、非法 UTF-8 与超过 1 MiB 的文件。容器入口每次启动都会根据环境变量与默认值重新生成 `/etc/waf/waf.yaml`，不要手工编辑容器内该文件。完整示例见 [deploy/waf.yaml.example](../deploy/waf.yaml.example)。

### 2.1 主要默认值

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `control.listen` | `127.0.0.1:8443` | 容器入口默认同样为 `127.0.0.1:$WAF_CONTROL_PORT`；非回环监听需认证、Secure Cookie 与受信反向代理 |
| `control.database` | `/var/lib/waf/control.db` | 控制 SQLite |
| `control.trusted_proxies` | `[]` | 控制面 HTTPS 反向代理 CIDR 白名单；默认不信任任何转发头 |
| `control.waf_eval` | `/usr/local/bin/waf-eval` | 自定义规则校验工具路径 |
| `control.auth.enabled` | `false` | 独立运行默认关闭；容器入口启用认证 |
| `control.auth.admin_username` | `admin` | 单管理员用户名 |
| `control.auth.password_hash` | 空 | Argon2id PHC 字符串；为空时启用认证需要 `WAFD_ADMIN_PASSWORD` 引导 |
| `control.auth.session_ttl_seconds` | `43200` | 会话有效期（5 分钟–7 天） |
| `control.auth.cookie_secure` | `true` | 独立配置与容器入口均默认 true；仅回环明文调试可显式关闭 |
| `control.auth.max_failed_attempts` | `5` | 登录失败阈值（1–100） |
| `control.auth.lockout_seconds` | `300` | 锁定时长（1–86400 秒） |
| `control.auth.initial_password_file` | 空 | 可选一次性初始明文密码文件；容器入口设为 `/var/lib/waf/initial-admin-password`，首次成功登录后自动删除 |
| `control.audit.retention_days` | `90` | 审计日志保留天数，后台维护定期清理（1–3650） |
| `control.audit.max_rows` | `200000` | 审计日志行数上限；超限删除最旧行并输出告警（1000–1000000） |
| `control.certificates.master_key_file` | 空 | 为空时证书导入 fail-closed 返回 503 |
| `control.certificates.materialize_dir` | `<artifacts_root>/certs` | 证书物化目录 |
| `control.rule_feed.url` | 空 | 默认规则 feed URL；`WAF_RULE_FEED_URL` 覆盖，控制面 URL override 优先 |
| `control.rule_feed.public_key` | 空 | Ed25519 验签公钥；`WAF_RULE_FEED_PUBLIC_KEY` 覆盖；未配置时在线验签 fail-closed |
| `control.rule_feed.key_id` | 空 | 对应公钥的 `key_id`；为空时由环境/构建默认或 `v1` 决定 |
| `control.rule_feed.interval` | `24h` | 定时检查周期；`WAF_RULE_FEED_INTERVAL` 覆盖，可设 `off` 或 1s–168h |
| `control.rule_feed.allow_insecure` | `false` | `WAF_RULE_FEED_ALLOW_INSECURE` 覆盖；仅允许回环地址上的 HTTP 测试 feed |
| `deployer.socket` | `/run/waf/deployer.sock` | 本地部署器 Unix socket |
| `deployer.artifacts_root` | `/var/lib/waf/artifacts` | 控制面制品根目录 |
| `deployer.install_root` | `/etc/waf` | NGINX 安装根目录 |
| `deployer.nginx_temp_root` | 空（默认 `<nginx_root>`） | worker 可写 NGINX 临时目录根；容器入口设为 `/run/waf-nginx` |
| `deployer.allowed_server_uids` | `[]` | 可选服务端 UID 白名单；控制面客户端据此校验部署器 `SO_PEERCRED` |
| `deployer.auth_secret_file` | 空 | 可选 32 字节共享密钥文件；设置后部署器响应带 HMAC-SHA256 认证，容器入口设为 `/run/waf/deployer.secret` |
| `deployer.max_request_bytes` | `65536` | 部署器请求上限 |
| `logd.socket` | `/run/waf-events/events.sock` | 事件 socket |
| `logd.forward_socket` | 空（容器入口设为 `/run/waf-log/forward.sock`） | 内部审计/运维日志 Unix datagram 入口 |
| `logd.control_socket` | 空（容器入口设为 `/run/waf-log/control.sock`） | 控制面查询/应用 syslog 与攻击日志保留设置的本地控制 socket |
| `logd.event_database` | `/var/lib/waf/events.db` | 事件 SQLite；容器可通过 `WAF_EVENT_DATABASE` 指向独立卷中的路径 |
| `logd.archive_dir` | `/var/log/waf/events` | JSONL.zstd 归档目录 |
| `logd.queue_capacity` | `4096` | 有界事件队列（1–65536） |
| `logd.request_samples` | `false` | 容器入口默认由 `WAF_LOG_REQUEST_SAMPLES` 设为 `true` |
| `logd.max_request_sample_bytes` | `8192` | 配置上限 0–8 KiB；单事件摘录硬上限 2 KiB |
| `logd.retention_days` | `30` | 事件库保留天数（0–3650，0 表示不按时间清理）；可在控制台配置并热应用，UI 覆盖持久化于 `control.db` |
| `logd.archive_retention_days` | `180` | 归档保留天数（0–3650，0 表示不按时间清理）；可在控制台配置并热应用，UI 覆盖持久化于 `control.db` |
| `logd.disk_watermark_percent` | `90` | 磁盘水位（1–100） |
| `logd.max_database_bytes` | `268435456`（256 MiB） | 事件库目标字节上限（主文件 + 有界 WAL）；写入前检查并驱逐/丢弃 |
| `logd.max_event_rows` | `200000` | 事件库行数上限；写入前超限驱逐最旧行 |
| `syslog.enabled` | `false` | 远程 syslog 外发总开关；`WAF_SYSLOG_ENABLED` 写入容器配置 |
| `syslog.transport` / `address` | 空 | `udp`/`tcp`/`tls` 与 `host:port`；启用时必填 |
| `syslog.facility` | `local0` | RFC 5424 facility 名称 |
| `syslog.sources.events` / `audit` / `ops.enabled` | `true` / `false` / `false` | 来源独立开关；启用 syslog 后默认只发送 WAF 安全事件 |
| `syslog.queue_capacity` / `queue_max_bytes` | `2048` / `8388608` | 每个启用来源的队列条数/字节上限 |
| `syslog.max_message_bytes` / `timeout` | `33792` / `5s` | 单条消息上限（UDP ≤65507）与 dial/TLS/write 超时 |
| `syslog.tls.*` | 空 / `insecure_skip_verify=false` | 自定义 CA、`server_name`、可选 mTLS 客户端证书/私钥路径；显式 `insecure_skip_verify=true` 才跳过校验并告警 |
| `nginx.event_socket` | `/run/waf-events/events.sock` | 渲染到 NGINX 的事件 socket |
| `nginx.geoip_db` | `/etc/waf/geoip/ip-country.mmdb` | 为空表示关闭 GeoIP |
| `nginx.status_listen` | `127.0.0.1:18080` | 必填 loopback 诊断监听地址 |
| `nginx.trusted_proxies` | `[]` | 可信代理 CIDR 列表 |
| `nginx.cc_zone_name` / `cc_zone_size` | 容器入口 `waf_cc` / `16m` | 必须同时设置或同时为空；名称不得与封禁/metrics zone 冲突 |
| `nginx.ban_zone_name` / `ban_zone_size` | 容器入口 `waf_ban` / `16m` | 同上 |
| `nginx.ban_socket` | 容器入口 `/run/waf-ban/ban.sock` | 封禁管理 socket（NGINX master 绑定监听，worker 0 继承 fd 接收） |
| `nginx.ban_state` | 容器入口 `/var/lib/waf/ban-state.bin` | 封禁运行态快照 |
| `nginx.ban_server_uid` | 空 | 可选封禁服务端 UID 白名单；容器入口设为 0（root） |
| `nginx.ban_master_pid_file` | 空 | 可选受信 NGINX master PID 文件；客户端要求封禁服务端 peer PID 等于该 master PID |
| `nginx.ban_event_interval_seconds` | 容器入口 `60` | 同一封禁周期内事件限频；0 为不限频 |

### 2.2 严格路径与校验

- `deployer.socket`、`deployer.artifacts_root`、`deployer.install_root`、`deployer.nginx_temp_root`、`deployer.auth_secret_file`、`control.database`、`control.auth.initial_password_file`、`nginx.ban_master_pid_file` 与非空证书路径必须是绝对、干净、非根路径；
- `logd.socket`、`logd.forward_socket`、`logd.control_socket` 非空时须为绝对干净路径、不超过 107 字节且只含可见 ASCII；syslog 地址为显式 `host:port`，TLS 文件路径绝对干净；
- 拒绝包含空白、控制字符、非 ASCII 或配置注入字符的 NGINX 模块/安装路径；
- `nginx.status_listen` 必须为 loopback 地址，且不得与业务监听器冲突；
- 可信代理 CIDR 会规范化并排序，规范化后重复项会被拒绝；
- 证书主密钥文件在加载时校验：必须为普通非符号链接文件、模式 `0400` 或 `0600`、内容为 32 字节密钥（64 位十六进制或标准 Base64）；不合法则启动失败；未配置时证书导入 fail-closed 返回 503。

## 3. 领域模型

### 3.1 Listener

- 唯一键 `(bind_address, port)`；
- `bind_address` 可为空（渲染为 `listen <port>;`，通配 IPv4）或规范化裸 IPv4/IPv6 地址；不接受带方括号、端口或 zone 的绑定地址；
- `protocol` 只允许 `http`/`https`；同一监听器不能混用协议；
- `port` 1–65535，`http2` 为布尔值；
- 监听器不保存证书，证书在站点上选择；
- 仍被站点引用的监听器不能删除。

### 3.2 Site

- 一个站点是一份完整配置文档：`listener_ids`（0–64 个）、精确 `host`、可选 `upstream_host`、可选 `certificate_id`、可选 `custom_config`、可选 `request_headers`、可选 `client_max_body_size`、可选 `block_page` 覆盖、单一 `upstream` 池与一份 `policy`；
- 站点名称只允许字母、数字、`-`、`_`、`.`，长度 1–64；改名不生成新配置版本、不触发 reload，也不被历史回滚覆盖；
- 未绑定监听器的站点可以保存并生成版本，但不生成业务 `server`/上游块；
- 每个站点只有一个精确 Host 和单一上游池，所有路径由 `location /` 转发；
- 站点保存或回滚生成不可变完整配置版本，`active_revision` 指向当前生效版本；
- 删除站点会移除配置、版本与名称占用；历史事件保留在独立事件库中；
- 站点证书仅在绑定 HTTPS 监听器时允许选择；纯 HTTP 站点携带证书会被拒绝。

### 3.3 Upstream

- 算法：`round_robin`、`least_conn`、`ip_hash`、`hash`；`hash` 需要 `hash_key`（如 `$request_uri`）；
- 服务器列表包含 `address`（必须带端口，IPv6 用 `[addr]:port`）、`weight`（1–1,000,000，默认 100）与 `enabled`（默认 true）；同一地址不能重复，至少一台启用；
- 可选被动健康检查 `health_check.max_fails` 与 `fail_timeout`；
- 回源协议 `http`/`https`（默认 `http`）；
- `https` 回源支持 `proxy_ssl_server_name`、`proxy_ssl_verify`（默认均 true）与 `proxy_ssl_name`（仅域名或 IP，不能带端口/路径）；
- 回源 `Host` 默认 `$host`，可由 `upstream_host` 覆盖为域名、IP 或 `host:port`。

### 3.4 Policy

策略文档为严格 JSON（schema 1），主要结构：

```text
schema_version, mode, fail_mode
allowlist { enabled, rules[] }
http      { enabled, allowed_methods, max_url_bytes, max_header_count,
            max_header_bytes, max_body_bytes, max_upload_bytes,
            allowed_content_types }
geo       { enabled, mode, countries[], unknown }
cc        { enabled, rules[] }
exceptions{ enabled, rules[] }
waf {
  common { enabled, block_level, family_overrides }
  vuln   { enabled, family_overrides, rule_overrides, custom_rules[] }
  body   { mode, window_bytes, overlap_bytes, stream_limit, stream_forward, overflow }
}
```

默认策略：

- `mode=observe`、`fail_mode=open`；
- `allowlist`、`http`、`geo`、`cc`、`exceptions` 默认关闭；
- `waf.common.enabled=true`、`block_level=medium`；
- `waf.vuln.enabled=true`；
- `waf.body.mode=stream`、`window_bytes=65536`、`overlap_bytes=4096`、`stream_limit=16777216`、`stream_forward=false`、`overflow=block`；
- `http` 默认方法 `GET`/`HEAD`/`POST`，默认 URL 8192 字节、Header 100 个/65536 字节、Body/上传 16 MiB，`allowed_content_types=[]` 表示不限制。

关键校验：

- 路径选择器仅支持 `any`（无值）、`exact`、`prefix`（值以 `/` 开头，不含 query/fragment）；
- CIDR 必须为规范网络，拒绝 host bits、zone 与 `/0`；IPv4-mapped IPv6 归一为 IPv4；
- 方法只接受大写标准方法；
- `body`: `window` 8 KiB–1 MiB，`overlap` ≥1 KiB 且 < window，`stream_limit` 1 B–1 GiB；`stream_forward` 仅允许在 `stream` 模式启用；
- `family_overrides` 与 `rule_overrides` 只接受当前通用检测族或当前运行时规则目录中存在的值；未知值被拒绝；
- `custom_rules[].rule_id` 必须存在于全局自定义规则库，`mode` 只能是 `observe`/`block`；
- `request_headers`：可选有序列表，每项 `{name, value}`；最多 32 项，头名称大小写不敏感唯一且必须是合法 HTTP token，名称 ≤64 字节、值 ≤1024 字节、合计 ≤8 KiB，值禁止控制字符；保留 `Host`/`Connection`/`Upgrade`/`Content-Length`/`Transfer-Encoding`；字段缺省时使用默认三项转发头（`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`），显式空数组表示不输出附加头；
- `client_max_body_size`：可选整数字节数，`0` 表示 NGINX 不限制，或 `1`–`1 GiB`；缺省时等于 `policy.waf.body.stream_limit`；WAF 检测上限仍由 `stream_limit` 控制；
- `custom_config` 最长 16 KiB，UTF-8，无 NUL/非法控制字节，允许换行与制表符，花括号和引号需配对；最终由 `nginx -t` 验证；
- `block_page` 单页 ≤32 KiB、页面合计 ≤96 KiB、规范化文档 ≤256 KiB；`custom` 必须有 `default`，`inherit` 页面必须为空。

### 3.5 封禁模型

- **手动规则**：`id`（`ban_` 前缀）、`scope=global|site`、`site_id`（site 必填、global 为空）、规范化 CIDR/单 IP、`note`（≤256 字节）、`enabled`、可选 `expires_at`；global CIDR 唯一，site `(site_id, cidr)` 唯一；最多 4096 条；
- **全局自动策略**（单例）：`enabled`（默认 false）、`threshold`（1–100000，默认 10）、`window_seconds`（1–86400，默认 120）、`tiers_seconds`（1–8 项，默认 `[300, 3600, 14400]`）、`ban_scope`（`site`/`global`，默认 `site`）；
- **自动运行态**：按 `(scope, site_id, ip, family)` 保存当日 `day_key`、次数、档位、窗口计数、最近一次触发时间（封禁开始时间）与封禁到期时间；由控制面从数据面周期拉取持久化；
- **自动封禁列表**：`GET /api/v1/bans/active` 默认只返回当前生效的自动封禁（`status=active`）；`status=all` 额外返回当日运行时计数与已到期条目，其中尚未触发封禁的条目 `ban_started_at`/`ban_until` 为空。控制台自动封禁列表只展示生效中条目，到期后自动移除；数据面仍保留当日档位计数至次日 0 点（Asia/Shanghai）用于同日升级判定；
- **热更新**：控制面通过 `/run/waf-ban/ban.sock` 推送手动规则快照与策略，不经过 deployer、不触发 reload；客户端校验服务端 peer UID 与受信 NGINX master PID 相等；写 API 串行于应用互斥锁，数据面推送失败返回 503 且不落库；关闭自动策略时清空自动运行态，但保留手动规则；
- **边界**：自动策略仅统计 `enforce` 站点中 `waf_common`/`waf_vuln` 的实际阻断，不含 CC/observe/内部错误；自动运行态通常每约 1 秒同步一次，非正常崩溃可能丢失最近约 1 秒自动触发；自动表满 fail-open。

### 3.6 全局拦截页面

- 全局单例文档：`schema_version=1`、`enabled`、`pages{default,ban,cc}`；
- 初装时 `enabled=false`，预填内置的三套静态默认页；启用后直接生效；
- `enabled=true` 必须包含非空 `default` 页；`ban`/`cc` 缺失时回退 `default`；
- 站点覆盖模式 `inherit` 或 `custom`；`custom` 必须有 `default`，并随站点版本保存/回滚；
- 页面规范化后去除首尾空白，统一换行，拒绝非法 UTF-8/控制字符；内容寻址写入 `<artifacts_root>/pages/sha256-<64hex>.html`；
- 页面总唯一文件 ≤256、总字节 ≤8 MiB；页面缺失或哈希不符会使 `nginx -t` 失败并回滚。

## 4. 控制 SQLite

- WAL 模式、外键开启、`busy_timeout=5000`、`synchronous=FULL`；
- 控制面是控制库唯一写者；事件库由 `logd` 写入，控制面只读查询；
- 不在网络文件系统上运行；预发布阶段 schema 直接折叠到初始迁移，升级前需备份；
- 初始 schema 核心表：
  - `sites`、`site_config_revisions`、`listeners`、`certificates`；
  - `apply_records`（不可变）、`audit_logs`（不可变）；
  - `rule_protection_config`、`block_page_config`、`runtime_rule_catalog`；
  - `rule_feed_config`、`rule_feed_state`、`rule_feed_rules`、`rule_feed_history`（最近 5 版）；
  - `certificate_api_key`、`admin_sessions`、`login_rate_limits`；
  - `ban_rules`、`ban_policy`、`ban_runtime_state`。

事务原则：

- 站点保存：候选配置通过部署器确认生效后，单事务写入新 `site_config_revisions`、更新 `active_revision`、写 `apply_records` 与审计；
- 监听器保存/删除：生效后单事务提交变更、`apply_records` 与审计；
- 整体回滚：插入激活的历史配置作为新 revision，不修改历史行；
- 规则目录导入：通过 Pack 重组与部署后，单事务写入 `runtime_rule_catalog`、`apply_records` 与审计；
- 规则 feed 应用/回滚/离线导入：通过 Pack 重组与部署后，单事务写入 `runtime_rule_catalog`、`rule_feed_*`、`apply_records` 与审计，并保留最近 5 版历史；
- 任何失败都不写入新 revision、监听器变更或 `apply_records`，保持线上与已保存状态不变；
- 删除站点级联删除其 revision、手动封禁与运行态；事件库记录保留。

## 5. HTTP API

### 5.1 约定

- Base path：`/api/v1`；健康检查为 `/healthz`；
- JSON 请求/响应；时间使用 RFC 3339 UTC（数据库、API 与导出保持 UTC；Web 控制台时间展示按浏览器本地时区格式化并标注时区偏移）；ID 带类型前缀；
- 列表使用游标分页，默认 50、最大 200；
- 错误使用 RFC 9457 `application/problem+json`；
- 更新/删除使用强 `If-Match` ETag；缺失返回 428，非法返回 400，过期返回 412；
- 认证启用时，除 `/healthz`、`/auth/login`、`/auth/logout`、`/auth/session`、`/auth/csrf` 外均需管理员会话；
- 写请求需要 CSRF token（请求头 `X-CSRF-Token`）；外部证书 API 使用 `X-API-Key` 例外；
- 所有写操作写入不可变审计日志。

### 5.2 端点

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 控制面健康检查（无认证） |
| POST | `/api/v1/auth/login` | 管理员登录，返回会话状态与 CSRF token |
| POST | `/api/v1/auth/logout` | 退出并撤销当前会话 |
| GET | `/api/v1/auth/session` | 当前会话状态 |
| GET | `/api/v1/auth/csrf` | 获取当前会话 CSRF token |
| GET/POST | `/api/v1/sites` | 站点列表/创建完整站点并立即生效 |
| GET/PUT/DELETE | `/api/v1/sites/{site_id}` | 站点详情/保存完整配置/删除站点 |
| GET | `/api/v1/sites/{site_id}/revisions` | 不可变版本列表 |
| GET | `/api/v1/sites/{site_id}/revisions/{revision}` | 指定版本完整内容 |
| GET | `/api/v1/sites/{site_id}/nginx-config` | 只读渲染当前版本站点 NGINX 配置 |
| GET | `/api/v1/sites/{site_id}/revisions/{revision}/nginx-config` | 只读渲染历史版本 NGINX 配置 |
| POST | `/api/v1/sites/{site_id}/revisions/{revision}/activate` | 整体回滚到指定版本并立即生效 |
| GET/POST | `/api/v1/listeners` | 监听器列表/创建 |
| GET/PATCH/DELETE | `/api/v1/listeners/{id}` | 监听器详情/修改/删除 |
| GET/POST | `/api/v1/certificates` | 证书列表/导入；POST 接受管理员会话（`certificate_pem`/`private_key_pem`）或 `X-API-Key`（`cert`/`privkey`） |
| GET/PATCH/DELETE | `/api/v1/certificates/{id}` | 证书详情/删除需管理员会话；PATCH 外部更新仅接受 `X-API-Key`（`cert`/`privkey`） |
| GET/PUT/DELETE | `/api/v1/certificates/api-key` | 查看/配置/清除外部证书 API Key（仅存哈希） |
| POST | `/api/v1/certificates/{id}/rotate` | 轮换证书；被引用时立即生效 |
| POST | `/api/v1/certificates/{id}/rematerialize` | 重新物化证书；被引用时立即生效 |
| GET/PUT | `/api/v1/block-page` | 读取/保存全局拦截页面（强 `If-Match`） |
| GET/POST | `/api/v1/custom-rules` | 全局自定义漏洞规则列表/创建 |
| GET/PUT/DELETE | `/api/v1/custom-rules/{id}` | 自定义规则详情/修改/删除 |
| POST | `/api/v1/custom-rule-test` | 使用真实 `waf-eval` 在线测试单条规则 |
| GET | `/api/v1/rules` | 通用检测与当前运行时漏洞规则的只读显示目录 |
| GET/PUT/POST | `/api/v1/rule-catalog` | 当前运行时漏洞规则目录摘要；导入最小全量规则包或签名 feed 规则包并立即生效 |
| GET/PUT | `/api/v1/rule-feed` | 读取规则 feed 状态/历史；配置或清除 URL 覆盖与订阅 token |
| DELETE | `/api/v1/rule-feed/token` | 清除已保存的加密订阅 token |
| POST | `/api/v1/rule-feed/check` | 手动拉取并校验最新在线 feed |
| POST | `/api/v1/rule-feed/rollback` | 按 `history_id` 或 `sequence` 手动回滚到保留的历史快照 |
| GET/PUT/DELETE | `/api/v1/syslog` | 读取有效/基线配置与运行状态、保存完整配置并实时应用到 `logd` 且持久化 UI 覆盖、删除覆盖恢复 `waf.yaml`/环境基线；写操作需认证/CSRF 并写审计 |
| POST | `/api/v1/syslog/test` | 使用当前已应用配置发送一条 syslog 测试消息（限频，不写事件库） |
| GET | `/api/v1/rule-policy` | 全局默认防护策略与自定义规则库 |
| GET/PUT | `/api/v1/rule-policy/default` | 读取/保存全局默认防护策略 |
| GET/POST | `/api/v1/events` | 全局事件查询 |
| GET | `/api/v1/events/{id}` | 事件详情 |
| GET | `/api/v1/events/export`、`/events/stats` | 事件导出/统计 |
| GET | `/api/v1/traffic/stats` | 真实请求流量采样统计（按 UTC hour/day 聚合，含前一周期、采样状态与覆盖标记） |
| GET/PUT/DELETE | `/api/v1/events/retention` | 读取/保存/恢复攻击日志保留设置（事件库与归档保留天数，0–3650；保存后热应用到 `logd`，写操作需认证/CSRF 并写审计） |
| GET | `/api/v1/events/archives` | 分页列出 `JSONL.zst` 归档文件；支持 `site_id`、`page`、`limit`（1–100，默认 20），按 UTC 日期倒序 |
| GET | `/api/v1/events/archives/{site_id}/{filename}` | 下载单个 `YYYYMMDD.jsonl.zst` 归档文件（流式、不跟随符号链接，写入下载审计） |
| POST | `/api/v1/events/{event_id}/ban` | 从事件一键封禁来源 IP |
| GET/POST | `/api/v1/bans` | 手动封禁列表/创建 |
| GET/PATCH/DELETE | `/api/v1/bans/{id}` | 手动封禁详情/局部更新/删除 |
| GET | `/api/v1/bans/active` | 合并手动规则与数据面自动封禁列表（默认仅生效中，`status=all` 含已到期/计数条目） |
| POST | `/api/v1/bans/active/unban` | 立即解除单个自动封禁 |
| GET/PUT | `/api/v1/ban-policy` | 读取/更新全局自动封禁策略 |
| GET/POST | `/api/v1/sites/{site_id}/events` | 站点事件查询 |
| GET | `/api/v1/sites/{site_id}/events/export`、`/events/stats` | 站点事件导出/统计 |
| POST | `/api/v1/sites/{site_id}/events/{event_id}/exception` | 从事件添加例外并立即生效 |
| POST | `/api/v1/sites/{site_id}/events/{event_id}/allowlist` | 从事件添加站点白名单并立即生效（按可信客户端 IP、路径、方法生成规则并跳过防护模块） |
| POST | `/api/v1/sites/{site_id}/events/{event_id}/feedback/preview` | 由控制面从事件生成只读误报反馈预览与规范摘要；浏览器不能注入证据或 Host |
| POST | `/api/v1/sites/{site_id}/events/{event_id}/feedback` | 确认摘要后经控制面提交到固定官方反馈服务；支持短时确认、幂等键和 429/503 语义 |
| GET | `/api/v1/system/status` | 系统状态、deployer 可用性、运行同步摘要与 `syslog`（`ok|degraded|disabled|unavailable`）摘要 |
| GET | `/api/v1/system/deployer` | 部署器状态与只读漂移 |
| GET | `/api/v1/audit-logs`、`/audit-logs/export` | 审计查询/CSV 或 JSONL 导出 |

规则更新与离线导入的认证、CSRF、校验、生效与回滚语义见第 11 节与 [05-detection-and-rules.md](05-detection-and-rules.md)。

## 6. 认证、授权与审计

- 单管理员：Argon2id 密码哈希、登录失败限速/锁定、会话过期与撤销；
- 登录并发保护：`/api/v1/auth/login` 在 KDF 前执行非阻塞的有界并发名额控制（默认全局 2、按客户端 1、按账号 1），并在 SQLite 事务中原子预占失败预算与检查锁定；超限快速返回 503/429，不在内存中排队等待；未知用户名仍执行 dummy Argon2id 以保持抗枚举语义；
- 客户端 IP 与受信代理：仅当直连对端位于 `control.trusted_proxies` 时，才解析 `X-Forwarded-For` / `Forwarded` 并取最右侧非受信地址；否则一律使用 `RemoteAddr`。登录锁定按解析后的客户端 IP 隔离，账号维度保留 KDF 并发隔离而不用全局账号锁定（避免任意第三方锁死管理员）；回环直连使用独立锁定桶，保留本地恢复路径；
- 登录日志放大防护：非法登录、锁定拒绝、无会话登出等未认证噪声按动作/错误码做全局限流与计数聚合，超限请求不逐条写审计，恢复采样时在后续审计明细中记录 `suppressed_since_last`；成功登录、已认证登出和所有管理员写操作不受采样影响；
- 会话 Cookie：`HttpOnly`、`SameSite=Lax`，`Secure` 可配置（生产 HTTPS 环境必须启用）；
- 控制面传输与响应头：默认仅回环监听；非回环监听必须启用认证、`Secure` Cookie 与受信反向代理配置，且拒绝非 HTTPS/非受信代理转发的远程请求。所有 API 与控制台响应设置 CSP（兼容 Vite）、`X-Frame-Options: DENY`（及 `frame-ancestors 'none'`）、`Referrer-Policy: no-referrer`，HTTPS 场景增加 HSTS；
- CSRF token 由会话派生，写请求需要携带 `X-CSRF-Token`；
- 初始密码可通过 `WAFD_ADMIN_PASSWORD` 一次性注入，永不写入日志或镜像；容器首次启动生成密码哈希与一次性明文文件（`root:root 0600`），首次成功登录后自动删除该明文文件；
- 外部证书接口支持 `X-API-Key`：Key 必须为 32–256 个可见 ASCII 字符且至少 8 种不同字符，拒绝空白/控制字符；仅保存 SHA-256 哈希（高熵 Key 足以抵抗离线预映像且不耦合主密钥轮换）。同一真实客户端每分钟 5 次验证失败后锁定 5 分钟并告警，返回 429 + `Retry-After`；`POST /api/v1/certificates` 接受会话或 `X-API-Key`（使用 `cert`/`privkey` 字段时要求 API Key），`PATCH /api/v1/certificates/{id}` 仅接受 `X-API-Key`；外部调用无需会话 Cookie/CSRF；轮换与删除仍需管理员会话。`PATCH` 对新证书要求 `not_after` 晚于现有证书；若与现有证书完全相同（证书链 SHA-256 相同且私钥匹配）则幂等返回 200，不重复写库、不重新物化、不触发站点重载；
- 审计记录：actor、action、resource type/id、before/after hash、request ID、客户端 IP、User-Agent、结果、错误码与时间；
- 审计不记录密码、私钥、完整 PEM、请求体、Cookie、Authorization、X-API-Key；敏感字段及 URL userinfo/查询串统一脱敏；后台按保留期与行数上限清理并输出告警；

## 7. 策略、证书与配置校验

保存前至少执行以下校验：

- 请求字段、未知字段、长度、枚举、UTF-8 与 NUL；
- CIDR/IP/端口/国家代码/HTTP 方法/Content-Type；
- 路径选择器、CIDR 规范与 host bits；
- 规则 ID 唯一、正则语法与结构边界；全局自定义规则使用真实 `waf-eval` 预校验；
- 漏洞规则目录引用完整性、子类/规则覆盖存在性、自定义规则 ID 冲突；
- Body 模式、窗口/重叠/上限组合，`stream_forward` 与模式兼容；
- 站点 Host、监听器、端口、通配与具体地址冲突、HTTPS 与证书引用；
- `upstream_host`、自定义 NGINX 片段语法边界；
- 拦截页面大小、编码、哈希与场景完整性；
- 证书链、证书与私钥匹配、有效期、SAN 元数据与 PEM 边界；
- 封禁规则/策略范围、CIDR 规范化、TTL 与唯一性；
- 生成的 NGINX 配置能通过 `nginx -t`，Pack 能通过检测模块加载校验。

## 8. Pack v2 编译与 NGINX 配置生成

### 8.1 Pack v2

- 控制面根据当前运行时规则目录、全局自定义规则、全局默认防护策略与全部站点策略，编译确定性 Pack v2；
- 站点、规则、覆盖项、CIDR 与字符串表按稳定键排序；不写入构建时间、主机名或随机值；
- `pack_id` 为 payload SHA-256；完整 Pack 文件另有文件 SHA-256；`ruleset_version` 基于排序后的规则 ID 与启用状态计算；
- 过期白名单/例外/CC 规则在编译时排除；
- 漏洞规则与覆盖分别写入 type 6/7 section；通用检测子类开关编码为站点位图；
- 详细格式、字段和校验约束见 [05-detection-and-rules.md](05-detection-and-rules.md)。

### 8.2 NGINX 配置

- 每个站点的每个绑定监听器生成一个 `server`，`server_name` 为精确 Host；
- 每个绑定监听器的站点生成一个以站点 ID 命名的 upstream 块，站点配置输出到 `sites/<site-id>.conf`；
- 全局指令、未绑定监听器占位 `404` server 与专用回环诊断 server 输出到 `active.conf`；
- 每站点只有一个 `location /`，生成 `waf_site`、`waf_mode`、`waf_policy_revision`、Body 指令、`client_max_body_size`、`proxy_request_buffering`、Upgrade/Connection 转发、Host、上游 SSL 选项与 `proxy_pass`；
- 渲染结果确定性排序，便于 diff 与哈希；渲染器不写文件、不执行 `nginx -t`，由部署器完成安装与验证。

## 9. 本地部署器与生效事务

### 9.1 协议与安全

- 控制面把候选制品写入 `deployer.artifacts_root`，通过 `/run/waf/deployer.sock`（目录 `/run/waf` 为 `root:waf 0750`）发送 apply 请求；
- 请求包含 `apply_id`（`apply_` 前缀）、generation、config/config_files、pack 路径与哈希、证书安装信息；
- socket 权限 `0660`；部署器通过 `SO_PEERCRED` 按 `allowed_uids`/`allowed_gids` 限制调用方；控制面客户端校验服务端 UID（`allowed_server_uids`）并验证响应 HMAC-SHA256（`auth_secret_file`），确认请求 `apply_id`/generation、期望配置与 Pack、观测配置与 Pack 后才接受 active 结果；
- 只接受 artifacts/materialize/install 根目录下的干净路径，拒绝 symlink 与 `..` 逃逸；
- 部署器不开放 TCP，不实现远程 Agent、enroll 或 mTLS。

### 9.2 事务流程

```text
校验请求路径、大小与 SHA-256
  -> 快照旧 active.conf、sites/*.conf 与证书
  -> staging 候选配置、Pack 与证书
  -> 安装证书并执行 nginx -t
  -> 安装版本化 Pack 与历史副本
  -> 原子替换 sites/*.conf 与 active.conf
  -> nginx -s reload
  -> 轮询 /__waf/status，确认 config_sha256 与 pack_id
  -> 一致则报告 active；否则恢复旧配置/证书并重新 reload
```

失败与边界：

- 校验失败或 `nginx -t` 失败不切换候选；
- reload 或观测失败时恢复旧配置并重新 reload；若没有旧版 `active.conf` 基线，返回 `rollback_failed` 并保留候选文件供排障；
- 不提供单独重试接口或失败 apply 记录；修正输入后重新保存即可；
- 控制面串行化所有运行时变更，避免并发 apply 竞争。

### 9.3 漂移检查

`GET /api/v1/system/deployer` 返回：

- 部署器 socket 状态：`transport`、`status`、`applying`、`detail`；
- 漂移：`state`、`reason`、`detail`、`active_apply_id`、`active_config_sha256`、`active_pack_sha256`、`observed_config_sha256`、`observed_pack_id`、`checked_at`。

状态：

- `in_sync`：观察到的配置与 Pack 身份匹配最近成功 apply；
- `propagating`：部署器正在执行 apply；
- `drifted`：观察到不一致（`config_mismatch`、`pack_mismatch`、`config_and_pack_mismatch`）；
- `unknown`：未配置状态端点、没有生效记录、查找失败或 `/__waf/status` 不可用/无效。

漂移检查严格只读，不自动覆盖或修复；操作者应重新保存配置或恢复预期状态。

## 10. 事件、查询与统计

- `wafd logd` 是事件库唯一写者；事件按行存入摘要列与 `payload_json`；
- 事件 schema 固定为 `schema_version=1`，单事件最大 `32 KiB`，严格拒绝未知字段、非法 UTF-8 与超限值；
- `GET /api/v1/events` 支持按 `site_id`、时间 `from`/`to`、`action`、`rule_id`、`event_type`、`event_id`、`stage`、`family`、`client_ip`、`request_id`、`cursor`、`limit` 过滤；
- 事件列表与审计日志列表返回 `total`，表示匹配当前筛选条件的总条数（不含 cursor/limit 分页限制）；
- 默认每页 50 条，最大 200；按 `(ts_unix_ms DESC, event_id DESC)` 稳定分页；
- 白名单放行事件（`stage=allowlist`）不进入攻击日志查询、导出与统计；`logd` 接收时忽略并记录 `allowlist_ignored` 计数，历史事件库中的同类记录也会在查询时过滤；
- 导出支持 CSV/JSONL，默认 1000、最大 10000 条，写入 `event.export` 审计；导出值按控制台中文标签翻译（事件类型、动作/观察、阶段、家族、字段、置信度、解码路径、国家/地区以及审计操作、资源、结果、错误和详情键值），CSV 列名与 JSONL 字段名保持稳定，时间保持 UTC；国家/地区名称中台湾写作“中国台湾”；
- 事件统计默认最近 24 小时，最长 31 天，按 hour/day 分桶，返回总数、blocked、observed、allowed、would_block、by_stage、by_family、top_rules、buckets、`previous`（前一个等长窗口的汇总）与 `by_site`（按事件总数降序的 Top 10 站点及动作分布）；
- 存储事件证据遵守 schema v1 边界：安全 Header 白名单、脱敏 Query、可选 `body_excerpt`、命中 `matched_text`；完整 Body、Cookie、Authorization 不落库；
- 事件数据库不可用或未配置时，查询/导出/统计返回 503，控制面其他功能与数据面不受影响。

### 10.1 日志外发（Syslog）

- **来源与默认值**：`wafd logd` 汇聚 WAF 安全事件、审计日志（`store` 提交并脱敏后回调，覆盖普通 API/规则服务/证书事务路径）与运维日志（`control`/`deployer`/`logd` 的 `slog`、入口脚本 `wafd log-send`、NGINX 错误日志 tailer）。全局 `syslog.enabled` 默认 `false`；启用后 `sources.events=true`、`sources.audit=false`、`sources.ops.enabled=false`，审计与运维需显式开启；NGINX `access_log` 保持关闭；
- **本地入口与权限**：`/run/waf-log` 为 `waf:waf 0750`；`forward.sock` 为 `waf:waf 0660`，仅 root/`waf` 可写审计与运维日志；`control.sock` 为 `waf:waf 0600`，校验 `SO_PEERCRED` UID（`waf`/root），不接受网络监听；
- **协议**：RFC 5424 + JSON envelope `{format_version:1,kind,ts,source,data}`；`MSGID` 为 `waf-event`/`audit-event`/`ops-log`/`syslog-test`，facility 默认 `local0`；WAF 事件 `data` 为脱敏 schema v1 事件，审计为提交后脱敏记录，运维为 `{level,pid,msg,fields}`；运维/审计/NGINX 行统一脱敏敏感键、URL 查询串、Bearer/JWT 与 PEM 私钥块；
- **队列与故障语义**：三类来源各自有界（默认 2048 条/8 MiB），单发送器公平轮询；UDP best-effort，TCP/TLS 断连按 1s→30s 退避重连；满队驱逐该来源最旧并计数，编码超过 `max_message_bytes` 整条丢弃并计数，切换目标丢弃旧队列计入 `config_change_dropped`；故障不影响 WAF 判定、本地事件/审计/归档/查询；首期无持久化 spool/历史回补；
- **TLS**：默认校验服务端证书和主机名（TLS 1.2+），支持自定义 CA、SNI `server_name` 与可选 mTLS；私钥须为绝对路径的普通非符号链接文件、模式≤`0640` 且 owner 可读，内容不进入日志/API/DB；`tls.insecure_skip_verify` 默认 `false`，仅 `transport=tls` 可设，显式开启时 UI 与启动/应用日志告警；
- **配置优先级与 UI**：`waf.yaml`/`WAF_SYSLOG_*` 是基线；Web 控制台 `/syslog` 保存的覆盖持久化于 `control.db` 的 `syslog_config` 单例（含 TLS 路径，不含密钥内容）并优先于基线。`logd` 启动时先按基线初始化并只读读取覆盖（损坏/TLS 不可读时外发禁用并显示错误，避免误发到基线），`control` 启动后校准；保存经 `control.sock` 先校验/加载 TLS 再应用到 `logd`，持久化失败回滚运行配置；`DELETE /api/v1/syslog` 恢复基线。配置修改不触发 NGINX reload；
- **可观测性**：`GET /api/v1/syslog`、`GET /api/v1/system/status` 的 `syslog` 摘要、`/syslog` 页面与 `logd stats` 的 `syslog` 对象展示连接状态、`last_error`、各来源 `sent`/`failed`/`queue_dropped`/`oversized_dropped`/队列深度与 `ingest_rejected`/`config_change_dropped`；敏感内容不进入错误、审计或状态。

### 10.2 真实请求流量采样

- **数据源与流程**：`wafd control` 在启动后以固定 15 秒周期读取配置的循环诊断地址（由 `nginx.status_listen` 决定，默认 `http://127.0.0.1:18080/__waf/metrics`）上的 Prometheus 文本，仅解析 `waf_requests_total{site,action,stage}`；使用与部署器状态读取相同的回环校验、无代理客户端、有界超时与响应大小上限（4 MiB），并仅允许回环重定向；
- **增量与计数语义**：首次成功读取只建立基线，不伪造历史；后续按 series key 计算单调增量并汇总为最终请求动作：`block`→阻断、`observe`→仅观察、`allow`→已放行，`requests=blocked+observed+allowed`。新出现的 series 或计数下降（NGINX/容器重启导致计数归零）按当前值计入下一分钟桶，避免丢失重启后的新请求；
- **持久化与有界保留**：按 UTC 分钟桶累加到 `control.db` 的 `traffic_buckets`（`requests/blocked/observed/allowed/samples`），`samples` 记录贡献到该桶的成功增量采样次数；采样状态（首次/最近成功、最近尝试、脱敏错误、连续失败数）保存在 `traffic_sampler_state` 单例；保留约 32 天并周期性清理，查询窗口最长 31 天；
- **失败与缺口**：抓取或解析失败只更新采样状态与连续失败计数（日志限频、错误脱敏），不写伪造的 0 桶；缺失采样的时间桶在查询结果中保留 `samples=0`，界面必须将其显示为“无采样”而非 0 请求；容器重启期间未覆盖的时段同样保留为缺口；
- **接口**：`GET /api/v1/traffic/stats?from=&to=&bucket=hour|day`（默认最近 24 小时、hour 桶；参数校验同事件统计）；返回 `from/to/bucket`、`metric_source`、`notice`、`total_requests/blocked/observed/allowed/samples`、`previous`（前一个等长窗口汇总与 `samples`）、`sampler`（`status=ok|degraded|starting`、采样间隔/保留时间、首次/最近采样时间、脱敏 `last_error`、连续失败数）与 `buckets[]`（UTC 桶、请求/动作计数、`samples`）；
- **权限与边界**：接口只读、遵循控制面认证策略（默认管理员会话），不写审计；采样不依赖外部网络、不增加用户可配地址，不收集路径/Query/客户端 IP/规则 ID 等高基数或敏感标签；与已记录攻击事件统计相互独立，界面不得将采样请求数等同于攻击事件数。

### 10.3 事件 schema v1 字段

事件信封关键字段：

| 字段 | 说明与边界 |
| --- | --- |
| `schema_version` | 固定 `1` |
| `event_id`、`site_id` | 必填标识符，最长 128 字节 |
| `ts` | RFC 3339（允许纳秒），必填且非零 |
| `event_type` | 可选事件类型，最长 64 字节；例外命中为 `waf_exception_hit` |
| `request_id`、`exception_id` | 可选关联标识 |
| `policy_revision`、`pack_id` | 站点策略版本与 Pack 身份 |
| `host`、`method`、`path`、`trusted_client_ip`、`country` | 请求上下文；`country` 为两位大写国家代码 |
| `action` | `allow` 或 `block` |
| `would_block` | 观察模式下为 `true` |
| `status` | `0` 或 `100`–`599` |
| `stage`、`rule_set`、`rule_id`、`family`、`field`、`field_offset`、`confidence`、`decode_path` | 主命中摘要；`decode_path` 最多 16 段 |
| `bytes_inspected`、`window_seconds`、`window_hits`、`body_window_bytes`、`body_overlap_bytes`、`body_mode`、`stream_forward`、`bytes_forwarded_before_block` | Body 与窗口观测 |
| `hits_truncated`、`hits[]` | 命中原列表；`hits` 最多 64 条 |
| `decision_reason` | 可选安全摘要，最长 512 字节 |
| `request` | 可选有界请求证据对象 |

`hits[]` 条目字段：`rule_id`、`family`、`confidence`、`field`、`stage`、`decode_path`、`offset`、`matched_text`（≤256 字节）。

`request` 证据字段：`scheme`、`http_version`、`method`、`host`、`path`、`query`（≤1024 字节）、`user_agent`（≤256）、`referer`（≤512）、`content_type`（≤256）、`content_length`、`client_ip`、`country`、`headers[]`（最多 24 条、合计 ≤2048 字节、名称 ≤64/值 ≤256）、`body_excerpt`（配置上限 8 KiB，单事件存储硬上限 2 KiB）、`body_bytes`、`body_truncated`、`truncated`。

脱敏边界：

- `Authorization`、`Cookie`、`Set-Cookie`、`Proxy-Authorization`、`X-API-Key`、Token/Session/CSRF 等敏感 Header 不采集或持久化；
- Query、表单与命中摘要中的密码、token、API Key、JWT、Bearer/Basic 凭据与 PEM 私钥块脱敏为 `[REDACTED]`；
- 完整 Body、Cookie、Authorization、完整原始 Header 集合不入库；
- 截断发生时设置 `hits_truncated`、`body_truncated` 或 `truncated`，不能伪装为完整证据。

## 11. 规则更新与订阅 token（v0.1 契约）

0waf 不内置漏洞规则。规则由官方托管规则服务维护、签名与分发；0waf 的控制面作为消费客户端负责配置、校验、应用与回滚。

### 11.1 规则源、公钥与订阅 token

- 默认规则源通过环境变量 `WAF_RULE_FEED_URL` 或 `control.rule_feed.url` 注入，二者均未设置时使用内置官方地址 `https://0waf.seclover.com/api/v1/feed/latest`；`PUT /api/v1/rule-feed` 可设置/清除控制面 URL 覆盖，覆盖值优先；
- 在线验签公钥通过 `WAF_RULE_FEED_PUBLIC_KEY`（配合 `WAF_RULE_FEED_KEY_ID`）、`WAF_RULE_FEED_PUBLIC_KEYS`（`key_id=public_key` 列表）或 `control.rule_feed` 配置；公开构建无默认公钥，未配置时在线验签 fail-closed；正式发布构建可通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY`/`WAF_RULE_FEED_DEFAULT_KEY_ID` Docker 构建参数注入默认公钥（底层固定 ldflags）；
- 订阅 token 可通过 `PUT /api/v1/rule-feed` 配置/替换/清除，或通过 `WAF_RULE_FEED_TOKEN` 在数据库无 token 时一次性引导；`DELETE /api/v1/rule-feed/token` 清除已存 token（如环境变量仍设置请同步取消，避免重启后重新引导）；
- token 使用主密钥派生密钥以 AES-256-GCM 加密存入 SQLite，只写不回显（状态仅显示掩码），日志、事件与错误信息脱敏；请求 feed 时通过 `Authorization: Bearer <token>` 传递，不写入规则包、事件或审计详情；
- 主密钥离线轮换会同时校验并重加密已保存的规则 feed token（更新密文、nonce、fingerprint/version），与证书私钥、审计写入同事务提交；任一失败全部回滚；
- 规则 feed URL 允许查询参数，但客户端错误、`last_error`、审计、日志、状态 URL 与前端提示都会移除 userinfo 并脱敏查询串/片段；运维仍不应把秘密放在 URL 中；
- `WAF_RULE_FEED_INTERVAL` 默认 `24h`（带抖动），可设为 `off`（也接受 `disabled`/`false`/`0`）或 1s–168h 的 Go duration；`WAF_RULE_FEED_ALLOW_INSECURE` 默认 `false`，仅允许回环地址上的明文 HTTP 测试 feed，非回环 HTTP 仍被拒绝；
- 无 token、token 无效或已过期时，feed 返回免费规则；有效订阅 token 返回全部已发布规则的最新完整快照。

### 11.2 更新流程

1. **首次启动**：规则目录为空且已配置 feed 时自动请求一次免费 feed；成功则验签并应用；未配置公钥、失败或返回空时保持空规则并记录状态，实例正常启动（控制台“未加载漏洞规则”提示、重试与离线上传入口见第 12 节）。
2. **定时与手动检查**：默认每 24 小时检查一次（带抖动），启动时由 `WAF_RULE_FEED_INTERVAL`/`control.rule_feed.interval` 配置为 `off` 或 1s–168h（API 不热更新周期）；手动检查通过 `POST /api/v1/rule-feed/check`，状态与历史通过 `GET /api/v1/rule-feed` 查询。
3. **离线导入**：通过 `PUT/POST /api/v1/rule-catalog` 提交最小全量规则包或签名 feed 规则包（用户中心下载的签名信封格式）；签名包使用已配置公钥校验 Ed25519 签名、`key_id`、`ruleset_version` 与 `sequence` 防回滚，低于已接受 `sequence` 的包被拒绝；随后执行与在线 feed 相同的 schema/引用/Pack 兼容性校验并记录历史，不降低已接受 `sequence` 水印。
4. **校验**：在线 feed 校验 TLS/来源、schema、SHA-256 与 `ruleset_version`、Ed25519 签名与 `key_id`、单调 `sequence` 防回滚、Pack 编译与 `nginx -t`；离线导入校验包结构、哈希、引用与 Pack 编译；校验不通过不应用。
5. **应用**：重组全部站点 Pack，经同一部署器事务原子替换并回读确认；成功后写审计；失败保留旧规则与旧配置。
6. **兼容性保护**：规则 ID 不复用；移除仍被站点策略引用的规则 ID 时拒绝应用并提示具体站点/字段；下架使用 `deprecated` 标记。
7. **回滚**：控制 SQLite 保留最近 5 个已应用版本及元数据；通过 `POST /api/v1/rule-feed/rollback` 提交 `history_id` 或 `sequence` 显式回滚（写审计，仍走完整校验与生效链路）；在线自动更新与手动回滚都不会降低已接受的 `sequence` 水印。Web 控制台规则更新页提供二次确认回滚操作。

### 11.3 订阅生命周期

- 订阅失效不会删除已安装规则；当前规则继续生效，状态通过 `subscription_hint` 等字段提示订阅过期/降级；
- 满 30 天的免费规则与 101 条基准规则仍可通过同一 feed 更新；
- v0.1 的订阅由服务方管理员手工开通、延期或禁用，不接真实支付；
- 规则服务已提供管理员登录与订阅用户中心；订阅者账号密码登录、token 自助管理与真实支付属于后续项，且不在本仓库实现。

### 11.4 当前仓库实现状态

当前公开仓库快照提供：

- 空规则启动与 `runtime_rule_catalog` 单例存储；
- 在线签名 feed 客户端：`WAF_RULE_FEED_*` 环境变量/`control.rule_feed` 配置、Ed25519 验签、`key_id`、`sequence` 防回滚、免费/订阅快照合并与离线规则保留；
- 首次空规则自动检查、默认 24h/可设 `off` 定时检查、手动检查，以及最近 5 版历史与手动回滚 API；
- `GET/PUT /api/v1/rule-feed`、`DELETE /api/v1/rule-feed/token`、`POST /api/v1/rule-feed/check`、`POST /api/v1/rule-feed/rollback`；
- `WAF_RULE_FEED_TOKEN` 一次性引导与 `PUT /api/v1/rule-feed` 写入/替换/清除，使用主密钥派生密钥 AES-256-GCM 加密存储、只写不回显、日志与错误脱敏；
- `GET/PUT/POST /api/v1/rule-catalog` 离线导入最小全量规则包或签名 feed 规则包（签名包校验 Ed25519、`key_id` 与防回滚 `sequence`），触发 Pack 重组、部署器校验/应用/失败回滚并记录历史；
- 全局自定义规则与 `waf-eval` 校验、在线测试。

发布构建已通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY`/`WAF_RULE_FEED_DEFAULT_KEY_ID` 注入官方公钥，`libwaf.lock.json` 固定基础与工具镜像 digest。状态与验收项见 [09-current-state-and-contracts.md](09-current-state-and-contracts.md)。

## 12. Web 控制台

控制台由仓库内 `web/`（React + Vite）构建，由 `wafd control --ui-dir` 从 `/usr/share/waf/web` 托管，API 路由优先；UI 目录缺失时 API 仍可用，UI 路径返回 503。

主要页面：

- **总览**：真实请求流量与拦截趋势（环回指标采样）、已记录攻击事件趋势、攻击类型/阶段/高频规则、站点防护态势、证书/封禁/规则/日志外发资源与待处理风险；
- **防护站点**：基础配置、防护策略、拦截页面、高级配置、历史版本；
- **监听器**：创建/修改/删除监听器与 HTTP/2 选项；
- **防护策略**：全局默认策略与全局自定义规则库；
- **拦截页面**：全局默认/封禁/CC 页面编辑、启用开关、默认模板与沙箱预览；
- **证书**：PEM 导入、详情、轮换、重新物化与外部 API Key；
- **攻击日志**：过滤、总量显示、详情、脱敏请求证据、添加例外、添加白名单与一键封禁；导出入口位于“攻击记录”标题栏；攻击日志详情在独立页面打开（新标签页）；
- **误报反馈**：攻击日志详情在“添加白名单”下方提供误报反馈；提交前显示敏感信息警告、可选联系邮箱和最终外发全文预览，Host 明确显示“已移除”且实际报文中不含该字段；成功只显示反馈编号，不提供匿名状态查询；
- **封禁管理**：手动规则列表、自动策略、解封；
- **审计日志**：查询与导出；详情以右侧抽屉展示；
- **日志外发**：`/syslog` 管理 UDP/TCP/TLS 目标、TLS 文件路径与显式跳过校验、三类来源开关、运维级别与高级队列参数；展示连接状态/各来源计数，支持测试发送、保存并实时应用与恢复配置文件默认；
- **系统状态**：控制面、存储、事件、规则、证书、认证、审计、日志外发与部署器漂移；
- **登录**：单管理员会话登录与退出；
- **规则更新**：feed 配置、订阅 token、手动检查、离线导入（最小规则包或签名 feed 规则包）、历史版本与确认回滚；页面路径 `/rule-feed`（见第 11.4 节）。

生产构建只连接真实 API，不提供 mock fallback。开发与测试见 [web/README.md](../web/README.md)。

## 13. 故障与恢复

| 故障 | 控制面行为 | 数据面行为 |
| --- | --- | --- |
| 控制库锁定或损坏 | 只读或拒绝保存，展示错误 | 不受影响 |
| 编译失败 | 不写新版本/生效记录 | 不受影响 |
| 部署器失联 | 保存请求返回 503，不变更已保存状态 | 使用最后配置继续 |
| `nginx -t` 或 reload 失败 | 返回错误/回滚；不提交新版本 | 保持旧 cycle 或恢复旧配置 |
| 规则包校验失败 | 拒绝应用，保留旧规则并审计 | 不受影响 |
| 规则服务不可达/订阅过期 | 更新失败或提示过期；保留已安装规则 | 继续使用当前规则 |
| 事件库忙/磁盘满 | 事件查询可能不可用，控制面保持存活 | 丢弃事件并计数，不阻断请求 |
| Syslog 目标不可达/TLS 失败 | `/syslog` 显示未连接/最后错误与丢弃计数；UI/API 仍可用，不影响本地事件/审计 | 继续按当前策略判定，不阻断请求 |
| 封禁 socket 不可用 | 封禁写 API 返回 503 且不落库；手动列表读取仍可用 | 继续使用当前共享内存封禁状态 |
| 封禁共享表满 | 自动封禁写入失败并计数 | fail-open，不阻断当前请求 |
| 主机重启 | 部署器/NGINX 从持久化配置恢复 | 使用 `/etc/waf` 与 `/var/lib/waf` 恢复 |

恢复原则：控制 SQLite 是控制面意图源，本地配置/Pack/observed 状态是运行态；两者不一致时展示漂移，不静默覆盖。

## 14. 扩展与限制

- 控制存储仅本地 SQLite，不支持多节点或 HA；
- 单管理员，无 RBAC/多租户；
- 无 ACME 自动证书；仅 PEM 导入、轮换、重新物化与离线主密钥轮换；
- 规则更新依赖官方托管服务的公开 feed/离线包契约，不自托管规则服务；
- `waf-eval` 校验单条规则与在线测试，不替代完整站点/规则集集成验证；
- 审计日志保持不可变更新/普通删除保护，后台仅通过受控保留事务按保留期/行数上限清理，不提供外部归档回放；
- 控制事件库默认限制大小与行数，写入前执行磁盘水位/配额检查；超限事件可能只保留在归档或被丢弃并计数。
- 事件支持本地查询与导出，当前不提供离线归档回放或跨节点聚合；
- 不对 NGINX 已拒绝的畸形请求做二次检测。
