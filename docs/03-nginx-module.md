# 03 NGINX 模块公开配置契约

本文档描述 `ngx_http_waf_module.so` 的公开配置指令、运行语义、诊断端点、事件出口与 Prometheus 指标。检测核心闭源实现不在公开仓库中；模块作为固定版本 `0waf/libwaf` 基础镜像的一部分交付，控制面按本文契约生成配置。

## 1. 模块边界

- 模块名：`ngx_http_waf_module`；
- 运行镜像路径：`/usr/local/nginx/modules/ngx_http_waf_module.so`；
- NGINX 版本：固定 `1.30.9`，由 `0waf/libwaf` 基础镜像保证模块与 NGINX 构建匹配；
- 检测核心：闭源 `libwaf`，静态链接进模块与 `waf-eval`，镜像中不存在 `libwaf.so`；
- 数据面职责：请求字段提取、协议/资源限制、可信 IP、封禁、白名单、GeoIP、HTTP 限制、CC、通用检测、漏洞规则、Body 窗口检测、例外、自定义拦截页面、事件与指标；
- 模块不访问网络、数据库或控制面，不在请求路径下载规则，不执行用户脚本，不修改请求内容或上游 Header。

## 2. 配置生成与边界

0waf 由控制面生成以下文件，操作者不应手工编辑正在使用的文件：

- `/etc/waf/nginx/nginx.conf`：主包装文件，加载模块、设置临时目录与 1 MiB `client_body_buffer_size`、关闭 access log、设置 `waf_config_file` 与 `waf_config_dir`，并 `include` 全局配置与站点配置；
- `/etc/waf/nginx/active.conf`：全局指令、未绑定监听器的占位 `404` server 与专用回环诊断 server；
- `/etc/waf/nginx/sites/<site-id>.conf`：每个站点一个文件，包含上游块与该站点的 `server`/`location /`；
- `/etc/waf/packs/sha256-<id>.pack`：确定性 Pack v2，包含各站点策略、通用检测开关、规则与覆盖。

具体路径、权限与备份见 [deploy/README.md](../deploy/README.md)。

> 版本说明：包装文件里的 `client_body_buffer_size 1m` 自 `0waf/0waf:v0.1.1` 镜像起生效；`v0.1.0` 镜像使用 Nginx 默认值。该限制按每个活跃请求分配，处理 N 个并发大请求时最多占用约 N × 1 MiB 的请求体缓冲，超过 1 MiB 的部分仍会写入临时文件。对外性能报告中的 `20m` 是用于隔离 WAF 检测与临时文件 I/O 的基准配置，不是生产默认建议。

## 3. 指令参考

### 3.1 HTTP 级指令

| 指令 | 上下文 | 取值与默认 | 说明 |
| --- | --- | --- | --- |
| `waf_pack <path>` | `http` | 必填一次；绝对安全路径 | 指定只读 Pack v2 文件；加载或校验失败会使 `nginx -t` 失败 |
| `waf_config_file <path>` | `http` | 绝对路径 | 指向 `active.conf`，参与组合配置哈希 |
| `waf_config_dir <path>` | `http` | 绝对路径 | 指向站点配置目录；与 `waf_config_file` 一起计算组合 `config_sha256` |
| `waf_metrics_zone <name> <size>` | `http` | 包装文件生成 `waf_metrics 1m` | 指标共享内存区；名称不得与 CC/封禁 zone 冲突 |
| `waf_cc_zone <name> <size>` | `http` | 可选；名称 `[A-Za-z0-9_.-]{1,255}`，大小 `64k`–`64m` | CC 计数共享内存；名称与大小必须同时设置或同时省略 |
| `waf_ban_zone <name> <size>` | `http` | 可选；范围同 CC zone | 手动/自动封禁共享内存；不得与 CC 或 metrics zone 同名 |
| `waf_ban_sock <path>` | `http` | 可选；绝对干净路径，最长 107 字节 | 封禁管理 Unix socket；要求已配置 `waf_ban_zone` |
| `waf_ban_state <path>` | `http` | 可选；绝对路径 | 封禁运行态快照文件；要求已配置 `waf_ban_zone` |
| `waf_ban_event_interval <seconds>` | `http` | 可选；`0`–`86400`，容器默认 `60` | 同一封禁周期内同 IP 命中事件限频；`0` 表示不限频 |
| `waf_event_socket <path>` | `http` | 可选；绝对干净路径，最长 107 字节 | 事件接收端 Unix datagram socket；为空时不发送事件 |
| `waf_geoip <path>` | `http` | 可选；默认内嵌路径为 `/etc/waf/geoip/ip-country.mmdb` | Country MMDB 路径；缺失、不可读、元数据无效或格式错误会使 `nginx -t` 失败 |
| `waf_trusted_proxy <cidr>` | `http` | 可重复；默认空 | 可信代理 IPv4/IPv6 CIDR；为空时忽略 `X-Forwarded-For`，直接使用连接对端地址 |

### 3.2 Location 级指令

| 指令 | 上下文 | 取值与默认 | 说明 |
| --- | --- | --- | --- |
| `waf_site <site_id>` | `location` | 必填 | 选择 Pack v2 中对应站点策略；未知站点使 `nginx -t` 失败 |
| `waf_mode observe\|enforce` | `location` | 由站点策略渲染（默认 `observe`） | 运行时设置站点模式；`observe` 只记录 `would_block` |
| `waf_policy_revision <n>` | `location` | 可选；非负整数 | 写入事件与状态，便于追溯站点配置版本 |
| `waf_body_mode header_only\|stream\|buffer` | `location` | `stream` | Body 检测模式 |
| `waf_body_window <size>` | `location` | 默认 `64k`；策略范围 `8k`–`1m` | 滑动窗口大小 |
| `waf_body_overlap <size>` | `location` | 默认 `4k`；至少 `1k` 且小于 window | 窗口重叠，避免跨边界漏检 |
| `waf_body_stream_limit <size>` | `location` | 默认 `16m`；`1`–`1g` | 参与检测的最大 Body 字节数；不决定 `client_max_body_size`（由站点的 `client_max_body_size` 单独渲染，缺省等于该值） |
| `waf_stream_forward on\|off` | `location` | 默认 `off`；仅 `stream` 模式可用 | 开启后判定前可向上游转发前缀；事件记录已转发字节数 |
| `waf_block_page default\|ban\|cc <path>` | `location` | 可选 | 指定场景的静态拦截页面；路径必须为内容寻址文件 |
| `waf_status` | `location` | 仅诊断 server | 返回 `/__waf/status` JSON |
| `waf_metrics` | `location` | 仅诊断 server | 返回 Prometheus 文本指标 |

### 3.3 不存在的指令

以下能力由 Pack v2 站点策略或控制面渲染决定，不是独立指令：

- `fail_mode`：来自 Pack v2 站点策略；
- `overflow` 策略：来自 Pack v2 站点策略；
- 自定义拦截页面内容校验：由 `waf_block_page` 引用文件在 `nginx -t` 时完成；
- 原始请求头快照或调试开关：不提供。

## 4. 配置示例

以下为控制面生成配置的结构示例，实际文件由渲染器生成：

```nginx
load_module /usr/local/nginx/modules/ngx_http_waf_module.so;

http {
    client_body_buffer_size 1m;
    access_log off;
    waf_pack /etc/waf/packs/sha256-<pack-id>.pack;
    waf_config_file /etc/waf/nginx/active.conf;
    waf_config_dir /etc/waf/nginx/sites;
    waf_metrics_zone waf_metrics 1m;
    waf_cc_zone waf_cc 16m;
    waf_ban_zone waf_ban 16m;
    waf_ban_sock /run/waf-ban/ban.sock;
    waf_ban_state /var/lib/waf/ban-state.bin;
    waf_ban_event_interval 60;
    waf_event_socket /run/waf-events/events.sock;
    waf_geoip /etc/waf/geoip/ip-country.mmdb;
    waf_trusted_proxy 10.0.0.0/8;

    map $http_upgrade $waf_connection_upgrade {
        default upgrade;
        '' '';
    }

    upstream site_demo {
        server 10.0.0.11:8080 weight=100 max_fails=3 fail_timeout=10s;
        server 10.0.0.12:8080 weight=200;
    }

    server {
        listen 443 ssl;
        http2 on;
        server_name www.example.com;
        ssl_certificate /etc/waf/certs/<cert_id>/fullchain.pem;
        ssl_certificate_key /etc/waf/certs/<cert_id>/key.pem;

        location / {
            waf_site site_demo;
            waf_mode enforce;
            waf_policy_revision 3;
            waf_body_mode stream;
            waf_body_window 64k;
            waf_body_overlap 4k;
            waf_body_stream_limit 16m;
            waf_stream_forward off;
            # 缺省时等于 stream_limit；站点显式配置为 0 时输出 client_max_body_size 0;
            client_max_body_size 16m;
            proxy_request_buffering on;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $waf_connection_upgrade;
            # 来自站点的 request_headers；字段缺省时输出以下默认三项
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_buffering off;
            proxy_read_timeout 3600s;
            proxy_send_timeout 3600s;
            proxy_pass http://site_demo;
        }
    }

    server {
        listen 127.0.0.1:18080;
        server_name _;

        location = /__waf/status {
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_status;
        }

        location = /__waf/metrics {
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_metrics;
        }
    }
}
```

渲染器还会按站点配置生成以下代理指令：

- `proxy_set_header Host` 默认使用 `$host`，站点设置 `upstream_host` 时使用该值；
- `Upgrade`/`Connection` 转发与 `proxy_buffering off`，支持 WebSocket 与 SSE；
- `proxy_set_header` 请求头由站点 `request_headers` 列表配置（最多 32 项、名称大小写不敏感唯一，保留 `Host`/`Connection`/`Upgrade`/`Content-Length`/`Transfer-Encoding`）；字段缺省时输出 `X-Real-IP $remote_addr`、`X-Forwarded-For $remote_addr`、`X-Forwarded-Proto $scheme`；
- `client_max_body_size` 由站点 `client_max_body_size` 渲染，允许 `0`（NGINX 不限制）或 `1`–`1 GiB`；字段缺省时等于 `waf_body_stream_limit`；WAF 检测仍以 `waf_body_stream_limit` 为预算；
- 上游读/写超时为 `3600s`；
- `header_only` 与 `stream_forward=on` 生成 `proxy_request_buffering off`；缓冲的 `stream` 与 `buffer` 生成 `proxy_request_buffering on`；
- HTTPS 回源生成 `proxy_ssl_server_name`、`proxy_ssl_verify` 与可选 `proxy_ssl_name`；
- 每个站点仅生成一个 `location /`，不存在路径前缀路由。

## 5. 请求处理顺序与 Body 策略

固定阶段顺序：

1. NGINX 解析连接、TLS、HTTP 与 location；
2. 协议与资源硬限制；
3. 可信客户端 IP；
4. 手动封禁；
5. 自动封禁（先按当前站点白名单 `bypass_ban` 决定是否跳过）；
6. 白名单绕过集合；
7. GeoIP；
8. 业务 HTTP 限制；
9. CC；
10. `waf.common` 与 Header/Query/Cookie 检测；
11. Body 检测（在 `stream`/`buffer` 模式下）；
12. 漏洞规则与自定义规则；
13. 例外抑制与聚合；
14. 放行转发或阻断。

Body 策略边界：

- `stream` 默认：只保留窗口与重叠；窗口命中按 `rule_id + field + decode_path + offset` 去重；
- `buffer`：在 `stream_limit` 内累积完整 Body 后检测；适合需要完整上下文的场景；
- `header_only`：不读取 Body 做 WAF 检测，也不启用请求体缓冲等待；
- 流式窗口缓冲按配置窗口、检测上限与已知 `Content-Length` 的较小值分配；完整单缓冲请求体直接检测而不额外复制；Body 检查结束后立即释放对应缓冲；
- 超过 `stream_limit`：停止继续检测并增加 `waf_body_overflow_total`；当前 `overflow` 不改变 verdict，不得宣称完整检测；
- `stream_forward=off`：上游在判定前看到 0 Body 字节；`stream_forward=on`：命中前可能已有前缀到达上游，事件记录 `bytes_forwarded_before_block`；
- 压缩/编码解压有输出上限；跨窗口压缩流不保证完整解压。

## 6. 可信客户端 IP、白名单与封禁

- 仅当连接对端属于 `waf_trusted_proxy` 配置的 CIDR 时，才解析 `X-Forwarded-For` 并选取可信客户端 IP；否则使用连接对端。
- IPv4-mapped IPv6 在所有入口统一归一为 IPv4。
- 白名单支持 IPv4/IPv6/CIDR、`any`/`exact`/`prefix` 路径、方法、过期时间与按模块绕过；`exact`/`prefix` 同时检查原始与规范化路径。
- 白名单不能绕过手动封禁与协议硬限制。
- 手动封禁是 global 与当前 site 的并集，按最长前缀匹配；手动封禁先于白名单。
- 自动封禁只统计 `enforce` 站点中 `waf_common`/`waf_vuln` 的**实际阻断**，不统计 CC、手动封禁、`observe` 或 fail-open/fail-closed 内部错误。
- 自动封禁策略按 `Asia/Shanghai` 自然日计算当日第 N 次触发并选择分档时长，超过最高档仍按最高档；`ban_scope` 为 `site` 或 `global`。
- 关闭自动封禁会清除自动运行态，但手动规则继续生效。
- 封禁热更新通过 `waf_ban_sock`（`0660`）和 peer credentials 校验完成，不触发 reload；容器中该 socket 由 NGINX master 在 `/run/waf-ban`（`root:waf 0750`）中创建并监听，worker 0 继承监听 fd 后运行接收线程，worker 自身不绑定 socket；控制面客户端另外校验服务端 peer UID 与 socket 属主一致、peer PID 等于受信 NGINX master PID；自动封禁表满时 fail-open 并递增 `waf_ban_zone_full_total`。

## 7. GeoIP 语义

- 使用 libmaxminddb 读取 Country 数据库的 `country.iso_code`；
- 支持 `block` 与 `observe` 模式；国家列表为拒绝名单；`unknown` 控制未知国家放行或阻断；
- 缺失或损坏数据库在 `nginx -t` 阶段被拒绝；
- 运行期查询失败按站点 `fail_mode` 处理；
- 不向源站注入国家 Header；
- 默认数据为 DB-IP Lite，必须保留归属 **IP Geolocation by DB-IP (https://db-ip.com)**（CC BY 4.0）。

## 8. HTTP 限制

启用 `http` 策略后，按固定顺序检查，第一个违规项获胜：

1. 方法白名单；
2. URL 字节数；
3. Header 数量；
4. Header 总字节数；
5. Body 字节数；
6. Content-Type 白名单；
7. 上传字节数（仅上传请求）。

边界为包含式：等于上限放行，超过上限拒绝。`allowed_content_types=[]` 表示不限制；默认方法白名单为 `GET`/`HEAD`/`POST`，`TRACE` 不在默认白名单中。

## 9. 拦截响应与自定义页面

未配置自定义页面时，返回 NGINX 默认错误页，不附加解释 Header，不回显规则 ID、字段或命中原文。

配置 `waf_block_page` 时：

- 仅替换 WAF 自身产生的阻断响应（默认 `default`，封禁优先 `ban`，CC 优先 `cc`，缺失场景回退 `default`）；
- 不替换源站响应、NGINX 自身错误、`observe`/`would_block`、内部错误或 `fail_mode=closed` 的 503；
- `444` 关闭连接不返回页面；`494`–`497` 归一为 `400` 返回页面，事件保留原始状态码；
- 保持有效响应状态码；`HEAD` 仅发送 Header，`Content-Length` 与 `GET` 一致；
- 响应头包含 `Content-Type: text/html; charset=utf-8`、`Content-Length`、`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` 与默认严格 CSP：
  `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`；
- 页面为静态 HTML，不做模板替换，不反射请求数据；
- 单页 `1`–`32 KiB`、文档内页面合计不超过 `96 KiB`、规范化文档不超过 `256 KiB`；页面文件为普通非符号链接文件，文件名 `sha256-<64hex>.html` 必须与内容哈希一致；
- 唯一页面最多 `256` 个、总字节不超过 `8 MiB`；
- 页面缺失、哈希不符、超限或非普通文件会使 `nginx -t` 失败并回滚；
- `stream_forward=on` 且源站已提前发送响应头时，不保证能返回自定义页面。

## 10. 事件出口

- NGINX worker 向 `/run/waf-events/events.sock`（容器内由专用 `waf-events` 组授权）发送非阻塞 Unix datagram，单事件最大 `32 KiB`；
- 每个请求最多一条攻击/观察事件；被例外抑制的命中发送 `event_type=waf_exception_hit`；纯白名单放行事件即使到达 `logd` 也会被忽略，不进入攻击日志、归档或统计；
- 事件发送失败不改变 verdict；`EAGAIN`/`ENOBUFS` 等情况丢弃并增加 `waf_event_dropped_total{reason}`；
- 事件只包含 schema v1 字段、安全 Header 白名单、脱敏 Query、有界 `body_excerpt` 与命中摘要，不记录完整 Body、Cookie、Authorization 或完整原始 Header；
- `action` 仅取 `allow` 或 `block`；`observe` 判定输出 `action=allow` + `would_block=true`；
- 事件字段与证据上限见 [04-go-control-plane.md](04-go-control-plane.md) 第 10.1 节。

## 11. 诊断状态 `/__waf/status`

仅由 `nginx.status_listen`（默认 `127.0.0.1:18080`）上的专用诊断 server 提供，并在 location 中限制 `127.0.0.1`/`::1`。响应示例：

```json
{
  "schema_version": 1,
  "pack_id": "sha256:...",
  "pack_format": 2,
  "config_sha256": "sha256:...",
  "site_flags": 3,
  "common_enabled": true,
  "vuln_enabled": true,
  "mode": "enforce",
  "body_mode": "stream",
  "body_window_bytes": 65536,
  "body_overlap_bytes": 4096,
  "body_stream_limit_bytes": 16777216,
  "stream_forward": false,
  "cc_zone_configured": true,
  "cc_zone_name": "waf_cc",
  "cc_zone_size": 16777216,
  "cc_zone_entries": 0,
  "cc_zone_used_bytes": 0,
  "cc_shm_full_total": 0,
  "ban_zone_configured": true,
  "ban_zone_name": "waf_ban",
  "ban_zone_size": 16777216,
  "ban_zone_entries": 0,
  "ban_zone_capacity": 131072,
  "ban_zone_full_total": 0,
  "ban_manual_rule_count": 0,
  "ban_policy_enabled": false,
  "ban_policy_scope": "site",
  "ban_sync_revision": 1,
  "ban_zone_epoch": 123456789,
  "geoip_configured": true,
  "geoip_loaded": true,
  "event_socket_configured": true,
  "event_dropped_total": 0,
  "metrics_zone_configured": true,
  "metrics_zone_name": "waf_metrics",
  "metrics_zone_size": 1048576,
  "metrics_zone_entries": 0,
  "metrics_zone_capacity": 0,
  "metrics_overflow_total": 0,
  "nginx_version": "1.30.9"
}
```

说明：

- `pack_id` 为 Pack payload 的 SHA-256；`config_sha256` 为 `active.conf` 与排序后 `sites/*.conf` 的组合摘要（无站点文件时为 `active.conf` 单独摘要）；
- 未解析到站点时 `site_flags`、`common_enabled`、`vuln_enabled` 为 `null`；
- 不返回规则内容、证书私钥、请求证据或完整配置路径；
- 状态端点只读，不修改 NGINX 配置或控制 SQLite。

## 12. Prometheus 指标 `/__waf/metrics`

仅在回环诊断 server 提供，输出 Prometheus 文本。指标区独立于 Pack 生命周期；reload 复用同名/同大小 zone 时保留累计值。指标更新失败不影响请求判定。

| 指标 | 标签 | 含义 |
| --- | --- | --- |
| `waf_requests_total` | `site`, `action`, `stage` | 按站点、最终动作与阶段统计的请求数 |
| `waf_hits_total` | `site`, `family`, `confidence` | 规则/检测器命中数 |
| `waf_allowlist_bypass_total` | `site`, `kind` | 白名单绕过次数 |
| `waf_geo_rejections_total` | `site`, `country` | GeoIP 拒绝次数 |
| `waf_http_rejections_total` | `site`, `reason` | 业务 HTTP 限制拒绝次数 |
| `waf_cc_rejections_total` | `site` | CC 限速拒绝次数 |
| `waf_cc_shm_full_total` | 无 | CC 共享内存不足次数 |
| `waf_ban_rejections_total` | `site`, `kind` | 封禁拒绝次数（`manual`/`auto`，仅实际阻断） |
| `waf_auto_ban_triggered_total` | `site`, `tier` | 自动封禁触发次数 |
| `waf_ban_zone_full_total` | 无 | 自动封禁表满次数 |
| `waf_body_windows_total` | `site` | Body 检测窗口数 |
| `waf_body_inspected_bytes` | `site`, `mode` | 参与检测的 Body 字节数 |
| `waf_body_overflow_total` | `site`, `policy` | 超过 Body 检测上限的次数 |
| `waf_stream_forward_bytes` | `site` | 流式立即转发模式下已转发字节数 |
| `waf_engine_errors_total` | `site`, `kind` | 检测引擎/内部错误次数 |
| `waf_event_dropped_total` | `reason` | 丢弃的事件数 |
| `waf_request_duration_seconds` | `site`, `stage` | 请求检测耗时观测 |
| `waf_metrics_overflow_total` | 无 | 指标共享表溢出丢弃更新数 |

约束：

- 禁止将 `rule_id`、路径、Query、客户端 IP、Header、Cookie、Body、User-Agent 或 request ID 作为 Prometheus label；规则维度通过事件表查询；
- `waf_pack_load_failures_total` 与 `waf_policy_reload_failures_total` 有意省略：这类失败发生在 master 提供指标之前，应通过 `nginx -t`、master 错误日志、deployer 状态与漂移检查排查；
- 示例抓取与告警规则见 [deploy/prometheus/scrape.example.yml](../deploy/prometheus/scrape.example.yml) 与 [deploy/prometheus/waf-alerts.yml](../deploy/prometheus/waf-alerts.yml)；
- Prometheus 必须与 0waf 运行在同一主机，或通过受保护的本地代理抓取；不要把诊断端口暴露到不可信网络。

## 13. Reload、生效确认与失败处理

加载流程：

```text
控制面生成候选配置/Pack/证书并写入 artifacts
  -> deployer 校验路径、大小与 SHA-256
  -> staging 候选 active.conf、sites/*.conf、Pack 与证书
  -> nginx -t
  -> 原子安装版本化 Pack、sites/*.conf 与 active.conf
  -> nginx -s reload
  -> 轮询 /__waf/status，确认组合 config_sha256 与 pack_id
  -> 一致则报告 active；否则恢复旧配置/证书并重新 reload
```

失败语义：

- `nginx -t` 失败：候选不切换，旧 worker 继续，部署器回滚已安装证书；
- reload 失败：恢复上一 `active.conf`、站点配置与证书并重新 reload；
- 回读超时或观测不一致：回滚并在响应中返回失败原因；若无上一版基线可恢复，则返回 `rollback_failed` 并保留候选文件供排障；
- Pack 哈希/格式错误：部署器在安装前拒绝；
- 旧 Pack 按版本保留，保证回滚和已加载 worker 可继续读取。

## 14. 已知边界

- **NGINX 已解析的 Header**：不保留原始大小写、完整重复顺序与原始空白，Protocol 检测仅基于 NGINX 可见字段，是尽力检测而非 NGINX 解析器的替代；
- **NGINX 已拒绝的请求**：不承诺二次检测；
- **Body 上限**：超过 `stream_limit` 后不再完整检测，只能依赖显式指标与边界说明；
- **窗口上下文**：完整 JSON/表单上下文可能跨窗口，需 overlap 或 `buffer`；
- **压缩流**：跨窗口压缩数据不能保证完整解压，当前不按 `Content-Encoding` 做完整流式解压；
- **流式立即转发**：`stream_forward=on` 时不能承诺 upstream zero-leak；
- **单节点共享内存**：CC/封禁只在当前容器内有效，不跨节点同步。
