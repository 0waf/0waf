# 0waf

0waf 是面向单机部署的应用层 Web 应用防火墙（WAF）设备。它把 NGINX 数据面、检测模块、Go 控制面、React 控制台、事件服务与本地部署器打包为一个 Docker 容器，在保留真实客户端源 IP 的同时提供可观测、可审计、可回滚的站点防护能力。

当前文档对应 **v0.1.7**，初始仅支持 `linux/amd64`。发布镜像为 `docker.io/0waf/0waf:v0.1.7`，不使用 Docker Official Images；生产部署应固定版本 tag 或 digest，不要依赖可变的 `latest`。

`v0.1.7` 基于 `0waf/libwaf v0.1.3`（Vectorscan 5.4.13），在 v0.1.6 基础上修复 `ser.hessian` 仅对 body 起点的真实 Hessian 协议帧检测，减少流式窗口边界误报；证书管理“接口导入”示例补全当前访问地址的完整 URL，并支持选择已有证书补全 PATCH 证书 ID；Web 控制台时间展示按浏览器本地时区格式化并标注时区偏移，数据库、API 与导出时间保持 UTC；`v0.1.6` 及更早镜像不包含后续改动。

## 许可与公开边界

- 本仓库（`0waf`）的源码与文档采用 [Apache License 2.0](LICENSE)。
- 公开仓库还包括 [0waf/waf-bench](https://github.com/0waf/waf-bench)（四目标对比基准）与 [0waf/0waf-site](https://github.com/0waf/0waf-site)（静态官网），二者同样采用 Apache-2.0。
- `libwaf` 是闭源检测核心，其 NGINX 动态模块与离线工具只通过固定版本镜像分发；`waf-rule-manager` 是闭源的官方托管规则服务，只提供规则订阅与分发契约。两者都不在本仓库中发布源码、头文件或内部实现。
- 0waf 通过 `0waf/libwaf` 基础镜像获得固定版本 NGINX 与检测模块，通过 `0waf/libwaf-tools` 获得 `waf-eval` 等工具；公开仓库不包含检测核心源码，也不编译 NGINX 模块。
- 规则数据不进入本仓库或镜像。0waf **不内置漏洞规则**；规则由官方托管规则服务维护、签名并通过在线 feed 分发；离线场景可通过控制面 API 导入最小全量规则包或用户中心下载的签名 feed 规则包。

## 核心能力

- **站点接入**：通过控制台管理监听器、精确域名站点、单一上游池、回源 `Host`、可配置上游请求头、HTTP/HTTPS 回源、站点证书与多站点配置；保存即编译、校验、重载并确认生效。
- **请求检测**：通用漏洞检测、漏洞防护规则、自定义规则、白名单、例外、GeoIP 国家策略、HTTP 限制、CC 限速、请求体检查与手动/自动封禁。
- **可解释与可回滚**：每个命中保留规则、字段、置信度与解码路径；站点配置采用不可变版本，支持整站回滚；失败时自动恢复上一生效配置。
- **观察与拦截**：站点可设置为 `observe` 或 `enforce`，支持 `fail_open`/`fail_closed`、自定义静态拦截页面、按阶段区分的阻断状态码与有界脱敏请求证据。
- **规则更新**：空规则目录可正常启动；通过 `WAF_RULE_FEED_URL`、公钥与可选 token 配置签名在线 feed，支持首次/定时/手动检查、Ed25519 验签、`sequence` 防回滚、失败保留旧规则、最近 5 个已应用版本的手动回滚，以及通过 `/api/v1/rule-catalog` 离线导入最小全量规则包或签名 feed 规则包；Web 控制台提供“规则更新”页面（`/rule-feed`）。
- **订阅与许可**：基准 101 条规则及其更新永久免费；新规则按规则版本默认 30 天（可配置）订阅窗口到期后转免费；订阅失效不会删除已安装规则。所有规则采用 Apache-2.0，订阅只控制窗口期下载权限。
- **可观测性**：本地事件库、按站点/UTC 日期划分的 `JSONL.zst` 归档、攻击日志保留天数控制台配置、归档分页列表与下载、事件查询与导出、只读系统状态与漂移检查，以及回环诊断端口上的 `/__waf/status` 与 `/__waf/metrics`（Prometheus 文本）。
- **证书管理**：PEM 证书链与私钥校验、加密存储、轮换、重新物化、外部 `X-API-Key` 证书创建/更新；`PATCH` 更新要求新证书 `not_after` 晚于现有证书，重复提交相同证书幂等返回成功。
- **日志外发**：WAF 安全事件、审计日志与运维日志（`wafd` 进程、入口脚本、NGINX 错误日志）可经 UDP/TCP/TLS 按 RFC 5424 + JSON 外发到远程 Syslog；三类来源独立开关，默认仅 WAF 安全事件开启；Web 控制台“日志外发”页（`/syslog`）支持配置、状态/队列统计、测试发送、保存并实时生效与恢复配置文件默认。
- **单机运维**：Docker Compose host 网络单容器部署、持久化卷、SQLite、证书加密与主密钥管理、备份/恢复脚本。

## 快速开始

### 前置条件

- Docker Engine 与 Docker Compose v2（`docker compose version` 可用）。
- `linux/amd64` 主机。
- 控制台端口 `8443`、回环诊断端口 `18080` 可用；业务端口（如 `80`、`443`）在控制台创建监听器后按需占用。
- 容器使用 `network_mode: host`。业务监听器直接绑定宿主机端口，不需要也不支持通过 Compose 端口映射暴露。

### 启动

直接使用已发布镜像时，容器**必须**使用 host 网络模式启动，不要添加 `-p` 端口映射：

```bash
docker run -d \
  --name 0waf \
  --restart unless-stopped \
  --network host \
  -v waf-etc:/etc/waf \
  -v waf-lib:/var/lib/waf \
  -v waf-log:/var/log/waf \
  -e WAF_RULE_FEED_URL="<deployer-provided-rule-feed-url>" \
  -e WAF_RULE_FEED_PUBLIC_KEY="<deployer-provided-ed25519-public-key>" \
  0waf/0waf:v0.1.7
docker exec 0waf cat /var/lib/waf/initial-admin-password
curl -fsS http://127.0.0.1:8443/healthz
```

使用 Compose 时，通过一个覆盖文件固定已发布镜像版本并注入环境变量（`compose.yaml` 已固定 `network_mode: host`）：

```yaml
# compose.release.yaml
services:
  waf:
    image: 0waf/0waf:v0.1.7
    environment:
      WAF_RULE_FEED_URL: "${WAF_RULE_FEED_URL:-}"
      WAF_RULE_FEED_TOKEN: "${WAF_RULE_FEED_TOKEN:-}"
      WAF_RULE_FEED_PUBLIC_KEY: "${WAF_RULE_FEED_PUBLIC_KEY:-}"
      WAF_RULE_FEED_PUBLIC_KEYS: "${WAF_RULE_FEED_PUBLIC_KEYS:-}"
      WAF_RULE_FEED_KEY_ID: "${WAF_RULE_FEED_KEY_ID:-}"
      WAF_RULE_FEED_INTERVAL: "${WAF_RULE_FEED_INTERVAL:-}"
      WAF_RULE_FEED_ALLOW_INSECURE: "${WAF_RULE_FEED_ALLOW_INSECURE:-}"
```

```bash
export WAF_RULE_FEED_URL="<deployer-provided-rule-feed-url>"
export WAF_RULE_FEED_PUBLIC_KEY="<deployer-provided-ed25519-public-key>"
docker compose -f compose.yaml -f compose.release.yaml up -d
docker compose ps
curl -fsS http://127.0.0.1:8443/healthz
```

仓库的 `compose.yaml` 已默认透传上述 7 个规则 feed 变量（均为空值，不写死 token 或公钥）；`WAF_RULE_FEED_URL` 未设置时回退到内置默认地址 `https://0waf.seclover.com/api/v1/feed/latest`。`WAF_RULE_FEED_TOKEN` 是敏感值，建议通过临时环境变量或 Compose secret/本地 `.env` 注入，不要提交。未配置公钥时验签 fail-closed。

`compose.yaml` 默认引用本地镜像 `0waf:latest`。从源码构建本地镜像时：

```bash
docker build -f docker/Dockerfile -t 0waf:latest .
docker compose up -d
```

构建需要能够拉取或使用固定版本的 `0waf/libwaf` 与 `0waf/libwaf-tools` 基础镜像；本地开发可通过 `--build-arg LIBWAF_IMAGE=...` 与 `--build-arg LIBWAF_TOOLS_IMAGE=...` 覆盖。基础镜像 digest 由发布流程的 `libwaf.lock.json` 锁定，公开仓库不内置私有源码。正式发布构建通过 `--build-arg WAF_RULE_FEED_DEFAULT_PUBLIC_KEY=<hex-or-base64>`（可选 `WAF_RULE_FEED_DEFAULT_KEY_ID`，默认 `v1`）注入官方 Ed25519 公钥；不传时公开构建保持无默认公钥的 fail-closed 状态。

控制面与本机诊断入口：

- Web 控制台与 API：默认仅监听 `http://127.0.0.1:8443`（可通过 `WAF_CONTROL_PORT` 或 `WAF_CONTROL_LISTEN` 调整）。
- 健康检查：`http://127.0.0.1:8443/healthz`。
- NGINX 诊断：`http://127.0.0.1:18080/__waf/status` 与 `http://127.0.0.1:18080/__waf/metrics`，仅监听回环地址。

控制面默认不对外监听。需要远程访问时，显式设置非回环 `WAF_CONTROL_LISTEN`，同时启用认证、保持 `WAF_COOKIE_SECURE=true`，并通过 `WAF_CONTROL_TRUSTED_PROXIES` 仅信任实际终止 HTTPS 的反向代理 CIDR；远程明文 HTTP 会被拒绝。控制面反向代理应透传 `X-Forwarded-Proto: https`，且 `WAF_CONTROL_TRUSTED_PROXIES` 与 NGINX 业务流量使用的 `WAF_TRUSTED_PROXIES` 是独立配置。

如确需在受信任网络中以明文 HTTP 暴露控制台，可显式设置 `WAF_CONTROL_ALLOW_INSECURE=true`（**默认关闭**）。该开关仅放宽 `cookie_secure` 与 `trusted_proxies` 要求并关闭运行时明文拦截（426），认证仍然必须启用；请勿在不安全网络中开启。

### 首次登录

默认管理员用户名为 `admin`。首次启动时，如设置了 `WAFD_ADMIN_PASSWORD` 则使用该值，否则生成随机强密码；密码哈希保存在 `/var/lib/waf/admin-password.phc`，初始明文只写入 `/var/lib/waf/initial-admin-password`（`root:root 0600`，仅 root/运维可读），不会打印到容器日志。首次成功登录后控制面会自动删除该一次性明文文件：

```bash
docker compose exec waf cat /var/lib/waf/initial-admin-password
```

`WAF_COOKIE_SECURE` 默认 `true`，会话 Cookie 仅通过 HTTPS（或可信 HTTPS 反向代理）发送。仅在本机回环做明文 HTTP 调试时，才显式设置 `WAF_COOKIE_SECURE=false`；非回环监听搭配 `cookie_secure=false` 或关闭认证会被配置校验拒绝，除非显式开启 `WAF_CONTROL_ALLOW_INSECURE=true`（默认关闭）。证书主密钥首次启动时自动生成到 `/etc/waf/cert-master.key`（`0400 waf:waf`），请单独、加密备份。

审计日志默认保留 90 天、最多 200,000 行，后台定期清理并在清理或达到上限时输出告警日志；可通过 `WAF_AUDIT_RETENTION_DAYS` 与 `WAF_AUDIT_MAX_ROWS` 调整。事件库默认保留 30 天、归档默认保留 180 天，可在控制台“攻击日志”页的“保留设置”与“归档文件”中配置和下载；事件库同样默认限制为 256 MiB / 200,000 行，写入前检查磁盘水位与配额，超限事件从事件库丢弃/驱逐并计数，详见 [deploy/README.md](deploy/README.md)。

### 日志外发（Syslog）

- 默认关闭（`WAF_SYSLOG_ENABLED=false`）；配置目标与协议后启用。**启用后默认只发送 WAF 安全事件**，审计日志与运维日志默认关闭，可分别开启。
- 支持 `udp`、`tcp`、`tls`（TLS 1.2+）；TLS 默认校验服务端证书与主机名，支持自定义 CA 与可选 mTLS。`WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY=true`（默认 `false`）可显式跳过校验，仅允许 `transport=tls`，启用时界面与启动/应用日志明确告警。
- 外发格式为 RFC 5424 syslog，`MSG` 为统一 JSON envelope（`waf_event` / `audit_event` / `ops_log`）；事件/审计/运维分来源有界队列，队列满或目标故障只计数与限频告警，不影响 WAF 判定、本地事件/审计入库或查询。
- Web 控制台系统区“日志外发”页面（`/syslog`）提供连接/TLS/来源/高级设置、运行状态与各来源统计、测试发送、保存并应用与“恢复配置文件默认”。UI 覆盖保存于 `control.db`，在容器重启时优先于 `WAF_SYSLOG_*`/`waf.yaml` 基线；`DELETE /api/v1/syslog` 恢复基线。
- API：`GET/PUT/DELETE /api/v1/syslog`、`POST /api/v1/syslog/test`；系统状态接口新增 `syslog` 摘要。完整环境变量、Compose 示例、TLS 文件挂载与排障见 [deploy/README.md](deploy/README.md)。

### 规则源与离线导入

0waf 不内置漏洞规则。首次启动时规则目录为空，实例仍会正常启动并提示“未加载漏洞规则”，通用检测与站点配置仍然可用。

`compose.yaml` 默认透传以下规则 feed 环境变量（默认均为空值，不写死 token 或公钥）；`wafd control` 启动时读取这些变量，不写入 `waf.yaml`。`WAF_RULE_FEED_URL` 未设置时使用内置默认地址 `https://0waf.seclover.com/api/v1/feed/latest`：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `WAF_RULE_FEED_URL` | 空（内置默认 `https://0waf.seclover.com/api/v1/feed/latest`） | 默认 feed 地址；未设置时回退到内置官方地址。控制面保存的 URL 覆盖优先于此默认值。 |
| `WAF_RULE_FEED_TOKEN` | 空 | 一次性 bootstrap 订阅 token：仅在数据库尚无 token 时加密落库；不写入 `waf.yaml`、不记录日志、只写不回显（仅显示掩码）。清除方式见下。 |
| `WAF_RULE_FEED_PUBLIC_KEY` | 空 | Ed25519 验签公钥（64 位 hex、base64 或 PKIX PEM）。公开构建不带默认公钥；未配置时在线验签 fail-closed。 |
| `WAF_RULE_FEED_PUBLIC_KEYS` | 空 | 额外可信公钥列表，逗号分隔的 `key_id=public_key`，用于换钥/多公钥。 |
| `WAF_RULE_FEED_KEY_ID` | 空 | `WAF_RULE_FEED_PUBLIC_KEY` 对应的 `key_id`；为空时使用 `v1` 或构建注入默认值。 |
| `WAF_RULE_FEED_INTERVAL` | 空（wafd 默认 `24h`） | 定时检查周期；设为 `off`（也接受 `disabled`/`false`/`0`）关闭；其余为 1s–168h 的 Go duration。 |
| `WAF_RULE_FEED_ALLOW_INSECURE` | 空（默认 `false`） | 仅用于回环地址（`localhost`/`127.0.0.1`/`::1`）上的本地 HTTP 测试；非回环 HTTP 仍会被拒绝。 |

- **在线更新**：后端已实现首次空规则自动检查（配置了 URL 时）、手动检查（`POST /api/v1/rule-feed/check`）、默认 24 小时定时检查（带抖动，可设 `off`）与状态查询（`GET /api/v1/rule-feed`）。首次自动检查只有在 URL 已配置且公钥可用时才能验签成功；未配置公钥、拉取失败或返回空规则时保持当前/空规则并记录状态，不会跳过验签。
- **订阅 token**：可通过 `PUT /api/v1/rule-feed` 配置/替换/清除，或通过 `WAF_RULE_FEED_TOKEN` 在无已存 token 时一次性引导。token 使用主密钥派生密钥以 AES-256-GCM 加密存入 SQLite，只写不回显（状态只显示掩码），日志与错误信息脱敏；请求 feed 时使用 `Authorization: Bearer <token>`。清除方式：调用 `DELETE /api/v1/rule-feed/token`（或 `PUT /api/v1/rule-feed` 传 `{"token":""}`）；如同时设置了 `WAF_RULE_FEED_TOKEN`，还需取消设置，避免重启后再次引导。
- **URL 脱敏与密钥轮换**：规则 feed URL 的 userinfo 与查询串不会进入 `last_error`、审计、日志、状态展示或前端提示（统一脱敏为 `[REDACTED]`）；不要把秘密放在 URL 查询参数中。离线执行 `wafd rotate-master-key` 时会在同一事务中重加密证书私钥与已保存的规则 feed token，任何失败全部回滚。
- **公钥与 fail-closed**：公开构建不内置官方公钥；需通过 `WAF_RULE_FEED_PUBLIC_KEY`/`WAF_RULE_FEED_PUBLIC_KEYS` 或 `control.rule_feed` 配置（正式发布构建可通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY`/`WAF_RULE_FEED_DEFAULT_KEY_ID` 构建参数注入默认公钥）。未配置公钥时在线 feed 检查失败并保留旧规则，不会降级为跳过签名校验。
- **离线导入与回滚**：离线场景可通过 `PUT/POST /api/v1/rule-catalog` 导入最小全量规则包或签名 feed 规则包（签名包使用已配置公钥校验 Ed25519 签名、`key_id` 与 `sequence` 防回滚），同样走 Pack 编译、部署器校验、失败保留与审计，并记录到最近 5 个应用历史供 `POST /api/v1/rule-feed/rollback` 手动回滚。在线 feed 快照与签名离线规则包回滚时都会重新校验签名，且不会降低已接受的 `sequence` 水印；在线自动更新不会降级。
- **校验与兼容性**：在线更新时校验来源与 TLS、schema、SHA-256/`ruleset_version`、Ed25519 签名（含 `key_id`）与单调 `sequence` 防回滚，再编译并原子应用；任何失败都保留旧规则。规则 ID 不复用；下架通过 `deprecated` 标记。若新规则包移除了仍被站点策略引用的规则 ID，0waf 会拒绝应用并提示具体站点。
- **订阅失效**：已安装规则继续生效，不会自动删除；满 30 天的免费规则和 101 条基准规则仍可通过同一 feed 更新。

规则服务由官方托管，已提供管理员登录、订阅用户中心与签名规则包下载；v0.1 的订阅由管理员手工开通、延期或禁用，不接真实支付；订阅者账号密码登录、token 自助管理与真实支付属于后续项。规则源地址、token 与离线规则包不要提交到公开仓库。

`libwaf.lock.json` 已固定基础镜像与工具镜像 digest；正式发布构建通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY` 注入官方公钥（`key_id=v1`，公钥 hex `efef9068ccd6decabffd3512201951d6f8e77a7821de4cea690c0d3a4c4fe07c`）。详细状态见 [docs/09-current-state-and-contracts.md](docs/09-current-state-and-contracts.md)。

### GeoIP 覆盖

镜像内嵌 DB-IP Lite 国家数据库，默认路径为 `/etc/waf/geoip/ip-country.mmdb`，来源为 ip-location-db 的 `dbip-country.mmdb`，许可为 CC BY 4.0，必须保留归属 **IP Geolocation by DB-IP (https://db-ip.com)**。

`WAF_GEOIP_DB` 控制运行时行为：

- 未设置或为空：使用镜像内嵌数据库。
- 设为绝对路径：使用该路径的 `.mmdb`（通常通过只读挂载提供自己的数据库）。
- 设为 `off`、`false`、`disabled` 或 `none`：关闭 GeoIP。

自定义数据库需要提供 `country.iso_code` 字段，可使用兼容的 Country 或 City MMDB。挂载示例：

```yaml
# 追加到 Compose 覆盖文件
services:
  waf:
    volumes:
      - ./geoip/ip-country.mmdb:/etc/waf/geoip/override.mmdb:ro
    environment:
      WAF_GEOIP_DB: /etc/waf/geoip/override.mmdb
```

`.mmdb` 文件不提交到 Git；升级已有 `/etc/waf` 卷时，镜像内新增的默认数据库可能被旧卷遮蔽，需要复制数据库、显式挂载或关闭 GeoIP。详见 [docker/geoip/README.md](docker/geoip/README.md)。

## 文档索引

- [docs/README.md](docs/README.md)：公开文档总索引与阅读顺序。
- [docs/01-product-scope.md](docs/01-product-scope.md)：产品范围、用户流程、防护能力与运行语义。
- [docs/02-system-architecture.md](docs/02-system-architecture.md)：系统架构、镜像交付、请求与生效链路、故障隔离。
- [docs/03-nginx-module.md](docs/03-nginx-module.md)：NGINX 模块公开配置契约、Body 策略、阻断响应、事件与指标。
- [docs/04-go-control-plane.md](docs/04-go-control-plane.md)：Go 控制面、领域模型、HTTP API、认证审计与规则更新契约。
- [docs/05-detection-and-rules.md](docs/05-detection-and-rules.md)：检测语义、规则目录、签名规则更新与 Pack v2 公开契约。
- [docs/06-deployment-and-operations.md](docs/06-deployment-and-operations.md)：部署架构与运维约束摘要。
- [docs/07-delivery-and-verification.md](docs/07-delivery-and-verification.md)：交付验证、测试矩阵与发布门禁。
- [docs/08-decisions-and-open-questions.md](docs/08-decisions-and-open-questions.md)：架构决策与待定事项。
- [docs/09-current-state-and-contracts.md](docs/09-current-state-and-contracts.md)：当前状态、固定契约、已知边界与风险登记。
- [deploy/README.md](deploy/README.md)：部署与运维手册（环境变量、卷、备份恢复、升级、规则源、GeoIP、证书、指标与排障）。
- [web/README.md](web/README.md)：Web 控制台开发、构建与测试。
- [tests/README.md](tests/README.md)：测试分层、E2E 与工具获取说明。
- [CONTRIBUTING.md](CONTRIBUTING.md)：贡献流程、开发命令与公开边界提醒。
- [SECURITY.md](SECURITY.md)：漏洞报告渠道、支持范围与披露原则。
- [TRADEMARK.md](TRADEMARK.md)：0waf 名称与标识使用原则。

## 许可证与安全报告

- 本仓库代码与文档采用 [Apache License 2.0](LICENSE)。闭源组件与官方托管服务适用其随发布物或服务提供的专有许可/EULA；第三方组件、GeoIP 数据和对比产品遵循各自许可与归属。
- 安全问题请优先通过 [GitHub 私密漏洞报告](https://github.com/0waf/0waf/security/advisories/new) 提交；一般缺陷与文档问题请使用 [公开 Issue](https://github.com/0waf/0waf/issues)。不要在公开 Issue 中披露可直接利用的细节、token、私钥或真实用户数据。
