# 09 当前状态与契约

本文是 0waf v0.1 当前状态、固定契约、实现差距、已知边界与风险登记的单一来源。验证命令与发布门禁见 [07-delivery-and-verification.md](07-delivery-and-verification.md)，具体运维操作见 [deploy/README.md](../deploy/README.md)。

## 1. 版本与固定约束

| 项目 | 当前契约 |
| --- | --- |
| 版本 | `v0.2.1` |
| 平台 | 支持 `linux/amd64` 与 `linux/arm64` |
| 发布镜像 | `docker.io/0waf/0waf:v0.2.1`（不使用 Docker Official Images） |
| 部署形态 | Docker Compose host 网络单容器；无端口映射；客户端源 IP 原样保留 |
| 数据面 | 固定版本 `0waf/libwaf` 基础镜像（NGINX 1.30.9 + `ngx_http_waf_module.so`，无 `libwaf.so`） |
| 工具镜像 | `0waf/libwaf-tools` 提供 `waf-eval` 与 `waf-pack-check`；运行镜像只内嵌 `waf-eval` |
| 控制面 | Go 1.26.12 单二进制 `wafd`（control/deployer/logd/validate/pack/离线运维命令） |
| Web 控制台 | React 19 + Vite + TypeScript，构建到 `/usr/share/waf/web`，由 `wafd control --ui-dir` 托管 |
| 控制存储 | SQLite WAL；事件库独立；不运行在网络文件系统 |
| 默认站点策略 | `mode=observe`、`fail_mode=open`、common/vuln 开启、HTTP 限制关闭 |
| 默认 Body | `stream`，window 64 KiB、overlap 4 KiB、stream_limit 16 MiB、`stream_forward=off`；客户端 `client_max_body_size` 默认跟随 `stream_limit`，可独立设为 `0`（不限制）或 1 B–1 GiB |
| 规则来源 | 0waf 不内置漏洞规则；官方托管规则服务为唯一维护/发布/订阅渠道 |
| 规则许可 | 所有规则 Apache-2.0；101 条基准规则及更新永久免费；新规则默认 30 天（可配置）窗口转免费 |
| 规则签名 | Ed25519，`key_id` 可扩展，`sequence` 防回滚；官方发布公钥 `key_id=v1`（hex `efef9068ccd6decabffd3512201951d6f8e77a7821de4cea690c0d3a4c4fe07c`）；公开源码构建无默认公钥（注入前 fail-closed）；失败/订阅失效保留旧规则；本地保留最近 5 版手动回滚 |
| GeoIP | 内嵌 DB-IP Lite `dbip-country.mmdb`（CC BY 4.0，归属 “IP Geolocation by DB-IP (https://db-ip.com)”），默认 `/etc/waf/geoip/ip-country.mmdb` |
| 公开许可 | `0waf`、`waf-bench`、`0waf-site` 为 Apache-2.0；`libwaf` 与 `waf-rule-manager` 为闭源专有组件 |

## 2. 当前实现状态

本节区分“当前公开仓库快照已可直接验证的能力”与“v0.2.1 发布契约中仍需完成集成/后续交付的项”，避免把规划写成现状。

### 2.1 当前快照已具备

- **控制面**：监听器、完整站点配置、不可变版本/整站回滚、上游池、可配置上游请求头、独立 `client_max_body_size`（`0` 表示不限制）、HTTP/HTTPS 回源、PEM 证书导入/加密存储/轮换/重新物化/外部 API Key 更新（相同证书幂等返回 200）、全局默认策略、全局自定义规则与 `waf-eval` 校验、全局/站点拦截页面、手动/自动封禁、审计日志、事件查询/导出/统计、误报反馈去 Host 预览与固定官方提交、真实请求流量采样（回环 `waf_requests_total` → `control.db` 分钟桶）、事件库与归档保留天数控制台配置、`JSONL.zst` 归档分页列表/下载、系统状态与漂移检查。
- **认证**：单管理员 Argon2id、服务端会话、Cookie、CSRF、登录限速/锁定、有界 KDF 并发与原子失败预算预占、离线会话维护命令；容器入口启用认证并生成 root-only 初始密码文件（首次登录后删除）。
- **数据面**：固定版本 NGINX + 检测模块、Pack v2 编译与加载、通用检测、漏洞规则（外部导入）、自定义规则、白名单、例外、GeoIP、HTTP 限制、CC、封禁、拦截页面、Body `header_only`/`stream`/`buffer`、事件与 Prometheus 指标。
- **运行期内存**：`0waf/libwaf v0.1.6` 起，启动期规则编译隔离执行，worker 临时缓冲使用有界池并在空闲时归还页面，字段缓存和 Body 窗口分配受固定上限约束；检测语义与指标保持不变。
- **规则基础**：空规则目录启动（无内置漏洞规则）、`runtime_rule_catalog` 单例、`GET/PUT/POST /api/v1/rule-catalog` 显式导入最小全量规则包或签名 feed 规则包，并触发 Pack 重组与失败回滚。
- **规则更新**：已实现签名在线 feed 客户端（Ed25519 验签、`key_id`、`sequence` 防回滚、免费/订阅快照合并与离线规则保留）、首次空规则自动检查、默认 24h（可设 `off`）定时检查、手动检查、token 一次性引导与主密钥派生密钥 AES-256-GCM 加密存储、最近 5 版历史与手动回滚 API；离线 `/api/v1/rule-catalog` 导入接受最小全量规则包或签名 feed 规则包（签名包校验 Ed25519、`key_id`、`sequence` 防回滚，并在回滚时重新验签），接入同一校验/生效/审计与历史链路。`compose.yaml` 已透传全部 7 个 `WAF_RULE_FEED_*` 变量（默认空值）。
- **GeoIP**：镜像构建阶段下载 DB-IP Lite `dbip-country.mmdb`、按固定 SHA-256 校验、安装到默认路径并附带归属声明；`WAF_GEOIP_DB` 支持覆盖路径或 `off`。
- **日志外发（Syslog）**：`wafd logd` 汇聚 WAF 安全事件、审计日志（提交后回调）与运维日志（`wafd` 进程 `slog`、入口脚本、NGINX 错误日志），经 UDP/TCP/TLS 以 RFC 5424 + JSON envelope 外发；三类来源独立开关（启用后默认仅 WAF 安全事件开启）；TLS 默认校验并支持自定义 CA/mTLS，显式 `insecure_skip_verify` 默认关闭且开启时 UI/日志告警；Web `/syslog` 页面与 `/api/v1/syslog` 提供配置、状态/计数、测试发送、保存实时应用与恢复基线（UI 覆盖持久化于 `control.db`）。
- **观测与运维**：`logd` 事件校验/脱敏/SQLite/`JSONL.zst` 归档/保留与 syslog 汇聚外发；事件库/归档保留天数由控制台覆盖并热应用到 `logd`；控制面采样回环 `/__waf/metrics` 的真实请求计数并按 UTC 分钟桶持久化（约 32 天，缺口以 `samples=0` 标记）；`/__waf/status` 与 `/__waf/metrics` 仅回环；备份恢复脚本、运维演练脚本、公开边界检查脚本。
- **Web 控制台**：总览（真实请求与拦截趋势、攻击事件趋势/类型/阶段/规则、站点防护态势、证书/封禁/规则/日志外发资源与待处理风险）、站点、监听器、防护策略、拦截页面、证书（含接口导入说明与外部 API Key 面板）、攻击日志（事件列表、归档文件分页/下载、保留设置、去 Host 误报反馈预览与确认提交）、封禁管理、审计、系统状态、登录页、规则更新页（`/rule-feed`）与日志外发页（`/syslog`：连接/TLS/来源/高级参数、状态与各来源计数、测试发送、保存实时应用与恢复配置文件默认）；生产构建只连真实 API。
- **镜像契约与 digest 锁定**：`libwaf.lock.json` 固定 `0waf/libwaf` 与 `0waf/libwaf-tools` 的 `v0.1.6` 多架构 OCI index digest（`linux/amd64`、`linux/arm64`）与各平台 `contract.json` 哈希；`docker/Dockerfile` 默认使用锁定 digest，`scripts/check-libwaf-lock.py` 在 CI 校验；发布构建通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY` 注入官方公钥。

### 2.2 v0.2.1 发布契约中仍需完成集成/后续交付

- **官方规则服务支付与账号能力**：管理员登录、订阅用户中心与签名规则包下载已实现；订阅者账号密码登录、token 自助管理与真实支付（Stripe/支付宝/微信等）为后续项；v0.1 订阅由服务方管理员手工开通、延期与禁用。
- **闭源组件许可文本**：镜像随附的专有 EULA、第三方声明与官网许可摘要仍需法务复核定稿。
- **验收与工具脚本迁移状态**：`scripts/acceptance.py`、`scripts/check-dependencies.sh`、Phase 0 包装与 `scripts/fuzz-smoke.sh` 已按公开仓库当前验证迁移（不再依赖 C 构建、SBOM、性能、语料或规则服务）；`check-dependencies.sh` 默认要求 `govulncheck`，CI/发布安装固定版本 `golang.org/x/vuln/cmd/govulncheck@v1.11.0` 并执行 `--require-govulncheck`；真实 `waf-eval`/`waf-pack-check` 通过 `LIBWAF_TOOLS_DIR` 或本地固定 `0waf/libwaf-tools:v0.1.6` 镜像提供，本地缺失显式 `SKIP`，要求真实工具的发布/验收环境缺失失败。
- **托管 CI**：仓库已附带 `.github/workflows/ci.yml`，运行 Go/Python/边界/依赖扫描/Web 验证；`docker/Dockerfile` 的公开基础镜像固定到核验的 OCI index digest，GitHub Actions 固定到完整 commit SHA；跨仓库 `libwaf` contract 一致性通过 `scripts/check-libwaf-contract.py` 在具备固定镜像时运行；发布镜像构建、digest 锁文件与容器 E2E 仍需发布凭据与环境。
- **compose 默认镜像**：`compose.yaml` 当前引用本地 `0waf:latest`；使用发布镜像时应通过 Compose 覆盖文件指定 `0waf/0waf:v0.2.1`，本地开发可先构建 `0waf:latest`。

## 3. 固定运行契约

### 3.1 进程与权限

| 进程 | 用户 | 职责 |
| --- | --- | --- |
| `wafd control` | `waf` | API、Web 控制台、规则更新客户端、编译与生效协调、只读事件查询、syslog 配置管理与审计/运维日志投递 |
| `wafd deployer` | `root`（主组 `waf`） | `nginx -t`、原子安装、reload、状态回读 |
| `wafd logd` | `waf` | 事件接收、校验、脱敏、SQLite、归档；审计/运维日志汇聚与 syslog 外发 |
| NGINX master | `root` | 绑定端口、加载证书与模块 |
| NGINX worker | `www-data`（仅附加组 `waf-events`） | 请求处理与临时代理文件；不属于控制面组 `waf` |

容器入口启动顺序：`logd -> nginx -> deployer -> control`。任一子进程异常退出会使容器非零退出；`SIGTERM` 触发优雅关闭。

### 3.2 路径、卷与权限

| 卷 | 容器路径 | 内容 |
| --- | --- | --- |
| `waf-etc` | `/etc/waf` | 生成的 `waf.yaml`、NGINX 配置/历史、Pack、证书、GeoIP、`cert-master.key` |
| `waf-lib` | `/var/lib/waf` | `control.db`、`events.db`、`artifacts/`、管理员哈希/初始密码、备份 |
| `waf-log` | `/var/log/waf` | 事件归档 |

权限基线：

- `/etc/waf`：`root:waf 0750`；`waf.yaml` `root:waf 0440`；配置/Pack `0640`；证书私钥 `0600`；
- `/var/lib/waf`、`/var/log/waf`：`waf:waf 0750`；`control.db`、`events.db`（含 WAL/SHM）与 `ban-state.bin` 为 `0600 waf:waf`；`admin-password.phc` 与首次登录前的 `initial-admin-password` 为 `root:root 0600`；
- `/run/waf`：`root:waf 0750`；`deployer.sock` `root:waf 0660`；`deployer.secret` 与 `nginx-master.pid` `root:waf 0640`；
- `/run/waf-events`：`waf:waf-events 2750`；`events.sock` `waf:waf-events 0660`；
- `/run/waf-log`：`waf:waf 0750`；`forward.sock` `waf:waf 0660`（仅 root/`waf` 可写审计/运维日志），`control.sock` `waf:waf 0600`（校验 `SO_PEERCRED`）；
- `/run/waf-ban`：`root:waf 0750`；`ban.sock` `root:waf 0660`（NGINX master 绑定，worker 0 继承 fd）；
- `/run/waf-nginx`：`root:www-data 0710`；临时子目录 `www-data:www-data 0700`；
- 拦截页面位于 `/var/lib/waf/artifacts/pages/sha256-<hash>.html`，完整备份必须包含 artifacts。

### 3.3 网络与端口

- 控制面：容器默认 `127.0.0.1:8443`（`WAF_CONTROL_LISTEN` 或 `WAF_CONTROL_PORT`）；非回环监听必须启用认证、Secure Cookie 与 `control.trusted_proxies`，远程明文请求被拒绝；受信任网络中的明文 HTTP 例外需显式开启 `WAF_CONTROL_ALLOW_INSECURE=true`（默认关闭，不会关闭认证）；
- 诊断：仅回环 `127.0.0.1:18080`（`WAF_STATUS_PORT`），提供 `/__waf/status` 与 `/__waf/metrics`；
- 业务监听器：控制台按需创建并绑定宿主机端口；
- Prometheus 必须同机抓取或通过受保护的本地代理。

### 3.4 默认策略与限制

- 站点模式默认 `observe`；故障策略默认 `open`；
- `waf.common.enabled=true`、`block_level=medium`；`waf.vuln.enabled=true`；
- `allowlist`、`http`、`geo`、`cc`、`exceptions` 默认关闭；
- Body 默认 `stream`、64 KiB 窗口、4 KiB 重叠、16 MiB 上限、`stream_forward=false`；
- `http` 启用时默认方法 `GET`/`HEAD`/`POST`，URL 8192 字节、Header 100 个/65536 字节、Body/上传 16 MiB；空 Content-Type 列表表示不限制；
- `allowlist` 绕过位：`geo=1`、`cc=2`、`http=4`、`waf_common=8`、`waf_vuln=16`、`ban=32`；
- `bypass_ban` 仅跳过自动封禁判定与计数，不豁免手动封禁；
- 规则目录最多 4096 条；全局自定义规则最多 512 条；单站点最多 64 个监听器、4096 台上游；
- 拦截页面单页 ≤32 KiB、文档合计 ≤96 KiB、规范化文档 ≤256 KiB、唯一文件 ≤256/8 MiB；
- 自动封禁默认关闭：阈值 10、窗口 120 秒、分档 300/3600/14400 秒、作用域 `site`；最多 4096 条手动规则。

### 3.5 事件与指标

- 事件 schema v1，最大 32 KiB；每事件最多 64 条命中；`matched_text` ≤256 字节；
- 事件与审计列表返回当前筛选条件下的 `total` 总量；事件查询默认 50、最大 200；导出默认 1000、最大 10000；
- 白名单放行事件不进入攻击日志、导出、归档与事件统计；`logd` 忽略并计数；
- 事件库默认保留 30 天、256 MiB、200,000 行，归档默认保留 180 天，磁盘水位 90%；事件库与归档保留天数可在控制台配置（0–3650，0 表示不按时间清理），覆盖持久化于 `control.db` 并热应用到 `logd`；写入前执行水位/配额检查并计数驱逐/丢弃；
- 审计日志默认保留 90 天并限制 200,000 行，后台清理时告警；未认证登录/无会话登出噪声按类别聚合限速，已认证管理员操作完整记录；
- `request` 证据只包含安全 Header 白名单、脱敏 Query、可选 `body_excerpt`（硬上限 2 KiB）与命中摘要；不保存完整 Body/Cookie/Authorization；
- `observe` 在事件中表示为 `action=allow` + `would_block=true`；
- 真实流量采样：`wafd control` 每 15 秒读取回环 `/__waf/metrics` 的 `waf_requests_total`，按 UTC 分钟桶累计 `requests/blocked/observed/allowed/samples` 并持久化到 `control.db`（约 32 天），通过 `GET /api/v1/traffic/stats` 提供 24h/7d/30d 聚合、上一周期与采样状态；采样失败/未覆盖时段只记录为缺口（`samples=0`），不伪造 0 请求，不影响 WAF 判定；
- `/__waf/status` 与 `/__waf/metrics` 仅回环；Prometheus 标签白名单见 [03-nginx-module.md](03-nginx-module.md)，禁止规则 ID、路径、Query、客户端 IP 等高基数标签；
- 事件/指标失败不改变请求 verdict。
- Syslog 外发：默认全局关闭；启用后来源默认 `events=true`、`audit=false`、`ops.enabled=false`；三类来源独立有界队列（默认各 2048 条/8 MiB）与公平单发送器；RFC 5424 + JSON envelope（`waf-event`/`audit-event`/`ops-log`/`syslog-test`）；TLS 默认验证证书/主机名，`insecure_skip_verify` 默认 `false` 且开启时告警；故障/队列满/超长只计数与限频告警，不影响本地事件/审计/判定，无持久化 spool/历史回补；UI 覆盖保存于 `control.db` 的 `syslog_config` 并优先于 `waf.yaml`/`WAF_SYSLOG_*` 基线。

### 3.6 规则更新与 GeoIP

- 规则源：`WAF_RULE_FEED_URL`（或 `control.rule_feed.url`）提供默认地址，二者均未设置时使用内置官方地址 `https://0waf.seclover.com/api/v1/feed/latest`，控制面 URL 覆盖优先；
- Feed：`GET /api/v1/feed/latest`；无/无效/过期 token 返回免费规则，有效订阅 token 返回全部最新已发布规则；完整快照；
- 环境变量：`compose.yaml` 默认透传 `WAF_RULE_FEED_URL`、`WAF_RULE_FEED_TOKEN`、`WAF_RULE_FEED_PUBLIC_KEY`、`WAF_RULE_FEED_PUBLIC_KEYS`、`WAF_RULE_FEED_KEY_ID`、`WAF_RULE_FEED_INTERVAL`、`WAF_RULE_FEED_ALLOW_INSECURE`（均默认空值）；`wafd control` 启动时读取，不写入 `waf.yaml`；
- 公钥与验签：公开构建不内置公钥；需配置 `WAF_RULE_FEED_PUBLIC_KEY`/`WAF_RULE_FEED_PUBLIC_KEYS` 或 `control.rule_feed`，未配置时在线验签 fail-closed；正式发布构建通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY`/`WAF_RULE_FEED_DEFAULT_KEY_ID` 构建参数注入默认公钥；
- 订阅 token：`WAF_RULE_FEED_TOKEN` 仅在无已存 token 时一次性引导；也可用 `PUT /api/v1/rule-feed` 配置/替换/清除，`DELETE /api/v1/rule-feed/token` 清除（如仍设置环境变量需同步取消，避免重启后重新引导）；token 用主密钥派生密钥以 AES-256-GCM 加密存入 SQLite，只写不回显（仅掩码），日志/事件/错误脱敏；
- 定时与手动检查：`WAF_RULE_FEED_INTERVAL` 默认 24h（带抖动），可设 `off` 或 1s–168h；手动检查 `POST /api/v1/rule-feed/check`，状态 `GET /api/v1/rule-feed`；允许不安全 HTTP 的 `WAF_RULE_FEED_ALLOW_INSECURE` 仅对回环测试地址生效；
- 签名与回滚：Ed25519、`key_id`、`ruleset_version`、单调 `sequence`；失败保留旧规则；保留最近 5 版历史并通过 `POST /api/v1/rule-feed/rollback` 手动回滚；在线自动更新不降级，回滚不降低已接受 `sequence` 水印；
- 兼容性：规则 ID 不复用；移除仍被引用的 ID 拒绝应用；订阅失效不删除已安装规则；
- 许可：所有规则 Apache-2.0；101 条基准规则及其更新永久免费；新规则默认 30 天（可配置）窗口后免费；
- GeoIP：默认内嵌 `/etc/waf/geoip/ip-country.mmdb`（DB-IP Lite，CC BY 4.0）；`WAF_GEOIP_DB` 支持覆盖/关闭；自定义库需提供 `country.iso_code`；不以 `.mmdb` 形式提交到 Git。

## 4. 关键契约索引

- **配置与部署**：[deploy/waf.yaml.example](../deploy/waf.yaml.example)、[deploy/README.md](../deploy/README.md)、[06-deployment-and-operations.md](06-deployment-and-operations.md)；
- **NGINX 指令与诊断**：[03-nginx-module.md](03-nginx-module.md)、[deploy/prometheus/scrape.example.yml](../deploy/prometheus/scrape.example.yml)、[deploy/prometheus/waf-alerts.yml](../deploy/prometheus/waf-alerts.yml)；
- **控制面 API 与认证**：[04-go-control-plane.md](04-go-control-plane.md)；
- **检测、规则与 Pack v2**：[05-detection-and-rules.md](05-detection-and-rules.md)；
- **GeoIP 数据来源与归属**：[docker/geoip/README.md](../docker/geoip/README.md)；
- **验证与边界检查**：[07-delivery-and-verification.md](07-delivery-and-verification.md)、[tests/README.md](../tests/README.md)、[scripts/check-public-boundary.sh](../scripts/check-public-boundary.sh)；
- **公开许可与安全**：[LICENSE](../LICENSE)、[SECURITY.md](../SECURITY.md)、[TRADEMARK.md](../TRADEMARK.md)、[CONTRIBUTING.md](../CONTRIBUTING.md)。

## 5. 已知边界

### 5.1 产品与架构边界

- 仅单节点 appliance，无 HA、多节点、远程 Agent、mTLS、跨节点 CC 或封禁同步；
- 单管理员，无 RBAC、多租户、审批流；
- 无响应侧 WAF、验证码、JS Challenge、Bot 评分、API 资产发现或自动参数建模；
- 无 ACME 自动证书；仅 PEM 导入/轮换/重新物化与离线主密钥轮换；
- 审计为 append-only，无自动清理/归档；
- 事件不提供离线归档回放或跨节点聚合；
- 不支持规则服务自托管镜像；官方规则服务已提供管理员登录、订阅用户中心与签名规则包下载；订阅者账号密码登录、自助 token 管理与真实支付为后续项。

### 5.2 数据面语义边界

- Body 超过 `stream_limit` 后停止检测；`overflow` 当前不改变 verdict；
- 窗口模式不能保证完整跨窗口 JSON/表单上下文；压缩流跨窗口不保证完整解压；
- `stream_forward=on` 时命中前可能已向上游发送请求 Body 前缀；
- 检测基于 NGINX 解析后的字段，原始 Header 大小写/顺序/空白不可恢复；NGINX 已拒绝的请求不承诺二次检测；
- CC/封禁/指标共享内存按容量限制：CC 不足按 `fail_mode` 处理，自动封禁表满 fail-open；
- 自动封禁运行态约每 1 秒持久化一次，非正常崩溃可能丢失最近约 1 秒自动触发；
- 事件是观测数据：socket/队列/磁盘压力可导致丢弃并计数，不改变请求判定。

### 5.3 规则、GeoIP 与运维边界

- 未配置规则源且未离线导入时，实例在空规则下运行；通用检测与站点策略仍工作，但漏洞规则为空；
- 在线规则更新依赖官方托管服务；订阅过期不删除规则，但无法获取窗口期内新规则；
- 在线 feed 规则包必须由规则服务签名；0waf 使用配置或构建注入的公钥与 `key_id` 选择逻辑，不提供私钥；公开构建无默认公钥，未配置时验签 fail-closed；
- 离线导入通过 `/api/v1/rule-catalog` 接受无签名最小全量规则包或签名 feed 规则包；签名包使用配置公钥校验 Ed25519、`key_id` 与 `sequence` 防回滚，未配置公钥时 fail-closed；
- GeoIP 数据库来自 DB-IP Lite，更新镜像或替换数据库时需保留归属声明；
- 升级已有 `/etc/waf` 卷时，旧卷可能遮蔽新镜像内嵌的 GeoIP 文件；需要显式复制、挂载或关闭；
- 自定义拦截页面位于 artifacts 目录；只备份 `/etc/waf` 而遗漏 artifacts 会导致恢复后 `nginx -t` 失败；
- 证书主密钥与普通备份分离保存；主密钥丢失无法解密已存私钥；
- v0.1 尚未经过长期生产运行验证；性能与对比数据由 `waf-bench` 单独记录，不构成在线 SLO。

## 6. 风险登记

| ID | 风险 | 影响 | 缓解措施 |
| --- | --- | --- | --- |
| R-01 | 检测语义回归或漏报/误报 | 防护效果下降 | 固定版本镜像契约；规则包校验；公开 fixture；发布门禁覆盖关键路径 |
| R-02 | 规则服务或网络不可用 | 无法获取新规则 | 无规则也正常启动；失败保留旧规则；支持 `/api/v1/rule-catalog` 离线导入最小规则包；订阅失效不删规则 |
| R-03 | 规则包供应链攻击或回滚 | 恶意规则/降级 | Ed25519 签名、`key_id`、SHA-256/ruleset hash、`sequence` 防回滚；不允许跳过校验 |
| R-04 | 移除被引用规则 ID | 站点策略失效 | 拒绝应用并提示站点；规则 ID 不复用；下架使用 `deprecated`；5 版回滚 |
| R-05 | `stream_forward=on` 前缀泄露 | 上游提前看到攻击前缀 | 默认关闭；事件记录已转发字节；文档明确边界 |
| R-06 | Body 窗口/超限或压缩流漏检 | 检测不完整 | overlap/上限校验；`waf_body_overflow_total`；需要完整上下文时用 `buffer` |
| R-07 | NGINX Header 规范化导致 Protocol 检测降级 | 原始畸形请求不可见 | 依赖 NGINX 自身解析；文档显式声明边界，不替代 NGINX |
| R-08 | 配置/Pack/证书版本错位 | 运行态不可解释 | 内容寻址、部署器原子安装、observed-state 回读、失败自动回滚、漂移检查 |
| R-09 | 单节点/磁盘满/进程故障 | 无 HA；观测可能丢失 | 有界队列、drop 指标、磁盘水位、备份恢复、运维演练；事件不影响 verdict |
| R-10 | 证书私钥/主密钥/订阅 token 泄露 | 安全事件 | 加密存储、权限控制、只写不回显、日志脱敏、主密钥单独备份；审计不记密文内容 |
| R-11 | 自动封禁表满或崩溃窗口丢失状态 | 自动封禁短暂失效 | 自动表满 fail-open 并计数；周期持久化与刷盘；手动规则仍生效 |
| R-12 | 拦截页面缺失/损坏或 artifacts 未备份 | reload/恢复失败 | 页面内容寻址与 `nginx -t` 校验；完整备份包含 artifacts；失败回滚 |
| R-13 | GeoIP 许可/数据更新不合规 | 再分发风险 | DB-IP Lite CC BY 4.0 + 固定归属；构建阶段 SHA-256 校验；保留 notice |
| R-14 | 公开仓库误带私有信息或规则 | 公开边界违规 | `scripts/check-public-boundary.sh`；人工评审；仓库不保存规则/.mmdb/密钥/构建产物 |
| R-15 | 规则服务支付/账号能力或 EULA 未定稿 | 发布合规与体验风险 | 文档明确规划/待定；发布前由法务与产品确认；不虚构功能或条款 |
| R-16 | Syslog 外发故障、目标错误或 TLS 跳过校验滥用 | 安全日志延迟/丢失或传输被中间人攻击 | 分来源有界队列与丢弃计数；故障不影响本地事件/审计/判定；UI 显式配置与状态；TLS 默认校验且跳过需显式开启并告警；本地 socket 权限隔离 |

## 7. 发布前核对清单

- [ ] `bash scripts/check-public-boundary.sh` 退出 0；
- [ ] `go test -count=1 ./...`、`go vet ./...`、`CGO_ENABLED=0 go build ./...` 通过；
- [ ] `web/` 的测试、类型检查与构建通过；
- [ ] 备份恢复与运维演练通过，非跳过项均有结果；
- [ ] 使用固定 digest 基础镜像构建 `0waf/0waf`，并验证镜像内无 `libwaf.so`、无检测核心源码、包含 GeoIP 归属与 `waf-eval`；
- [ ] 容器 E2E 覆盖启动、登录、站点生效、回滚、事件、GeoIP、封禁、拦截页面；
- [ ] 容器 E2E 覆盖 syslog TLS 校验/跳过、WAF/审计/运维日志外发、来源默认开关、UI/API 覆盖与恢复、外发故障隔离；
- [ ] 规则更新链路（feed/离线/验签/防回滚/失败保留/引用冲突/5 版回滚）完成集成验收；
- [ ] EULA、第三方声明、`TRADEMARK.md` 与规则服务条款完成法务复核；
- [ ] 发布说明记录运行命令、版本、镜像 tag/digest 与已知限制。
