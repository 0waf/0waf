# 08 架构决策与待定事项

本文记录 0waf v0.1 已采用的关键架构与产品决策，以及仍待明确的事项。方案对比见 [02-system-architecture.md](02-system-architecture.md)，当前状态与已知边界见 [09-current-state-and-contracts.md](09-current-state-and-contracts.md)。

## 1. 已确认决策

| ID | 决策 | 理由与影响 |
| --- | --- | --- |
| D-001 | WAF 检测在 NGINX 进程内完成，不采用独立 WAF HTTP 服务或 `auth_request` 旁路 | 避免多一跳、Body 二次转发与同步故障域；保留 NGINX 的 TLS/HTTP/上游能力 |
| D-002 | 检测核心 `libwaf` 闭源，通过固定版本 `0waf/libwaf` 与 `0waf/libwaf-tools` 镜像交付；公开仓库不包含源码、头文件或构建阶段 | 保护检测实现；公开仓库可直接构建与测试，不依赖闭源源码 |
| D-003 | Go 控制面与数据面解耦；请求路径不访问控制面、数据库或规则服务 | 控制面、事件或规则更新故障不阻断流量 |
| D-004 | 唯一部署形态为 Docker Compose host 网络单容器；支持 `linux/amd64` 与 `linux/arm64` | 保留真实客户端 IP，监听器可即时绑定/迁移；避免多节点与远程 Agent 复杂度 |
| D-005 | 控制面采用单管理员 + Web 控制台 + Argon2id 会话/CSRF + 不可变审计 | 满足单机 appliance 管理需求；多管理员/RBAC 留待后续 |
| D-006 | 控制面与事件分别使用本地 SQLite WAL；配置、Pack 与证书使用本地文件 | 避免外部数据库运维依赖；单写者与本机容错边界清晰 |
| D-007 | 监听器/站点/证书/拦截页面保存即编译、校验、reload 并回读 `/__waf/status`；站点保留不可变版本与整站回滚 | 不引入单独发布阶段；只有观测一致才提交，失败自动回滚 |
| D-008 | 本地部署器独占特权操作：`nginx -t`、原子安装、reload 与状态回读；控制面只通过本地 Unix socket 调用 | 隔离 root 权限；不开放 TCP、不引入远程 Agent/mTLS |
| D-009 | 0waf 不内置漏洞规则；官方托管的闭源规则服务是唯一维护、发布与订阅渠道；不自托管规则服务镜像 | 规则可独立更新与签名；公开仓库和镜像不承载规则数据 |
| D-010 | 101 条基准规则及其更新永久免费；新规则按规则版本默认 30 天（可配置）订阅窗口到期转免费；所有规则 Apache-2.0 | 订阅只控制窗口期下载，不改变版权许可；规则窗口与版本绑定 |
| D-011 | 规则 feed 使用单地址、完整快照、Ed25519 签名、`key_id` 与单调 `sequence` 防回滚；支持离线导入最小规则包或签名 feed 规则包，并支持最近 5 版手动回滚 | 在线更新可验证、可回退、可离线；签名离线包同样验签与防回滚；失败保留旧规则；规则 ID 不复用 |
| D-012 | 规则源地址默认使用内置官方公开地址 `https://0waf.seclover.com/api/v1/feed/latest`，可通过 `WAF_RULE_FEED_URL` 或控制面/控制台配置覆盖；订阅 token 加密落库、只写不回显、日志脱敏 | 默认开箱可用且允许部署者掌控网络与订阅凭据；token 不落明文 |
| D-013 | 订阅失效不删除已安装规则；免费规则与基准规则继续更新；v0.1 订阅由管理员手工开通/延期/禁用，不接真实支付 | 避免断网/过期导致防护骤降；支付流程与规则服务管理页面留待后续 |
| D-014 | GeoIP 使用 DB-IP Lite `dbip-country.mmdb`（ip-location-db，CC BY 4.0），保留 “IP Geolocation by DB-IP”，默认路径 `/etc/waf/geoip/ip-country.mmdb` | 许可清晰、可再分发；支持 `WAF_GEOIP_DB` 覆盖或关闭；`.mmdb` 不提交到 Git |
| D-015 | 默认 Body 模式为 `stream`，默认窗口 64 KiB、重叠 4 KiB、`stream_limit` 16 MiB、`stream_forward=off` | 支持大 Body 且避免完整 Body 常驻内存；默认降低命中前前缀泄露风险 |
| D-016 | `overflow` 当前不改变 verdict，只作为指标标签；超限停止检测并暴露 `waf_body_overflow_total` | 不伪装完整检测；强制显式边界，避免静默截断 |
| D-017 | Pack v2 使用确定性二进制布局、Vectorscan 单一正则引擎与内容哈希；不支持的规则在保存/加载时拒绝 | 可复现、无正则引擎回退差异；失败早于请求路径 |
| D-018 | 封禁配置/手动规则通过本地管理 socket 热更新共享内存，不触发 NGINX reload；自动策略单例、默认关闭 | 降低拦截配置生效开销；手动封禁优先于白名单；自动表满 fail-open |
| D-019 | 公开仓库（`0waf`、`waf-bench`、`0waf-site`）统一 Apache-2.0；闭源组件与官方服务使用专有许可/EULA | 开源边界清晰；闭源组件不能被描述为开源，许可文本随发布物提供 |
| D-020 | 发布版本从 `v0.1.0` 开始；镜像发布到 `0waf/0waf` 等公开仓库命名空间，不申请 Docker Official Images；基础/工具镜像通过 `libwaf.lock.json` 固定版本与 digest | 固定版本、可校验、避免依赖私有 Release 或凭据 |
| D-021 | 不做自动 SBOM；保留固定依赖、锁文件、第三方声明与依赖检查 | 降低发布复杂度；依赖与许可信息仍可审计 |
| D-022 | 官网 `0waf-site` 为纯静态站点，v0.1 不做博客、更新日志与访问统计；指标页只展示 `waf-bench` 完整四目标正式报告 | 明确官网范围与数据口径；不使用占位数字或未审核数据 |

## 2. 待定事项

以下事项不阻塞公开仓库文档与本地开发，但需在正式发布或后续版本前确定：

1. 官方规则服务的正式域名、托管环境、配额、监控与备份策略；
2. 官网的正式域名、静态托管/CDN、HTTPS 与发布流程；
3. 闭源组件镜像与官方规则服务的专有 EULA、第三方声明与法务定稿；
4. 订阅定价、试用、续费、退款与真实支付渠道（Stripe、支付宝、微信等）；v0.1 仅手工管理订阅；
5. 官方规则服务的订阅者账号密码登录、token 自助管理与真实支付；管理员登录、订阅用户中心与签名规则包下载已实现；
6. `TRADEMARK.md` 的最终法务复核与品牌视觉规范；
7. `waf-bench` 正式运行、报告审核与导入官网的负责人和周期；
8. 首个公开镜像 tag 与 digest 的发布确认（不编造未发布 digest），以及 `libwaf.lock.json` 的正式落盘；
9. 规则服务自托管需求评估（当前明确不支持，仅官方托管）。

## 3. 相关文档

- [02-system-architecture.md](02-system-architecture.md)：架构取舍与组件边界；
- [05-detection-and-rules.md](05-detection-and-rules.md)：规则服务消费契约与 Pack v2；
- [06-deployment-and-operations.md](06-deployment-and-operations.md)：部署与运维约束；
- [09-current-state-and-contracts.md](09-current-state-and-contracts.md)：当前状态、实现差距与风险登记；
- [LICENSE](../LICENSE)、[TRADEMARK.md](../TRADEMARK.md)、[SECURITY.md](../SECURITY.md)：许可、名称与安全报告。
