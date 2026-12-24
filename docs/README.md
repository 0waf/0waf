# 0waf 公开文档

本目录提供 0waf v0.1.10 的自包含公开文档，覆盖产品范围、系统架构、NGINX 模块配置契约、Go 控制面、检测与规则、部署运维、交付验证、架构决策以及当前状态与已知边界。

这些文档只描述公开仓库与公开消费契约：

- 公开仓库包括 `0waf`（本仓库）、`waf-bench` 与 `0waf-site`，统一采用 Apache-2.0；
- 闭源检测核心 `libwaf` 及其 NGINX 模块/工具只通过固定版本容器镜像分发；
- 闭源官方托管规则服务 `waf-rule-manager` 只通过规则订阅、签名 feed 与离线规则包契约被消费；
- 文档不包含闭源组件源码、内部实现路径、私有仓库链接或真实漏洞规则数据。

## 语言约定

- 文档正文使用中文；命令、标识符、配置键、事件字段与错误文案保持英文原样。
- 参数、API 与行为以本仓库当前契约和发布版本为准；同一主题在权威文档中维护，其他文档只做摘要并链接。
- 已知限制、尚未实现或规划中的能力会明确标注，不把规划项写成已交付能力。

## 推荐阅读顺序

| 顺序 | 文档 | 内容 |
| ---: | --- | --- |
| 1 | [01-product-scope.md](01-product-scope.md) | 产品定位、用户流程、防护能力、运行模式与非目标 |
| 2 | [02-system-architecture.md](02-system-architecture.md) | 组件边界、镜像交付、请求链路、生效链路与故障隔离 |
| 3 | [03-nginx-module.md](03-nginx-module.md) | NGINX 模块公开指令、Body 策略、阻断响应、状态与 Prometheus 指标 |
| 4 | [04-go-control-plane.md](04-go-control-plane.md) | Go 控制面、领域模型、配置、HTTP API、部署器、认证与规则更新 |
| 5 | [05-detection-and-rules.md](05-detection-and-rules.md) | 检测语义、规则目录、签名规则更新与 Pack v2 公开契约 |
| 6 | [06-deployment-and-operations.md](06-deployment-and-operations.md) | 部署形态、网络、卷、备份、升级与安全基线摘要 |
| 7 | [07-delivery-and-verification.md](07-delivery-and-verification.md) | 交付原则、验证命令、测试矩阵与发布门禁 |
| 8 | [08-decisions-and-open-questions.md](08-decisions-and-open-questions.md) | 架构决策、取舍与待定事项 |
| 9 | [09-current-state-and-contracts.md](09-current-state-and-contracts.md) | 当前状态、固定契约、已知边界、实现差距与风险登记 |

## 文档职责

| 文档 | 单一职责 |
| --- | --- |
| [docs/01](01-product-scope.md) | 产品范围、用户流程、防护能力与运行语义 |
| [docs/02](02-system-architecture.md) | 系统架构、组件边界、镜像交付、请求与生效链路 |
| [docs/03](03-nginx-module.md) | NGINX 模块公开配置契约、运行状态、事件出口与 Prometheus 指标 |
| [docs/04](04-go-control-plane.md) | Go 控制面、配置、API、认证审计、部署器与规则更新控制契约 |
| [docs/05](05-detection-and-rules.md) | 检测语义、规则格式、规则服务消费契约与 Pack v2 布局 |
| [docs/06](06-deployment-and-operations.md) | 部署架构与运维约束摘要；具体操作以 [deploy/README.md](../deploy/README.md) 为准 |
| [docs/07](07-delivery-and-verification.md) | 验证依赖、测试命令、验证矩阵与发布门禁 |
| [docs/08](08-decisions-and-open-questions.md) | 已采用的架构决策与待定事项 |
| [docs/09](09-current-state-and-contracts.md) | 当前状态、固定契约、实现状态、已知边界与风险登记 |
| [deploy/README.md](../deploy/README.md) | 部署与运维手册：环境变量、卷、备份恢复、升级、规则源、GeoIP、证书、指标与排障 |
| [web/README.md](../web/README.md) | Web 控制台开发、构建与浏览器测试 |
| [tests/README.md](../tests/README.md) | 测试分层、E2E 与工具获取说明 |
| [scripts/check-public-boundary.sh](../scripts/check-public-boundary.sh) | 公开边界禁止模式与 Markdown 本地链接检查 |

## 公开规则服务边界

- 0waf 不内置漏洞规则；首次启动为空的规则目录，仍可正常启动并提示操作者配置规则。
- 官方托管的规则服务是规则维护、发布与订阅的唯一渠道。公开文档只描述 0waf 如何消费其公开 feed 与离线规则包，不提供其源码、自托管镜像或内部接口。离线导入通过 `/api/v1/rule-catalog` 接受无签名最小全量规则包与签名 feed 规则包（签名包使用配置公钥验签并执行 `sequence` 防回滚）。
- 规则源地址默认使用内置官方地址 `https://0waf.seclover.com/api/v1/feed/latest`，部署管理员可通过 `WAF_RULE_FEED_URL` 或控制面配置（可经 `/api/v1/rule-feed` API 或 Web 控制台“规则更新”页）覆盖。
- 在线 feed 验签公钥由部署者配置或发布构建注入；公开构建无默认公钥，未配置时 fail-closed。
- 订阅 token 通过 `PUT /api/v1/rule-feed`、Web 控制台“规则更新”页或一次性 `WAF_RULE_FEED_TOKEN` 配置，使用主密钥派生密钥加密落库、只写不回显；清除方式见 [deploy/README.md](../deploy/README.md)。v0.1 的订阅开通、延期与禁用由服务方管理员手工处理，不接真实支付。官方规则服务已提供管理员登录与订阅用户中心；订阅者账号密码登录、token 自助管理与真实支付属于后续项。
- 101 条基准规则及其更新永久免费；新规则按规则版本默认 30 天（可配置）订阅窗口，到期后自动转免费。所有规则采用 Apache-2.0，订阅只控制窗口期下载权限。

## 文档检查

修改文档后运行：

```bash
bash scripts/check-public-boundary.sh
```

脚本会扫描所有跟踪文本文件中的禁止模式，并检查 Markdown 本地相对链接目标是否存在。外部 `http(s)` 链接不做网络请求。

## 相关公开仓库与入口

- 本仓库：[github.com/0waf/0waf](https://github.com/0waf/0waf)
- 对比基准：[github.com/0waf/waf-bench](https://github.com/0waf/waf-bench)
- 静态官网：[github.com/0waf/0waf-site](https://github.com/0waf/0waf-site)
- 容器镜像：[hub.docker.com/r/0waf/0waf](https://hub.docker.com/r/0waf/0waf)
- 根目录说明：[README.md](../README.md)
- 贡献指南：[CONTRIBUTING.md](../CONTRIBUTING.md)
- 安全策略：[SECURITY.md](../SECURITY.md)
- 名称使用原则：[TRADEMARK.md](../TRADEMARK.md)
