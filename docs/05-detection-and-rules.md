# 05 检测语义、规则与 Pack v2 公开契约

本文档定义 0waf 的请求字段、解码链、检测与聚合语义、规则服务消费契约、规则 JSON 格式以及 Pack v2 的公开二进制布局。检测核心实现不在公开仓库中，但运行行为、规则包格式与输入输出契约按本文约束。

## 1. 契约总览

1. 检测器只报告命中（Hit）与置信度，不直接决定阻断；聚合器统一决定 `allow`/`block`。
2. 每个命中保留规则 ID、检测族、字段、置信度、解码路径与字段内偏移。
3. `observe` 模式保留 `would_block=true` 与原始命中，不统计为实际阻断。
4. 例外只抑制单个命中，并为每个被抑制的命中产生审计事件。
5. 关闭某个策略模块不改变其他模块的开关。
6. 站点配置、规则集与 Pack 均有稳定内容哈希，编译结果确定性可复现。
7. 0waf 不内置漏洞规则；漏洞规则来自官方托管规则服务的在线签名规则包，或通过 `/api/v1/rule-catalog` 导入的离线最小全量规则包与签名 feed 规则包。

## 2. 请求字段模型

检测模块只消费 NGINX 解析后的请求视图，不为精确偏移重建完整原始请求。支持 14 种字段：

```text
method
target
path
query
query_pair
header_name
header_value
cookie_name
cookie_value
user_agent
referer
content_type
body
form_pair
```

字段生成规则：

- `method`、`target`、`path`、`query` 至少生成一份；
- query 按 `&`/`;` 切分，生成 `query_pair` 的 name 与 value；
- Cookie 按分号切分，生成 `cookie_name`/`cookie_value`；
- `User-Agent`、`Referer`、`Content-Type` 除普通 Header 之外生成专用字段；
- `application/x-www-form-urlencoded` Body 生成 `form_pair`；
- 空值不生成独立 pair，但原始 query/body 仍参与检测；
- Header 名和值都检测，但 `method`、`header_name`、`cookie_name` 不单独作为 High 置信度阻断依据。

偏移量约定：

- `offset` 是字段内偏移，不是整个原始 HTTP 请求的绝对偏移；
- `form_pair` 的偏移是 pair 字段内偏移；窗口模式下只有 `body` 命中换算为 Body 绝对偏移；
- 事件同时记录 `field` 与 `field_offset`。

NGINX 已经规范化的 Header 大小写、空白、部分重复顺序与原始字节不可恢复，Protocol 检测在该视图内尽力工作。

## 3. 解码链

解码原则：

1. 原始视图始终第一个被检测；
2. 每个阶段保留名称，形成 `decode_path`；
3. 深度、轮次、变体数与输出大小均有硬上限；
4. 解码产物按字节去重，保留最短路径；
5. 解码失败返回原视图，不抛异常；
6. 不对结构化字段做无界盲解码。

| 阶段 | 语义 | 默认上限 |
| --- | --- | --- |
| `url` | `%HH` 与 `+` 转空格 | 最多 3 轮 |
| `html` | 命名/数字 HTML 实体 | 常见实体 |
| `unicode` | `\xNN`、`\uNNNN`、`\u{...}`、`\NNN` | 有界 |
| `utf7` | UTF-7 | 有界 |
| `base64` | 整字段或嵌入 run | 嵌入扫描上限 512 KiB |
| `hex` | `0x...` 或连续 hex | 有界 |
| `json` | JSON 字符串值 | 仅 Body；256 KiB、32 个字符串、单串 4 KiB |
| `gzip` | gzip/zlib 解压 | 输出上限 1 MiB |
| `ctrlstrip` | 去除 TAB/CR/LF/VT/FF | 仅 value/path 类字段 |

总深度默认 5；每字段最多 512 个变体，每请求最多 8192 个变体（跨字段共享）。达到上限后停止生成变体并保留降级信息，不伪造“无命中”。

盲解码器（UTF-7、Base64、Hex）仅在结果包含检测锚点、另一层编码或压缩帧时输出变体。深解码跳过 `User-Agent`、`Content-Type`、`HeaderName`、`Method`；`ctrlstrip` 仅用于 `QueryPair`、`FormPair`、`Query`、`CookieValue`、`Path`、`Referer`；JSON 提取仅用于 Body。

## 4. 通用检测器与检测族

通用检测由内置检测器完成，与外部漏洞规则分开：

1. SQLi
2. XSS
3. Code Injection
4. RCE
5. Path Traversal / File Include
6. Serialization
7. SSTI
8. File Upload
9. SSRF
10. Scanner
11. Protocol
12. LDAP Injection

检测族（family）枚举为：

```text
sqli
xss
cmd_injection
code_injection
path_traversal
file_include
file_upload
ssrf
ssti
serialization
xxe
scanner
protocol
ldap_injection
```

通用检测策略：

- `waf.common.enabled` 是总开关；
- `waf.common.block_level` 为 `high`/`medium`/`low`；
- `waf.common.family_overrides` 按检测族启用/关闭；缺失项默认启用，显式 `false` 关闭；
- 通用检测命中仍走统一聚合；例外可按检测族或规则 ID 抑制。

## 5. 漏洞规则与规则服务消费契约

### 5.1 规则来源与许可

- 0waf **不内置漏洞规则**；公开仓库仅保留规则 schema、通用显示元数据与自研小测试 fixture；
- 官方托管的闭源 `waf-rule-manager` 是唯一规则维护、发布与订阅渠道；不发布自托管镜像或源码；
- 101 条基准规则及其后续更新永久免费（Apache-2.0），经官方免费 feed 分发；
- 非基准新规则采用 Apache-2.0；自首次发布起按**规则版本**默认 30 天（服务端可配置 `premium_window_days`）订阅窗口，到期自动进入免费集合；
- 订阅只控制窗口期内是否可下载最新规则，不改变规则版权或 Apache-2.0 许可；
- 规则 ID 不复用；下架优先使用 `deprecated` 标记，待不再被引用后再移除；
- 若新规则包移除了仍被任一站点策略引用的规则 ID，0waf 拒绝应用并提示具体站点，保持旧规则；
- 订阅失效不删除已安装规则，0waf 继续执行当前规则；满 30 天的免费规则与基准规则仍可通过同一 feed 更新。

### 5.2 规则 feed 契约

官方规则服务提供单地址 feed：

```text
GET /api/v1/feed/latest
Authorization: Bearer <subscription-token>   # 可选
```

行为：

- 不带 token，或 token 无效/过期：返回免费规则完整快照（基准 101 条 + 已满窗口期的规则）；
- 带有效订阅 token：返回全部已发布规则的最新版本完整快照；
- 每次返回**完整快照**，不是增量；
- 同一服务还提供带版本的下载与历史版本接口，供订阅者/用户中心下载；具体 URL 随规则服务响应给出；
- 规则包与签名字段不记录订阅凭据；服务端不将 token 写入日志；
- 规则包内含：`schema_version`、`ruleset_version`、`sequence`、`key_id`、规则元数据与来源，以及 Ed25519 签名；
- `sequence` 单调递增用于防回滚；`key_id` 用于选择公钥并预留换钥；在线验签公钥由部署者通过 `WAF_RULE_FEED_PUBLIC_KEY`/`WAF_RULE_FEED_PUBLIC_KEYS`/`control.rule_feed` 配置，正式发布构建可注入默认公钥；公开构建无默认公钥，未配置时 fail-closed；
- 规则服务地址默认使用内置官方地址 `https://0waf.seclover.com/api/v1/feed/latest`，可由部署管理员通过 `WAF_RULE_FEED_URL`、`control.rule_feed.url` 或控制面 API 覆盖。

### 5.3 0waf 客户端更新契约

- **首次启动**：规则目录为空且已配置 feed 时自动请求一次免费 feed；需要可用公钥完成验签；无公钥、无规则或拉取失败时仍正常启动、保留空/当前规则并记录状态；
- **定时/手动检查**：默认每 24 小时检查一次（带抖动）；通过 `WAF_RULE_FEED_INTERVAL`/`control.rule_feed.interval` 在启动时配置为关闭（`off`）或 1s–168h；手动检查通过 `POST /api/v1/rule-feed/check`，状态与历史通过 `GET /api/v1/rule-feed` 查询；
- **离线导入**：通过 `PUT/POST /api/v1/rule-catalog` 提交最小全量规则包（见 6.2）或用户中心下载的签名 feed 规则包；与在线 feed 共用 schema、引用兼容性、Pack 编译与部署校验；
- **校验顺序**：在线 feed 为 TLS/来源 → schema → SHA-256 与 `ruleset_version` → Ed25519 签名与 `key_id` → `sequence` 防回滚 → 规则引用与 Pack 编译 → `nginx -t`；签名离线包使用已配置公钥执行 Ed25519/`key_id`/`sequence` 防回滚与完整规则校验；无签名最小规则包执行包结构/哈希、引用与 Pack 编译校验；
- **应用**：成功后重组全部站点 Pack 并原子应用，提交审计；任何失败保留当前规则；
- **历史回滚**：控制 SQLite 保留最近 5 个已应用历史快照及元数据；通过 `POST /api/v1/rule-feed/rollback` 提交 `history_id`/`sequence` 显式回滚并写审计，在线快照与签名离线包会重新验签，仍走完整校验与生效链路；在线自动更新不降级，回滚不降低已接受 `sequence` 水印；
- **token 管理**：通过 `WAF_RULE_FEED_TOKEN` 一次性引导，或 `PUT /api/v1/rule-feed` 配置/替换/清除、`DELETE /api/v1/rule-feed/token` 清除；使用主密钥派生密钥 AES-256-GCM 加密落库，只写不回显（状态仅掩码），日志/事件/错误脱敏；清除后如环境变量仍设置需同步取消，避免重启后重新引导；
- **URL 查询串与主密钥轮换**：feed URL 允许查询参数，但客户端错误、`last_error`、审计、日志、状态 URL 与前端提示都会移除 userinfo、脱敏查询串/片段；正式契约仍以 `Authorization: Bearer` 传递 token。离线 `wafd rotate-master-key` 会在与证书私钥、审计同一事务中校验并重加密已保存 token，失败回滚；
- **其他环境变量**：`WAF_RULE_FEED_PUBLIC_KEYS` 为逗号分隔的 `key_id=public_key` 额外公钥；`WAF_RULE_FEED_KEY_ID` 为 `WAF_RULE_FEED_PUBLIC_KEY` 的 key ID；`WAF_RULE_FEED_ALLOW_INSECURE` 仅允许回环地址上的 HTTP 本地测试 feed。

### 5.4 当前仓库实现状态

当前公开仓库快照已实现：

- 空规则目录启动；
- `runtime_rule_catalog` 单例存储；
- 在线签名 feed 客户端：Ed25519 验签、`key_id`、单调 `sequence` 防回滚、免费/订阅快照合并、离线规则保留与失败保留旧规则；
- 首次空规则自动检查、默认 24h/可设 `off` 定时检查、手动检查，以及最近 5 版历史与手动回滚 API（`GET/PUT /api/v1/rule-feed`、`DELETE /api/v1/rule-feed/token`、`POST /api/v1/rule-feed/check`、`POST /api/v1/rule-feed/rollback`）；
- 订阅 token 一次性引导、AES-256-GCM 加密存储、只写不回显与清除；
- `GET/PUT/POST /api/v1/rule-catalog` 离线导入最小全量规则包或签名 feed 规则包（签名包校验 Ed25519、`key_id` 与防回滚 `sequence`），导入后重组 Pack、部署器校验、失败回滚并记录历史；
- 全局自定义规则与 `waf-eval` 校验/在线测试。

发布构建通过固定构建参数注入官方公钥，基础与工具镜像 digest 由 `libwaf.lock.json` 锁定。状态与验收项见 [09-current-state-and-contracts.md](09-current-state-and-contracts.md)。

## 6. 规则 JSON 与自定义规则

### 6.1 规则字段

单条漏洞规则的最小字段：

```json
{
  "id": "vendor.example.rule",
  "family": "sqli",
  "confidence": "high",
  "matcher": "regex",
  "patterns": ["union\\s+select"],
  "requires": null,
  "keys": ["q"],
  "fields": ["query", "body"],
  "default_enabled": true
}
```

语义：

| 字段 | 取值/约束 | 说明 |
| --- | --- | --- |
| `id` | 非空 UTF-8，最多 256 字节（通用目录）；目录内唯一 | 不复用；下架使用 `deprecated` |
| `family` | 上述 14 个检测族 | 用于子类开关与例外 |
| `confidence` | `low` / `medium` / `high` | 参与聚合 |
| `matcher` | `literal` / `literal_insensitive` / `regex` | 正则只允许 Vectorscan 支持的语法 |
| `patterns` | 至少 1 个，最多受实现边界约束 | 多个 pattern 为 **AND** 语义 |
| `requires` | 可空字符串 | 前置守卫；非空时先满足守卫再检查 patterns |
| `keys` | 字符串数组，可为空 | 参数名锚定；非空时必须匹配参数名/正则 |
| `fields` | 至少 1 个上述请求字段 | 限定规则适用字段 |
| `default_enabled` | 布尔值 | 站点未覆盖时的默认启停状态 |

正则与字面量约定：

- 正则由 Vectorscan 编译；不支持的回溯、lookaround 等构造会被拒绝，不回退到其他正则引擎；
- 正则、`requires`、`keys` 在 Go 侧做结构校验，在 Pack 加载与 `nginx -t` 时做最终编译校验；
- 规则 pattern 变化会进入 Pack payload 哈希；`ruleset_version` 对排序后的 `id + default_enabled` 计算。

### 6.2 最小规则包

控制面 `PUT/POST /api/v1/rule-catalog` 接受最小全量规则包（用于管理员手工导出/导入或 `waf-rule-manager` `/api/package` 输出）：

```json
{
  "schema_version": 1,
  "rules": [
    {
      "id": "vendor.example.rule",
      "family": "sqli",
      "confidence": "high",
      "matcher": "regex",
      "patterns": ["union\\s+select"],
      "requires": null,
      "keys": ["q"],
      "fields": ["query", "body"],
      "default_enabled": true
    }
  ]
}
```

- `schema_version` 可省略，默认 `1`；其他版本拒绝；
- `rules` 必填，允许空数组到最多 4096 条；
- 规则按 `id` 排序规范化；重复 ID、未知字段、尾随 JSON、非法 UTF-8、超 8 MiB 均拒绝；
- 不包含显示名称、测试请求、发布时间等辅助字段；
- 示例测试文件见 [rules/testdata/rule-package.json](../rules/testdata/rule-package.json) 与 [rules/testdata/empty-rule-package.json](../rules/testdata/empty-rule-package.json)。

同一接口也接受用户中心/规则服务下载的签名 feed 规则包（顶层包含 `key_id`、`algorithm=ed25519`、`signature`、`payload`，与 `/api/v1/feed/latest` 及 `/api/v1/feed/releases/{version}` 响应一致）：

- 使用 `WAF_RULE_FEED_PUBLIC_KEY`/`WAF_RULE_FEED_PUBLIC_KEYS`/`control.rule_feed` 配置的可信公钥验签；未配置公钥时 fail-closed（503）；
- 校验 `payload` schema、规则结构、`ruleset_version` 与 `sequence`；低于已接受 `sequence` 的离线包被拒绝（422）；
- 导入后记录规范化最小规则包与签名历史；回滚到该历史时会重新验签并校验包内容；
- 导入成功仍是显式替换当前规则目录并立即应用；失败保留当前规则与配置。

### 6.3 完整规则目录与 `ruleset_version`

完整目录（用于显示与解析）结构：

```json
{
  "schema_version": 1,
  "rule_count": 0,
  "ruleset_version": "sha256:...",
  "rules": []
}
```

`ruleset_version` 计算方式：

```text
对按 id 排序后的每条规则：
  id + "\t" + ("1" 或 "0") + "\n"
对拼接结果做 SHA-256，输出 "sha256:<hex>"
```

`ruleset_version` 只覆盖规则 ID 与 `default_enabled`；pattern 或语义变更进入 Pack payload 哈希。空目录同样具有确定的 `ruleset_version`。

### 6.4 全局自定义规则

控制面“防护策略 · 自定义规则”管理全局自定义漏洞规则，字段在规则最小字段基础上增加：

| 字段 | 说明 |
| --- | --- |
| `name` | 可选显示名称，最多 256 字节 |
| `status` | 阻断状态码，100–599，默认 403 |
| `default_enabled` | 默认 true |
| `default_mode` | `block` 或 `observe`，默认 `block` |

站点通过 `waf.vuln.custom_rules[]` 引用全局自定义规则，可覆盖 `enabled` 与 `mode`；站点为 `observe` 时规则强制观察。自定义规则 ID 不能与当前运行时规则目录中的 ID 冲突（冲突返回 409）。

保存全局自定义规则时，控制面将其编译为仅含该规则的临时 Pack v2，并调用真实 `waf-eval` 检查 Vectorscan 编译与加载；失败拒绝保存，`waf-eval` 不可用返回 503。`POST /api/v1/custom-rule-test` 可提交 `{rule, test_request}` 测试原始 HTTP/1.x 请求，返回是否命中与完整判定。

## 7. 聚合、观察模式与例外

### 7.1 聚合

```text
if hits is empty: allow
if any High hit: block
if block_level != high and any Medium hit: block
if block_level == low and distinct_rule_ids >= 2: block
else allow
```

控制台“通用漏洞防护档位”选项直接展示对应解释：`high` 仅高置信度命中阻断，`medium` 高或中置信度命中阻断，`low` 在高/中置信度之外，同一请求命中 2 条及以上不同规则时也阻断。

补充规则：

- 命中去重键为 `rule_id + field + decode_path`；
- 同一规则通过不同解码路径命中时保留为不同 hit；
- 同一规则在多个字段命中时保留字段维度；
- Header 阶段与 Body 阶段的 hits 必须合并后统一聚合；
- 命中数超过上限时截断并在事件中设置 `hits_truncated`，不能伪装为无命中。

### 7.2 观察模式

- 所有阶段仍执行；
- 最终动作变为 `allow`；
- 保留原始 `would_block=true`、`stage`、`status` 与命中列表；
- 事件 `action` 只取 `allow`/`block`，因此 `observe` 判定在事件中表示为 `action=allow` + `would_block=true`。

### 7.3 例外

- 目标：`rule_id` 或 `family`；
- 条件：路径（`any`/`exact`/`prefix`）、方法列表、CIDR 列表、启用状态与 `expires_at`；条件之间为 AND；
- `methods=[]` 表示任意方法，`cidrs=[]` 表示任意可信客户端 IP；
- 每个被抑制的 hit 产生一条 `waf_exception_hit` 审计事件；
- 例外不能抑制协议硬限制、CC、封禁或非 WAF 阶段；
- 过期的例外不会匹配，并在控制面响应中标记 `expired=true`（不进入规范化哈希）。

## 8. Pack v2 公开布局

Pack v2 是运行态唯一规则输入，控制面确定性生成，检测模块按内容寻址加载。所有多字节整数为小端序。

### 8.1 64 字节文件头

| 偏移 | 大小 | 字段 | 值/说明 |
| ---: | ---: | --- | --- |
| 0 | 8 | Magic | ASCII `WAF_PACK` |
| 8 | 2 | Format version | `2` |
| 10 | 2 | Header size | `64` |
| 12 | 4 | Flags | 必须为 `0` |
| 16 | 8 | Payload length | payload 字节数 |
| 24 | 32 | Payload SHA-256 | payload 的 SHA-256 |
| 56 | 8 | Build ID | payload SHA-256 的前 8 字节 |

完整 Pack 文件 SHA-256 记为文件 `pack_sha256`；payload SHA-256 记为 `pack_id`（`sha256:<hex>`）。`/__waf/status` 回读的 `pack_id` 对应 payload 身份。

### 8.2 Payload 基础结构

1. `u32`：站点数量；
2. 按站点 ID 排序的站点记录；
3. `u32`：扩展 section 数量；
4. 按契约顺序排列的 typed sections。

每个站点记录包含：

- 站点 ID（`u16` 长度 + UTF-8 字节）；
- `mode`（0=observe，1=enforce）、`fail_mode`（0=open，1=closed）、`block_level`（0=high，1=medium，2=low）、`site_flags`（bit0=common 开启，bit1=vuln 开启）；
- `common_family_mask`（`u32`，14 个检测族位）；
- Body 策略：`body_mode`（0=header_only，1=stream，2=buffer）、`stream_forward`、`overflow`（0=block，1=observe，2=allow）、保留字节、`window_bytes`、`overlap_bytes`、`stream_limit`；
- 站点字面量规则表：数量 + 按规则 ID 排序的条目（字面量、状态码、stage 6/7、规则 ID）。

过期的白名单、例外与 CC 规则在编译时排除；重复站点 ID、重复规则 ID 或非法计数会被拒绝。

### 8.3 Extension sections

每个 section 的帧头：

```text
u32 section_type
u32 flags          # 必须为 0
u64 payload_len
payload_len 字节 payload
```

| 类型 | 名称 | 说明 |
| ---: | --- | --- |
| 1 | Legacy global allowlist | 兼容旧格式；检测模块拒绝与 type 8 同时出现 |
| 2 | HTTP limits | 按站点 HTTP 限制条目 |
| 3 | Exceptions | 按站点排序的例外规则，站点最多 4096、总规则最多 16384、section 最大 16 MiB |
| 4 | CC | 按站点排序的 CC 规则 |
| 5 | GeoIP | 按站点国家列表 |
| 6 | Vulnerability rules | 全局漏洞规则目录 + 自定义规则，最多 4096 条，按 ID 排序 |
| 7 | Vulnerability overrides | 按站点规则覆盖（启用/模式） |
| 8 | Site-scoped allowlist | 当前编译器输出的白名单 section，每条带 `site_id` |

当前编译器按以下顺序输出存在的 section：`8, 2, 3, 4, 5, 6, 7`。禁用、空集合或全部过期的模块不输出对应 section。未知 section 类型、非零 flags、长度越界、残留字节、重复 ID 或引用不存在均导致加载失败。

Section payload 主要字段：

- **Allowlist（8）**：规则数量；每条含 `site_id`、规则 ID、CIDR、路径类型/值、方法位图、过期 Unix 时间、绕过位图与启用标志；
- **HTTP（2）**：启用站点数量；每站点含站点 ID、URL/Header 数量/Header 字节/Body/上传上限、允许方法位图与 Content-Type 列表；
- **Exceptions（3）**：站点数量；每站点含站点 ID 与规则列表（规则 ID、目标类型/值、路径类型/值、方法位图、CIDR 列表、过期时间、启用标志）；
- **CC（4）**：站点数量；每站点含站点 ID 与规则列表（规则 ID、路径、key 类型 `ip`/`ip+path`、阈值、窗口秒数、动作、状态码、启用标志）；
- **GeoIP（5）**：站点数量；每站点含站点 ID、启用标志、模式（block/observe）、未知国家策略、国家列表；
- **Vuln rules（6）**：规则数量；每条含规则 ID、family、confidence、matcher、默认启用标志、规则模式、状态码、字段位图、patterns、可选 requires 与 keys；
- **Vuln overrides（7）**：站点数量；每站点含站点 ID 与覆盖列表（规则 ID、启用标志、模式）；
- 所有列表计数与载荷长度必须一致；重复 ID、未知枚举、无效 UTF-8 或越界值使 Pack 加载失败。

### 8.4 加载与校验约束

- 校验 magic、版本、header size、flags、payload 长度与 SHA-256；
- 所有 offset/length 必须在文件范围内，无重复/未知 section 与残留字节；
- 字符串必须为合法 UTF-8 且长度、数量在上限内；
- 计数必须与 section 大小一致；
- 规则/站点/覆盖引用有效，rule ID 唯一；
- 漏洞规则 pattern/requires/keys 必须由 Vectorscan 编译成功，任一失败直接使 Pack 加载失败；
- 规则包最大 16 MiB（部署器请求边界）；空策略与非空策略都必须可确定性编译；
- 相同输入产生字节完全一致的 Pack：站点、规则、规则覆盖、CIDR 与字符串表稳定排序，不写时间/主机名/随机 UUID。

离线工具 `waf-pack-check` 使用同一加载契约校验 Pack；`waf-eval` 可对单个 Pack 与请求做离线判定。工具来自 `0waf/libwaf-tools` 固定镜像，运行镜像只内嵌 `waf-eval`。

## 9. 控制面规则目录导入

当前公开仓库实现：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/v1/rule-catalog` | 返回当前目录摘要（`schema_version`、`rule_count`、`ruleset_version`、`sha256`、`imported`、`package`）与 ETag |
| PUT/POST | `/api/v1/rule-catalog` | 导入最小全量规则包或签名 feed 规则包并替换当前目录；成功返回规范化摘要与 ETag |

导入步骤：

1. 严格解析最小规则包（或对签名 feed 规则包先验证 Ed25519、`key_id`、`sequence` 防回滚与 `ruleset_version`），校验 schema、规则结构、重复 ID、正则、字段与上限；
2. 校验当前站点策略、例外、默认策略和自定义规则对新目录的引用；未知 family/rule ID 或自定义规则 ID 冲突被拒绝；
3. 保存规范化包并重组全部站点 Pack；
4. 经部署器执行 `nginx -t`、原子安装、reload 与 `/__waf/status` 回读；
5. 成功后单事务保存 `runtime_rule_catalog`、规则 feed 历史/状态（保留最近 5 版，来源为 offline，且不降低在线 feed 已接受的 `sequence` 水印）、`apply_records` 与审计；失败不保存新目录并保留旧规则；
6. 成功后 `GET /api/v1/rules`、站点/默认策略校验与后续 Pack 编译均使用新目录。

导入包不包含展示名称；`GET /api/v1/rules` 会基于族名、字段与 pattern 预览生成显示名称。

## 10. 一致性与已知语义边界

- **NGINX 解析边界**：Header 大小写、顺序、空白与部分重复 Header 不可见；NGINX 已拒绝的请求不进入 WAF 判定；
- **Body 窗口**：大 Body 只按窗口检测；跨窗口完整 JSON/form 上下文需要 overlap 或 `buffer`；超过 `stream_limit` 停止检测并暴露指标；
- **压缩 Body**：仅对字段/窗口内有界 gzip/zlib 帧解压，跨窗口压缩流不保证完整；
- **流式立即转发**：`stream_forward=on` 时命中前上游可能看到前缀，不能宣称 zero-leak；
- **正则兼容性**：Vectorscan 是唯一正则引擎；不支持的规则在保存/导入/加载时拒绝，不静默跳过或回退；
- **Protocol 检测**：仅基于 NGINX 规范化后的可见字段，不等于原始字节级解析；
- **规则数据边界**：公开仓库只保存 schema、显示元数据与自研测试 fixture，不包含真实规则集或第三方派生规则；
- **基准数据边界**：检测率/误报/性能等对比报告由公开 `waf-bench` 仓库按四目标完整报告发布，公开文档不引用未审核或无法复现的内部数字。
