# 02 系统架构

## 1. 设计目标

0waf 的架构围绕以下约束设计：

1. **热路径稳定**：控制面、数据库、事件服务或规则更新故障不能阻断已有流量。
2. **可解释**：每个命中都保留规则、字段、置信度、解码路径与策略版本。
3. **可回滚**：配置与规则包内容寻址、先验证后切换，失败保留当前生效版本。
4. **不重复 HTTP 栈**：NGINX 负责 TLS、HTTP 解析、连接与上游，WAF 模块专注请求语义检测。
5. **公开边界清晰**：公开仓库只消费固定版本闭源镜像与规则服务契约，不包含检测核心源码或规则数据。
6. **单机可运维**：本地 SQLite、Unix socket、本地文件与 Docker Compose 即可完成部署、备份和恢复。

## 2. 组件视图

```mermaid
flowchart TB
    subgraph Appliance[单节点 appliance 容器]
        NG[NGINX master / worker]
        MOD[ngx_http_waf_module.so]
        CC[(CC / 封禁 / 指标共享内存)]
        GEO[(GeoIP DB)]
        DEP[wafd deployer]
        LOGD[wafd logd]
        EDB[(事件 SQLite)]
        ARC[(JSONL.zstd 归档)]
        DEP -->|原子安装 + reload| NG
        NG --> MOD
        MOD --> CC
        MOD --> GEO
        MOD -. 非阻塞 Unix datagram .-> LOGD
        LOGD --> EDB
        LOGD --> ARC
        LOGD -->|RFC 5424 / JSON: UDP、TCP、TLS| SIEM[远程 Syslog / SIEM]
        CTRLLOG[wafd control / deployer / 入口 / NGINX 错误日志] -. 审计与运维日志 .-> LOGD
    end

    subgraph Control[wafd control 进程]
        UI[Web 控制台静态资源]
        API[Go HTTP API]
        DOM[领域服务]
        ST[(控制 SQLite)]
        COMP[Pack v2 / NGINX 配置编译器]
        APPLY[生效协调器]
        UI --> API
        API --> DOM
        DOM --> ST
        DOM --> COMP
        DOM --> APPLY
    end

    COMP -->|Pack v2 / active.conf / sites| DEP
    APPLY -->|Unix socket apply| DEP
    EDB -->|只读查询| API
    API -. 只读回读 .-> NG
    API -->|本地 control.sock 状态/应用/测试| LOGD
    UI -->|/syslog 配置与状态| API
    RULE[官方托管规则服务] -. 签名 feed / 离线规则包 .-> API
    CLIENT[客户端] -->|HTTP/HTTPS| NG
    NG -->|受保护请求| ORIGIN[源站]
```

### 2.1 NGINX 数据面

职责：

- 监听 TCP 端口、终止 TLS、按服务器名选择证书；
- 解析 HTTP/1.1 与 HTTP/2；
- 按监听器与精确 Host 选择站点，以 `location /` 转发到站点唯一上游池；
- 调用 `ngx_http_waf_module.so` 执行检测、封禁、限速、GeoIP、Body 检查与自定义拦截页面；
- 保留真实客户端源 IP（host 网络），转发 WebSocket/SSE；
- 关闭 NGINX access log，请求观测由 WAF 事件与诊断指标提供。

不负责：

- 保存站点或策略主数据；
- 访问控制面数据库；
- 在请求路径下载规则或访问规则服务；
- 执行用户脚本。

### 2.2 检测模块与 `libwaf`

- `ngx_http_waf_module.so` 以 NGINX 动态模块形式加载，来自固定版本 `0waf/libwaf` 基础镜像；
- `libwaf` 是闭源检测核心，静态链接进检测模块与离线工具，不发布 `libwaf.so`、头文件或静态库；
- 模块在 NGINX 请求处理链路中执行策略、字段提取、解码、通用检测、漏洞规则、例外与聚合；
- 检测核心不直接访问网络、数据库或控制面；所有运行态输入来自本地 Pack v2 与配置。

### 2.3 Go 控制面

`wafd` 是单个 Go 二进制，通过子命令提供不同角色：

| 子命令 | 职责 |
| --- | --- |
| `wafd control` | HTTP API、Web 控制台托管（含 `/syslog`）、领域服务、编译与生效协调、规则更新客户端、审计与事件查询；经本地 `control.sock` 管理 syslog 外发并向 `forward.sock` 投递审计/运维日志 |
| `wafd deployer` | 本地特权部署器：制品校验、`nginx -t`、原子安装、reload 与 `/__waf/status` 回读 |
| `wafd logd` | 事件接收、校验、脱敏、事件 SQLite、JSONL.zstd 归档、保留与磁盘水位；同时作为日志汇聚节点，接收审计/运维日志并异步外发 syslog |
| `wafd validate` | 只读配置预检并输出安全 JSON 摘要 |
| `wafd pack` | 确定性 Pack v2 编译 CLI |
| `wafd hash-password` / `rotate-master-key` / `prune-sessions` / `revoke-sessions` | 离线运维命令 |

控制面不在请求热路径中。控制面停止时，NGINX 继续使用当前配置与 Pack；保存/修改操作失败时不改变已生效状态。

### 2.4 本地部署器

`wafd deployer` 负责把控制面的期望状态安全地落到 NGINX：

1. 只监听本地 Unix socket `/run/waf/deployer.sock`，不提供 TCP 接口；
2. 通过 socket 权限与 `SO_PEERCRED` 校验调用方，并通过共享密钥对响应做 HMAC-SHA256 认证供控制面校验服务端身份；
3. 校验候选路径、大小与 SHA-256，暂存 `active.conf`、站点配置、Pack 与证书；
4. 执行 `nginx -t`，原子替换站点配置与 `active.conf`，发送 reload；
5. 回读 `/__waf/status` 的组合 `config_sha256` 与 Pack 身份；
6. 失败时恢复上一配置、站点文件与证书并重新 reload。

部署器是唯一触发 NGINX reload 的进程；控制面进程不直接写正在使用的 NGINX 配置。

### 2.5 事件服务 `wafd logd`

- 通过 `/run/waf-events/events.sock` 接收非阻塞 Unix datagram 事件；
- 严格校验 schema v1 字段与体量边界，执行敏感信息脱敏；
- 按 `request_samples` 与 `max_request_sample_bytes` 控制可选 `body_excerpt`；
- 异步写入有界队列、事件 SQLite 与按站点/UTC 日期划分的 JSONL.zstd 归档；
- 执行事件保留、归档保留与磁盘水位保护；事件丢失不改变请求判定；
- 可选 syslog 外发：经 `/run/waf-log/forward.sock` 接收审计（审计事务提交后）与运维日志，并 tail `/etc/waf/nginx/error.log`；按 `events`/`audit`/`ops` 分来源有界队列，经单个公平发送器以 RFC 5424 + JSON 发往远程 Syslog（UDP/TCP/TLS）。三类来源独立开关：全局默认关闭，启用后默认仅 WAF 安全事件开启，审计与运维默认关闭；
- `/run/waf-log/control.sock`（`waf:waf 0600`）供控制面查询状态、实时应用 UI 配置和发送测试日志；审计/运维入口 `forward.sock` 不授予 NGINX worker；
- 外发故障、队列满、超长消息或 TLS 失败只计数/限频告警，不影响事件入库、归档、审计写入或请求判定；首期不做持久化 spool 或历史回补。TLS 默认校验服务端证书与主机名，支持可选自定义 CA/mTLS；`insecure_skip_verify` 默认关闭，显式开启时在 UI 与日志告警。

### 2.6 规则服务边界

- 规则由官方托管的闭源 `waf-rule-manager` 维护、发布与订阅；不发布自托管镜像或源码；
- 0waf 只作为客户端：通过 `WAF_RULE_FEED_URL` 配置 feed，使用可选 `Authorization: Bearer` token 拉取完整签名快照，或通过 `/api/v1/rule-catalog` 离线导入最小全量规则包或签名 feed 规则包（签名包需配置公钥并校验签名/`sequence`）；
- 在线验签公钥通过 `WAF_RULE_FEED_PUBLIC_KEY`/`WAF_RULE_FEED_PUBLIC_KEYS`、`control.rule_feed` 或发布构建注入；公开构建无默认公钥，未配置时 fail-closed；
- 规则服务地址默认使用内置官方地址 `https://0waf.seclover.com/api/v1/feed/latest`，可由 `WAF_RULE_FEED_URL` 或控制面配置覆盖；
- 规则校验发生在控制面，不在 NGINX 请求路径；规则更新成功后重组 Pack 并通过同一部署链路生效。

## 3. 交付物与镜像布局

### 3.1 交付物

| 交付物 | 可见性 | 说明 |
| --- | --- | --- |
| `0waf` 仓库（本仓库） | 公开，Apache-2.0 | 控制面、Web 控制台、部署配置、运维脚本与公开文档 |
| `0waf-site` 仓库 | 公开，Apache-2.0 | 纯静态官网，v0.1 不做博客、更新日志与访问统计 |
| `waf-bench` 仓库 | 公开，Apache-2.0 | 四目标对比基准、报告与数据校验 |
| `0waf/libwaf` 镜像 | 公开镜像 | 固定版本 NGINX + `ngx_http_waf_module.so` 基础镜像 |
| `0waf/libwaf-tools` 镜像 | 公开镜像 | 固定版本 `waf-eval`、`waf-pack-check` 工具 |
| `0waf/0waf` 镜像 | 公开镜像 | 0waf appliance 发布镜像，支持 `linux/amd64` 与 `linux/arm64` |
| `libwaf` / `waf-rule-manager` | 闭源 | 检测核心/模块/工具与官方托管规则服务；不发布源码或自托管镜像 |

### 3.2 发布镜像构建

`0waf/0waf` 镜像由本仓库 `docker/Dockerfile` 构建，不包含检测核心源码或 NGINX 模块编译阶段：

- `libwaf` 阶段：直接使用固定版本 `0waf/libwaf` 基础镜像（NGINX + 静态链接的检测模块，无 `libwaf.so`）；
- `libwaf-tools` 阶段：从固定版本 `0waf/libwaf-tools` 复制 `/usr/local/bin/waf-eval`，运行镜像不包含 `waf-pack-check`；
- `web-builder`：Node 24 + pnpm 12.26.0 构建 Web 控制台到 `/usr/share/waf/web`；
- `go-builder`：Go 1.26.12 静态构建 `wafd`（`CGO_ENABLED=0`）；
- `geoip-builder`：下载 ip-location-db 的 DB-IP Lite `dbip-country.mmdb`，按固定 SHA-256 校验，安装到 `/etc/waf/geoip/ip-country.mmdb`；
- `runtime`：基于 `0waf/libwaf`，叠加 `wafd`、Web 静态资源、`waf-eval`、GeoIP 数据、归属声明、入口脚本与固定账户/目录。

发布与构建约定：

- 发布版本从 `v0.1.0` 开始，使用语义化版本与不可变 tag；
- 基础镜像与工具镜像通过锁文件 `libwaf.lock.json` 固定版本、digest 与契约哈希（详见 [09](09-current-state-and-contracts.md) 的实现状态说明）；
- 基础镜像内提供 `contract.json`（版本、编译信息、NGINX 版本、产物 SHA-256、Pack 格式与通用检测清单）；不生成自动 SBOM；
- 运行镜像不包含头文件、源码、`libwaf.a`、`libwaf.so` 或私有构建路径；系统运行库保持动态链接；
- 不申请 Docker Official Images；
- 公开仓库不提交 `.mmdb`、规则数据、镜像或构建产物。

### 3.3 单机部署拓扑

```text
Linux 主机（单容器，network_mode: host）
├── NGINX master / workers + ngx_http_waf_module.so
├── wafd control        控制面 API、Web 控制台、规则更新客户端
├── wafd deployer       本地特权部署器
├── wafd logd           事件校验、脱敏与持久化
├── /etc/waf/           生成的配置、Pack、站点配置、证书、GeoIP
├── /var/lib/waf/       控制库、事件库、产物、密码哈希、备份
├── /var/log/waf/       事件归档
├── /run/waf/           控制面 Unix socket、部署器认证密钥与 master PID
├── /run/waf-events/    隔离的 logd 事件 socket 目录
├── /run/waf-log/       logd 内部审计/运维入口 forward.sock 与控制 socket（waf 专属）
├── /run/waf-ban/       NGINX master 绑定、worker 0 继承接收的封禁管理 socket 目录
└── /run/waf-nginx/     NGINX worker 可写的临时目录
```

限制：

- 控制面与数据面共享主机故障，不提供 HA；
- SQLite 单写者，规模受单机磁盘与并发限制；
- 不支持远程 Agent、mTLS、节点注册或多节点控制面；
- 升级和主机故障需要维护窗口或优雅重启。

## 4. 请求处理链路

```mermaid
sequenceDiagram
    participant C as 客户端
    participant N as NGINX
    participant M as WAF 模块
    participant O as 源站
    participant E as logd

    C->>N: HTTP/HTTPS 请求
    N->>N: TLS、HTTP 解析、监听器/Host 站点选择
    N->>M: access 阶段 + 请求体过滤
    M->>M: 协议限制、可信 IP、手动/自动封禁、白名单、GeoIP、HTTP、CC
    alt 头部阶段阻断
        M-->>N: 返回阻断状态码或自定义拦截页
        N-->>C: 阻断响应
        M-->>E: 攻击/观察事件
    else 继续
        M->>M: 按 Body 模式读取并窗口/缓冲检测
        alt 命中且 enforce
            M-->>N: 阻断状态码或自定义拦截页
            N-->>C: 阻断响应
            M-->>E: 攻击事件
        else 放行或 observe
            M-->>N: 继续
            N->>O: 转发请求
            O-->>C: 响应
            M-->>E: 攻击/观察/例外事件
        end
    end
```

关键语义：

- 手动封禁、自动封禁、白名单、GeoIP、HTTP 限制与 CC 在 Body 读取前执行；
- 白名单放行仅用于路由与绕过，不进入攻击日志、归档、导出或事件统计；
- `waf.common` 与 `waf.vuln` 的 Header/Query/Cookie 命中先产生，再与 Body 命中合并聚合；
- 默认 Body 模式为 `stream`，`stream_forward=false` 时 NGINX 先缓冲，命中前上游看到 0 字节；
- `stream_forward=true` 时命中前可能已有前缀到达上游，事件记录 `bytes_forwarded_before_block`；
- 阻断后不再转发剩余 Body；临时文件在请求结束后清理；
- 事件发送非阻塞；socket/队列满只增计数，不改变 verdict。

## 5. 配置与规则生效链路

```mermaid
sequenceDiagram
    participant UI as 控制台/API
    participant API as wafd control
    participant DB as 控制 SQLite
    participant C as 编译器
    participant A as wafd deployer
    participant N as NGINX

    UI->>API: 保存监听器/站点、回滚、证书轮换或规则更新
    API->>C: 校验候选状态，编译 Pack v2 与 NGINX 配置
    C-->>API: 内容寻址制品与摘要
    API->>A: apply 请求（apply_id、配置/Pack 哈希）
    A->>A: 暂存、安装证书、nginx -t
    alt 校验失败
        A->>A: 恢复旧配置/证书
        A-->>API: failed + error_code
        API-->>UI: 返回错误，不提交新版本/生效记录
    else 安装并 reload
        A->>N: nginx -s reload
        A->>N: 回读 /__waf/status
        alt 回读不一致或 reload 失败
            A->>A: 恢复旧配置、站点文件与证书并重新 reload
            A-->>API: failed / rollback_failed
        else 观测一致
            N-->>A: observed config_sha256 / pack_id
            A-->>API: active
            API->>DB: 原子提交版本、监听器变更、apply_record 与审计
            API-->>UI: 保存并立即生效
        end
    end
```

规则更新与站点配置共用同一生效原则：

- 规则包先验证签名、哈希、`sequence` 与兼容性，再编译进 Pack v2；
- 规则变化会影响所有站点的漏洞规则与覆盖，因此需要重组全局 Pack 并原子应用；
- 任何失败都保留当前规则与当前配置，不提交新版本；
- 已应用的规则包保留最近 5 个版本，管理员可手动回滚；在线自动更新只接受更高的 `sequence`，不会自动降级。

## 6. 状态与数据所有权

| 数据 | 所有者 | 存储位置 | 请求路径是否读取 |
| --- | --- | --- | --- |
| 站点、监听器、上游池、证书元数据、封禁策略 | 控制面 | 控制 SQLite | 否 |
| 站点完整配置版本与审计 | 控制面 | 控制 SQLite | 否 |
| 编译后的站点策略与规则 | 控制面编译 | 内容寻址 Pack 文件 | 是，只读映射 |
| 生效中的 NGINX 配置 | 控制面生成，部署器安装 | `/etc/waf/nginx/active.conf`、`sites/*.conf`、历史副本 | 是，NGINX 启动/reload |
| 生效记录与漂移观测 | 控制面 | 控制 SQLite + `/__waf/status` | 否 |
| CC 与封禁运行时状态 | NGINX worker / 控制面 | 共享内存 + SQLite + `ban-state` 快照 | 是（共享内存） |
| 事件与请求证据 | `wafd logd` | `/var/lib/waf/events.db` + `/var/log/waf/events` | 否 |
| 证书私钥 | 控制面加密存储 | 控制 SQLite + 受权限文件 | 否，NGINX 只读证书文件 |
| 规则 feed/token 配置 | 控制面 | 控制 SQLite（token 加密） | 否 |
| 已应用规则包历史（最近 5 版） | 控制面 | 控制 SQLite（包、元数据与签名快照） | 否 |

控制 SQLite 是控制面意图的唯一写者；`wafd logd` 是事件 SQLite 的唯一写者；请求路径不打开任一数据库。

## 7. 故障隔离

| 故障 | 数据面行为 | 控制面行为 |
| --- | --- | --- |
| 控制面进程退出 | 继续使用当前配置与 Pack | 无法保存生效；恢复后对账 |
| 控制 SQLite 损坏或锁定 | 无影响 | 只读或拒绝保存，展示错误 |
| 部署器退出 | 当前 NGINX 继续运行 | apply 失败，不提交版本/生效记录 |
| 候选配置 `nginx -t` 失败 | 不 reload，旧配置继续 | 返回错误，不写新版本/生效记录 |
| reload 失败 | 部署器恢复旧配置与证书并重新 reload | 返回失败；恢复失败时报告 `rollback_failed` |
| 规则包验签/哈希/防回滚失败 | 不受影响 | 拒绝应用，保留旧规则并写审计 |
| 规则服务不可达或订阅过期 | 继续使用已安装规则 | 更新失败/提示过期；不删除规则 |
| GeoIP 数据库缺失或损坏 | 配置校验阶段拒绝有 GeoIP 路径的无效配置 | apply 失败；运行期查询错误按站点 `fail_mode` |
| 事件 socket 满或磁盘满 | 丢弃事件并计数，不改变 verdict | 告警；`logd` 保持存活 |
| WAF 内部错误 | 按站点 `fail_mode` 放行或返回 503 | 记录错误指标 |
| CC 共享内存耗尽 | 按站点 `fail_mode` 处理并计数 | 告警，建议扩容或调整 max keys |
| 自动封禁表满 | fail-open，不阻断请求，递增计数 | 告警，建议增大 `ban_zone_size` |

默认 `fail_mode=open`，优先保证业务可用；高安全站点可显式设为 `closed`。无论哪种模式，事件与指标都应记录降级。

## 8. 关键设计取舍

| 方案 | 结论 | 原因 |
| --- | --- | --- |
| 独立 WAF HTTP 代理串联 | 不采用 | 多一跳、Body 二次转发、TLS/客户端 IP 语义重复、可用性更差 |
| NGINX `auth_request` 调用外部 WAF | 不采用 | 每请求网络依赖；Body 检测和阻断语义难以稳定 |
| 在请求路径查询数据库或规则服务 | 不采用 | 引入同步故障域，控制面故障会影响数据面 |
| 检测核心随公开源码分发 | 不采用 | 保护闭源实现；只通过固定镜像消费已编译模块与工具 |
| 规则随镜像内置 | 不采用 | 规则需独立更新、签名与订阅窗口；公开仓库不承载规则数据 |
| 中心控制面 + 多节点 Agent | 不采用 | v0.1 聚焦单机 appliance，避免远程注册与证书分发 |
| 外部数据库集群 | 不采用 | 单机 SQLite WAL + 本地文件满足 appliance 运维，避免额外依赖 |

## 9. 技术栈

| 层 | 选择 | 说明 |
| --- | --- | --- |
| 数据面 | NGINX OSS 1.30.9 + 固定检测模块 | 不使用 NGINX Plus 私有 API；模块与 NGINX 构建匹配由基础镜像保证 |
| 控制面 | Go 1.26.12 + 标准库 HTTP + `database/sql` | 单二进制多子命令；`CGO_ENABLED=0` 构建 |
| 控制存储 | SQLite WAL | 单写者、本地文件；事件库独立 |
| 事件存储 | SQLite WAL + JSONL.zstd | 摘要列 + `payload_json`，本地归档 |
| 前端 | React 19 + Vite + TypeScript | 构建产物由 `wafd control --ui-dir` 托管 |
| GeoIP | DB-IP Lite（ip-location-db） | CC BY 4.0；镜像内嵌、可覆盖/关闭 |
| 部署 | Docker Compose host 网络单容器 | 支持 `linux/amd64` 与 `linux/arm64`；不使用 Docker Official Images |
| 发布 | `0waf/libwaf`、`0waf/libwaf-tools`、`0waf/0waf` | 固定版本与 digest 锁定；闭源组件不随源码公开 |

## 10. 非功能设计

- **低延迟**：Pack 在 NGINX master 启动/reload 时加载并共享；请求路径无数据库、网络规则服务或文件下载；事件发送非阻塞。
- **内存安全**：字段、解码输出、命中数与 Body 检测字节数均有上限；Body 流式模式只保留窗口与重叠；解码/压缩有输出上限。
- **安全边界**：控制面仅通过受保护 API 暴露管理操作；部署器仅本地 Unix socket，校验调用方 peer credentials 并由控制面校验服务端 UID 与响应 HMAC；封禁通道校验服务端 UID 与受信 NGINX master 父子关系；NGINX worker 非 root 且不属于控制面组 `waf`；证书私钥加密存储且不进入 API/事件/日志；规则包必须验签。
- **可观测性**：`/__waf/status` 与 `/__waf/metrics` 仅回环；事件由 `logd` 统一脱敏与查询；关键指标不使用规则 ID、路径、客户端 IP 等高基数标签。
- **运维可恢复**：控制面、事件库、配置、证书与规则包均可本地备份；SQLite 在线备份与完整性检查由脚本提供；配置生效失败自动回滚。
