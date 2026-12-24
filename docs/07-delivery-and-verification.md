# 07 交付与验证

本文定义 0waf 公开仓库的交付原则、验证依赖、测试命令、验证矩阵与发布门禁。当前状态、固定契约与已知边界以 [09-current-state-and-contracts.md](09-current-state-and-contracts.md) 为准，测试脚本细节见 [tests/README.md](../tests/README.md)。

## 1. 交付原则

- 交付物必须可运行、可回滚；公开仓库不包含闭源检测核心、NGINX 模块或真实规则数据；
- 版本、配置、Pack v2、事件 schema、API 与规则包均显式版本化；
- 发布镜像使用固定版本基础镜像与不可变 tag/digest；不把 `latest` 用做生产固定版本；
- 规则包必须通过签名、哈希、`sequence` 与兼容性验证；失败保留旧规则；
- 不把离线评估、单次基准或合成数据当作在线 SLO；
- 只有实际执行过的检查才能计为通过；`SKIP` 不计为 `PASS`，不伪造通过结果；
- 必须同时验证功能正确性、失败回滚、公开边界与文档链接，而不是只看检出率。

## 2. 验证依赖链

```text
公开仓库（0waf）
  ├─ Go 控制面 / 策略 / Pack 编译 / 部署器 / logd / API 测试
  ├─ Web 控制台单元测试、类型检查与生产构建
  ├─ 公开边界与 Markdown 本地链接检查
  ├─ 固定版本 0waf/libwaf + 0waf/libwaf-tools 基础镜像
  │    └─ 构建 0waf/0waf 镜像
  ├─ 容器 E2E（生效/回滚/事件/封禁/拦截页/GeoIP/磁盘/浏览器）
  └─ 官方规则服务（v0.1 消费契约）→ 签名 feed / 离线规则包 → 0waf 导入与回滚
```

跨仓库验证边界：

- `libwaf` 的单元、ASan/UBSan、fuzz、静态链接与 strip 由闭源仓库发布流程验证，公开仓库只消费固定镜像；
- 规则服务的规则维护、签名、订阅权限与发版由官方托管服务流程验证，公开仓库验证消费契约；
- 四目标对比基准由公开 `waf-bench` 仓库运行与审核，公开官网只导入完整四目标正式报告；
- 公开仓库使用自研小规则 fixture（`rules/testdata/`）验证规则加载、覆盖、冲突与空目录行为，不提交真实规则集或第三方语料。

## 3. 环境与工具

### 3.1 基础工具链

- Go `1.26.12`（`go.mod` 的 `toolchain`）；
- Node.js 24 + pnpm `12.26.0`；
- Docker Engine + Docker Compose v2（容器构建与 E2E）；
- Python 3（E2E、备份恢复、运维演练）；
- Bash 与 `git`。

### 3.2 真实检测工具

公开仓库不编译检测工具。依赖真实 `waf-eval` / `waf-pack-check` 的验证从固定版本 `0waf/libwaf-tools` 镜像提取到仓库外目录，并通过 `LIBWAF_TOOLS_DIR` 指定：

```bash
export LIBWAF_TOOLS_DIR="${TMPDIR:-/tmp}/0waf-tools"
mkdir -p "$LIBWAF_TOOLS_DIR"
cid="$(docker create 0waf/libwaf-tools:v0.1.3)"
docker cp "$cid:/usr/local/bin/waf-eval" "$LIBWAF_TOOLS_DIR/waf-eval"
docker cp "$cid:/usr/local/bin/waf-pack-check" "$LIBWAF_TOOLS_DIR/waf-pack-check"
docker rm "$cid"
chmod 0755 "$LIBWAF_TOOLS_DIR/waf-eval" "$LIBWAF_TOOLS_DIR/waf-pack-check"
```

约定：

- 正式发布流程必须固定镜像 digest（见 `libwaf.lock.json` 目标机制），真实工具缺失即失败；公开仓库基础 CI 不运行依赖固定镜像的检查；
- 本地未安装真实工具时，工具相关测试必须明确输出 `SKIP`，不能伪装为通过；
- 真实 `waf-eval` 测试通过 `LIBWAF_TOOLS_DIR/waf-eval`（或 PATH）查找；显式设置无效的 `LIBWAF_TOOLS_DIR` 直接失败；
- Phase 0 优先使用 `LIBWAF_TOOLS_DIR`；未设置时若本地存在固定 `0waf/libwaf-tools:v0.1.3` 镜像会自动提取（可用 `LIBWAF_TOOLS_IMAGE` 覆盖），否则本地显式 `SKIP`；要求真实工具的验收/发布环境缺失失败。

## 4. 验证命令

### 4.1 核心本地检查

```bash
# 公开仓库核心验收（无 Docker/pnpm/真实工具时显式 SKIP）
python3 scripts/acceptance.py --help
python3 scripts/acceptance.py --quick

# Go
go test -count=1 ./...
go vet ./...
CGO_ENABLED=0 go build ./...
go mod verify

# 需要竞态检查时
go test -race -count=1 ./...

# Web 控制台
cd web
pnpm install --frozen-lockfile
pnpm test
pnpm typecheck
pnpm build
cd ..

# 公开边界与文档本地链接
bash scripts/check-public-boundary.sh

# Docker Hub 仓库描述与 Overview 元数据
python3 scripts/sync-dockerhub.py --dry-run

# 依赖与漏洞检查（无 SBOM 依赖）
bash scripts/check-dependencies.sh

# 备份恢复与运维演练
bash tests/ops/backup_restore.sh
bash scripts/ops-drill.sh
```

### 4.2 容器构建与 E2E

容器构建需要能够访问或加载固定版本 `0waf/libwaf:v0.1.3` 与 `0waf/libwaf-tools:v0.1.3`：

```bash
docker compose config
docker build -f docker/Dockerfile -t 0waf:latest .

python3 scripts/e2e-phase0.py --require
python3 scripts/e2e-docker.py --require
python3 scripts/e2e-events.py --require
python3 scripts/e2e-overview.py --require
python3 scripts/e2e-real-deploy.py --require
python3 scripts/e2e-site-options.py --require
python3 scripts/e2e-reload-failure.py --require
python3 scripts/e2e-geoip.py --require
python3 scripts/e2e-ban.py --require
python3 scripts/e2e-block-page.py --require
python3 scripts/e2e-disk-full.py --require
python3 scripts/e2e-render-deploy.py --require
python3 scripts/e2e-syslog.py --require
```

说明：

- 未设置 `WAF_E2E_IMAGE` 时，脚本会用 `docker/Dockerfile` 构建 appliance 镜像；可通过 `WAF_E2E_IMAGE` 复用已构建的镜像；
- 缺少 Docker/Compose/Browser 时，脚本输出显式 `SKIP` 并以 0 退出；带 `--require` 时转为失败；
- 显式提供错误的浏览器或 GeoIP 数据库路径必须失败，不得退化为 `SKIP`；
- 容器 E2E 使用 `rules/testdata/` 自研测试规则包与自研自定义规则，不依赖 101 条内置漏洞规则，也不使用旧 C 构建目标；
- Phase 0 的真实工具查找规则见 3.2：本地缺少工具时显式 `SKIP`，显式配置无效或要求真实工具的验收环境失败。

### 4.3 浏览器 E2E（可选）

```bash
python3 -m pip install -r tests/webui/requirements.txt
python3 -m playwright install chromium
python3 scripts/e2e-web-ui.py --require
```

宿主机可通过 `CHROME_BIN` 或 `--chrome-bin` 指定 Chromium；显式指定但不可用时脚本必须失败。

### 4.4 Python harness 单元测试

```bash
python3 -m unittest discover -s tests/e2e -p 'test_*.py'
```

### 4.5 依赖检查

```bash
bash scripts/check-dependencies.sh
```

脚本检查当前 Go 版本、`go mod verify`、`go list -m all` 模块摘要，并运行 `govulncheck ./...`（使用 `WAF_GOVULNCHECK` 或 PATH）。缺少 `govulncheck` 默认直接失败；CI 与发布任务安装固定版本 `golang.org/x/vuln/cmd/govulncheck@v1.11.0` 并执行 `--require-govulncheck`。仅本地无工具时可显式加 `--allow-missing-govulncheck` 输出显式 `SKIP`。公开仓库不做自动 SBOM。

`docker/Dockerfile` 的基础镜像（Node、Go、Debian）固定到核验过的 OCI index digest，`.github/workflows/` 的 GitHub Actions 固定到完整 commit SHA；升级时必须显式更新并重新核验。`govulncheck` 版本、基础镜像 digest 与 Actions SHA 均为随仓库维护的供应链基线。

## 5. 验证矩阵

| 层 | 验证内容 | 预期结果 |
| --- | --- | --- |
| 公开边界 | `scripts/check-public-boundary.sh` 扫描禁止模式与 Markdown 本地链接 | 退出码 0；无私有路径、内部域名、私有仓库链接、旧 GeoIP 路径或泄露规则数据 |
| Go 单元/集成 | 领域模型、策略、Pack v2、规则目录、NGINX 配置渲染、部署器、API、认证、证书、事件、封禁、存储 | `go test -count=1 ./...`、`go vet ./...`、`CGO_ENABLED=0 go build ./...` 通过 |
| Web | 组件行为、认证、策略/站点/拦截页/事件/封禁/证书页面、总览图表/范围/下钻/空错状态与真实流量采样展示 | `pnpm test`、`pnpm typecheck`、`pnpm build` 通过 |
| 配置契约 | `deploy/waf.yaml.example` 严格加载、Prometheus 抓取与告警规则校验 | Go 测试通过；Prometheus 规则不引用禁止标签 |
| 备份/运维 | SQLite 在线备份、manifest 哈希、恢复校验、deployer 不可用、logd 磁盘压力 | `tests/ops/backup_restore.sh`、`scripts/ops-drill.sh` 非跳过项通过 |
| 容器基础 | 镜像构建、host 网络启动、首次密码、登录、监听器/站点立即生效、事件与重启持久化 | `scripts/e2e-docker.py --require` 通过 |
| 配置生效与回滚 | 多站点、证书轮换、整体回滚、reload 失败恢复、漂移观测 | `e2e-real-deploy.py --require`、`e2e-reload-failure.py --require` 通过 |
| 站点请求头与 Body 上限 | 默认/自定义 `request_headers` 实际转发与防伪造、默认 `client_max_body_size` 跟随 `waf_body_stream_limit`、`client_max_body_size 0` 放行大 Body、有限上限 413、API 保留头校验 | `e2e-site-options.py --require` 与 Web 测试通过 |
| 事件 | 事件产生、查询、脱敏、导出、统计、归档分页/下载、保留设置、存储与磁盘压力 | `e2e-events.py --require`、`e2e-disk-full.py --require` 通过 |
| 真实流量采样与总览 | 环回 `/__waf/metrics` 解析与增量/重置、`traffic_buckets` 聚合与保留、`GET /api/v1/traffic/stats` 契约、总览 KPI/趋势/风险/下钻与空/错状态 | Go/前端单测通过；容器内总览/采样 smoke 与 E2E 通过（无外部网络依赖） |
| GeoIP | 默认 DB-IP Lite、覆盖/关闭、国家策略、坏/缺失数据库失败 | `e2e-geoip.py --require` 通过（需有效 MMDB；错误路径按失败处理） |
| 封禁 | 手动/自动策略、热更新无 reload、分档、作用域、白名单优先级、重启持久化 | `e2e-ban.py --require` 通过 |
| 拦截页面 | 默认/封禁/CC 场景、状态码、CSP/安全头、HEAD、observe 与回滚 | `e2e-block-page.py --require` 与 Web 测试通过 |
| 日志外发 | Syslog TLS CA 校验与显式跳过校验、默认仅 WAF 事件、UI/API 覆盖与恢复、审计/运维/NGINX 日志脱敏、故障隔离 | `e2e-syslog.py --require` 与 Web 测试通过 |
| 浏览器 | 登录、站点/策略编辑、拦截页面、历史版本、事件/归档/保留设置/封禁、系统页 | `e2e-web-ui.py --require` 通过（需 Playwright/Chromium） |
| 规则更新（后端） | 首次空规则启动、在线签名 feed、token 加密/清除、首次/定时/手动检查、验签/防回滚/失败保留、离线 `rule-catalog` 导入、最近 5 版回滚 | 公开仓库 Go 测试覆盖；E2E 使用自研测试规则包与自定义规则；真实规则服务集成在发布流程验收 |
| 规则工具（可选） | `waf-eval` / `waf-pack-check` 从固定工具镜像加载 Pack 并评估请求 | 配置 `LIBWAF_TOOLS_DIR` 或本地固定 `0waf/libwaf-tools:v0.1.3` 镜像时通过；本地缺失显式 `SKIP`，要求真实工具的环境缺失失败（公开仓库基础 CI 不依赖该镜像） |

## 6. 安全测试矩阵

至少覆盖以下主题：

- SQLi、XSS、RCE/代码执行、路径穿越/文件包含、反序列化、SSTI、上传、SSRF、Scanner、Protocol、LDAP；
- 编码与双重编码、HTML/Unicode/Base64/Hex、压缩、JSON 字符串、跨窗口与尾部窗口；
- Body 超限、慢速 Body、chunked、Content-Length/Transfer-Encoding 冲突（由 NGINX 处理）；
- `stream_forward=off` 下上游 0 前缀证明，`stream_forward=on` 下已转发字节记录；
- 白名单绕过位、XFF 欺骗、IPv4-mapped IPv6、过期规则、手动封禁优先与 `bypass_ban` 站点隔离；
- CC 阈值/窗口边界、多 worker 计数、共享内存耗尽；
- GeoIP 缺失/损坏数据库、未知国家、block/observe；
- 例外按规则/族、路径、方法、CIDR、过期的匹配与审计；
- 控制面 CSRF、会话固定/过期/撤销、越权访问、路径穿越、SQL 注入、敏感字段脱敏、证书/私钥不泄露；
- 规则包签名错误、哈希不符、`sequence` 回滚、未知 `key_id`、移除被引用规则 ID、空规则与订阅过期；
- 事件伪造/超限/截断、磁盘满、事件 socket 不可用、日志脱敏；
- Syslog 外发脱敏（事件/审计/运维/NGINX 错误行）、TLS 校验证书与显式跳过校验告警、内部 socket 权限隔离、目标不可达不影响本地事件与 WAF 判定；
- 配置 `nginx -t` 失败、reload 失败回滚、部署器失联、漂移检测、备份恢复。

## 7. 发布门禁

发布 `v0.1.10` 前至少满足：

1. 公开边界检查通过，且文档中无私有仓库链接、内部地址、旧 GeoIP 路径或限制再分发的旧文案；
2. Go 测试、`go vet`、静态构建、Web 测试/类型检查/构建全部通过；
3. 配置示例、Prometheus 抓取与告警规则校验通过；
4. 备份/恢复与运维演练的非跳过项通过；
5. 使用固定版本基础镜像构建 `0waf/0waf`，确认镜像内无 `libwaf.so`、无检测核心源码/头文件、包含 GeoIP 归属声明与 `waf-eval`；
6. 容器 E2E 覆盖启动/健康、首次登录、监听器/站点生效、攻击阻断、事件、回滚、GeoIP、封禁与拦截页面；
7. 规则更新链路按 v0.1 契约完成集成验收：首次空规则启动、feed 拉取/离线导入、Ed25519 验签、`sequence` 防回滚、失败保留旧规则、移除被引用 ID 拒绝、最近 5 版手动回滚、订阅失效不删规则；
8. 验证记录明确列出实际运行的命令、版本、镜像 tag/digest 与仍存在的已知限制；`SKIP` 不计为 `PASS`；
9. 闭源组件与官方服务的 EULA/第三方声明完成法务复核并随发布物提供。
10. 发布工作流在推送镜像后同步 Docker Hub 仓库描述与 Overview（来源为 `docker/dockerhub.json` 与
    `docker/DOCKERHUB.md`），CI 使用 `python3 scripts/sync-dockerhub.py --dry-run` 校验元数据。

## 8. 当前迁移项与验证限制

当前公开仓库快照中以下项目应明确区分，不应被误当作已通过验证：

- 规则更新已实现（在线签名 feed、定时/手动检查、token 加密、防回滚、最近 5 版回滚、Web 控制台规则更新页，以及 `/api/v1/rule-catalog` 对最小规则包与签名 feed 规则包的离线导入）；`libwaf.lock.json` 固定基础与工具镜像 digest（CI 校验），发布构建通过 `WAF_RULE_FEED_DEFAULT_PUBLIC_KEY` 注入官方公钥；公开源码构建未注入时在线与签名离线导入验签 fail-closed，无签名最小规则包离线导入仍可用；
- 统一验收、依赖检查、Phase 0 与 Go fuzz 脚本已迁移到公开仓库当前验证，不再依赖 C 构建、SBOM、性能、语料或规则服务；真实 `waf-eval`/`waf-pack-check` 通过 `LIBWAF_TOOLS_DIR` 或本地固定 `0waf/libwaf-tools:v0.1.3` 提供，发布/真实工具验收流程必须提供，本地缺失显式 `SKIP`；公开仓库基础 CI 只运行无外部工具的门禁；
- 当前不要求公开仓库执行闭源检测核心的单元、sanitizer、fuzz 或语料回归；这些由闭源组件发布流程负责，公开仓库只验证固定镜像契约与消费行为；
- 公开仓库不收集或提交真实规则集、第三方语料、第三方镜像或安装包；
- 长期生产运行、真实流量容量、在线 SLO 与 HA 不在 v0.1 验证范围内。

所有验证命令和结果应在发布说明或 PR 描述中如实记录，任何未运行项都应明确标注原因。
