# 测试说明

本目录包含公开仓库的 E2E 场景、运维测试、GeoIP 脚本测试、渲染 fixture 与 Web 浏览器测试辅助。测试不包含闭源检测核心源码、真实规则集或第三方语料；涉及真实规则工具的验证从固定版本 `0waf/libwaf-tools` 镜像获取。

## 基本约定

- 只有实际通过的检查才计为 `PASS`；条件不满足时脚本输出显式 `SKIP`，退出码 0；
- 带 `--require` 时，缺失 Docker/Compose/浏览器等前置条件转为失败；
- 显式提供的无效路径（如错误的 GeoIP 数据库或浏览器路径）必须直接失败，不得退化为 `SKIP`；
- 测试使用自研小规则 fixture（`rules/testdata/`）与自研策略 fixture，不提交真实漏洞规则或第三方语料；
- 所有 E2E 与临时文件尽量写入临时目录，运行后清理，不修改仓库或宿主机系统状态。

## 统一验收与依赖检查

```bash
python3 scripts/acceptance.py --help
python3 scripts/acceptance.py --quick
bash scripts/check-dependencies.sh
```

- `scripts/acceptance.py --quick` 覆盖 Go test/vet/build、Python E2E harness 单测、rules 校验/测试（如存在）、公开边界检查、备份/恢复测试与 Web `pnpm install/build/test/typecheck`；缺少 pnpm 时显式 `SKIP`；
- 完整模式（不带 `--quick`）额外运行 Go race、Go fuzz smoke 与全部 E2E 脚本；缺少 Docker 的 E2E 输出显式 `SKIP`；
- `scripts/check-dependencies.sh` 检查 Go 版本、`go mod verify`、`go list -m all` 并运行 `govulncheck`；缺失工具默认失败，仅本地可显式 `--allow-missing-govulncheck` 输出 `SKIP`，不依赖 SBOM。

## Go 测试

```bash
go test -count=1 ./...
go vet ./...
CGO_ENABLED=0 go build ./...
go mod verify
```

需要竞态检查时：

```bash
go test -race -count=1 ./...
```

覆盖范围包括：

- `internal/api`、`internal/store`、`internal/auth`、`internal/rulefeed`：控制面 API、认证、CSRF、审计、站点/监听器/证书/规则 feed/封禁/事件查询；
- `internal/nginxconf`、`internal/publish`、`internal/deployer`、`pkg/pack`、`pkg/policy`、`pkg/rulecatalog`、`pkg/ruleconfig`：配置渲染、Pack v2、规则目录、部署器事务与回滚；
- `internal/logd`、`internal/blockpage`、`internal/certificate`、`internal/config`、`internal/webui`：事件校验/脱敏/查询、拦截页面、证书、严格配置与静态资源托管；
- `pkg/ban`、`pkg/banadmin`、`pkg/wafeval`：封禁策略/同步协议与 `waf-eval` 调用封装；
- `tests/ops`、`tests/geoip`、`tests/renderfixture`、`tests/webui`：配置示例、Prometheus 规则、备份/运维脚本、脚本帮助与 `SKIP` 语义、渲染 fixture、浏览器 E2E 包装检查。

`pkg/wafeval` 中的真实工具测试从 `LIBWAF_TOOLS_DIR/waf-eval`（或 PATH）查找工具；显式设置无效路径会失败，本地未配置时显式跳过，正式发布流程必须提供固定版本工具；公开仓库基础 CI 不运行依赖该镜像的检查。

## Web 测试

```bash
cd web
pnpm install --frozen-lockfile
pnpm test
pnpm typecheck
pnpm build
```

测试使用 Vitest + Testing Library，覆盖认证、站点/策略/拦截页面/证书/事件/封禁/审计/系统页与 API 客户端。详见 [web/README.md](../web/README.md)。

## 真实检测工具（`LIBWAF_TOOLS_DIR`）

公开仓库不编译 `waf-eval` / `waf-pack-check`。需要真实工具时，从固定版本工具镜像提取到仓库外目录：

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

- 正式发布流程必须使用固定镜像 digest（由 `libwaf.lock.json` 锁定），真实工具缺失即失败；公开仓库基础 CI 只运行无外部工具的门禁；
- 本地未配置工具时，依赖真实工具的测试应显式 `SKIP`，不能伪装为通过；
- 显式设置但缺少可执行工具的 `LIBWAF_TOOLS_DIR` 直接失败；
- Phase 0 未设置 `LIBWAF_TOOLS_DIR` 时，若本地存在固定 `0waf/libwaf-tools:v0.1.3` 镜像会自动提取 `waf-eval`/`waf-pack-check`（可用 `LIBWAF_TOOLS_IMAGE` 覆盖）；本地镜像也不存在时显式 `SKIP`，要求真实工具的验收环境失败。

## 运维与备份测试

```bash
bash tests/ops/backup_restore.sh
bash scripts/test-backup-restore.sh
bash scripts/ops-drill.sh
bash scripts/ops-drill.sh --only deployer-down
```

- `tests/ops/backup_restore.sh` 是 `scripts/test-backup-restore.sh` 的包装；
- 备份恢复测试在临时目录中检查 SQLite 在线备份、manifest、哈希、模式、路径穿越/符号链接拒绝、恢复与完整性校验；
- `scripts/ops-drill.sh` 运行非破坏性运维演练：`upgrade-rollback`、`deployer-down`、`logd-disk-pressure`；
- 演练不修改 `/etc`、`/var/lib`、`/run`、宿主机服务或仓库；无法可靠模拟的情况输出显式 `SKIP`。

## 容器 E2E

所有容器 E2E 需要 Docker Engine、Docker Compose v2 与可用的固定基础镜像。未设置 `WAF_E2E_IMAGE` 时，脚本会从 `docker/Dockerfile` 构建 appliance 镜像。

| 脚本 | 覆盖范围 |
| --- | --- |
| `scripts/e2e-phase0.py` | 无内置规则 `wafd pack --policy --out`、`waf-pack-check`/`waf-eval`（工具可用时）、容器内 NGINX enforce/observe/body smoke |
| `scripts/e2e-docker.py` | 实时 Compose host 网络：构建/启动/健康、首次登录、监听器/站点即时生效、自研测试规则包导入、自定义规则校验/在线测试与 HTTP 命中、事件、重启持久化与清理 |
| `scripts/e2e-events.py` | 事件生成、查询、脱敏证据、归档分页/下载、保留设置热应用与重启持久化 |
| `scripts/e2e-overview.py` | 真实请求流量采样（环回 `/__waf/metrics` → `control.db` 分钟桶 → `/api/v1/traffic/stats`）、事件统计 `previous`/`by_site`、总览 KPI/图表/风险/时间范围切换/数据表与浏览器渲染（含可选 `--screenshot-dir` 截图） |
| `scripts/e2e-real-deploy.py` | 多站点、证书、HTTP/HTTPS、整体回滚、漂移与真实部署链路 |
| `scripts/e2e-site-options.py` | 站点请求头默认/自定义配置与防伪造转发、`client_max_body_size` 与 `waf_body_stream_limit` 拆分（默认跟随、0 不限制、有限值 413、API 校验） |
| `scripts/e2e-reload-failure.py` | reload 失败注入、自动恢复与观察状态 |
| `scripts/e2e-geoip.py` | 默认 DB-IP Lite、`WAF_GEOIP_DB` 覆盖/关闭、未知国家、坏/缺失数据库失败；可通过 `--geoip-db`/`GEOIP_DB` 指定数据库 |
| `scripts/e2e-ban.py` | 默认关闭、手动/自动封禁、热更新无 reload、分档、作用域、白名单优先级、持久化与指标/事件/审计 |
| `scripts/e2e-block-page.py` | 全局/站点拦截页、场景回退、状态码、安全头/CSP、HEAD、observe 与 custom_config 边界、页面校验失败回滚 |
| `scripts/e2e-disk-full.py` | 容器内私有 tmpfs 满盘、logd 存活、恢复与事件数据库完整性 |
| `scripts/e2e-syslog.py` | TLS Syslog 外发：CA 校验与显式跳过校验、默认仅 WAF 事件、UI/API 覆盖与恢复、审计/运维/NGINX 日志与脱敏、故障隔离 |
| `scripts/e2e-web-ui.py` | 宿主机 Python Playwright 驱动真实浏览器验证控制台（含站点请求头与客户端请求体上限表单、攻击日志归档下载与保留设置；需额外安装 Playwright/Chromium） |
| `scripts/e2e-render-deploy.py` | 配置渲染与包装器、deployer fake-runner 的成功/失败/回滚路径，以及容器内 NGINX 渲染验证 |

运行示例：

```bash
python3 scripts/e2e-docker.py --require
python3 scripts/e2e-geoip.py --require
python3 scripts/e2e-syslog.py --require
WAF_E2E_IMAGE=0waf:latest python3 scripts/e2e-real-deploy.py --require
```

缺少 Docker 时，不带 `--require` 会打印 `SKIP` 并以 0 退出；带 `--require` 会失败。`SKIP` 不计为通过。

## 浏览器 E2E 依赖

```bash
python3 -m pip install -r tests/webui/requirements.txt
python3 -m playwright install chromium
```

可用 `CHROME_BIN` 或 `--chrome-bin` 指定浏览器；显式指定但不可用时必须失败。

## 公开边界检查与 Python harness 单元测试

```bash
bash scripts/check-public-boundary.sh
python3 -m unittest discover -s tests/e2e -p 'test_*.py'
```

`scripts/check-public-boundary.sh` 扫描所有跟踪文本文件的禁止模式，并检查 Markdown 相对链接目标是否存在；外部 `http(s)` 链接不做网络请求。

## 当前迁移状态与验证限制

- `scripts/acceptance.py`、`scripts/check-dependencies.sh`、Phase 0 与 `scripts/fuzz-smoke.sh` 已迁移到公开仓库当前有效验证，不引用 C/ASan、SBOM、性能、语料、`rules/catalog.json` 或规则服务场景；
- 规则相关 E2E 使用 `rules/testdata/rule-package.json` 自研测试规则包与自研自定义规则，不依赖 101 条内置漏洞规则；
- `scripts/fuzz-smoke.sh` 为纯 Go fuzz smoke（当前目标 `FuzzRenderHTTPBody`），不写仓库产物；
- 规则 feed 后端、定时检查、回滚 API、Web 控制台规则更新页面（`/rule-feed`）、签名离线规则包导入、`libwaf.lock.json` digest 锁定与发布构建默认公钥注入已实现；测试不把未在本机执行的发布镜像 E2E 计为已通过；
- 日志外发（`/syslog`）、`WAF_SYSLOG_*` 接线、审计/运维日志汇聚与 `scripts/e2e-syslog.py` 已实现；TLS 默认校验，显式 `insecure_skip_verify` 开启时 UI/日志告警；
- 当前发布验证以 [CONTRIBUTING.md](../CONTRIBUTING.md) 与 [docs/07-delivery-and-verification.md](../docs/07-delivery-and-verification.md) 为准，`SKIP` 不计为通过。

## 相关文档

- [docs/07-delivery-and-verification.md](../docs/07-delivery-and-verification.md)：验证矩阵与发布门禁；
- [deploy/README.md](../deploy/README.md)：部署与运维；
- [web/README.md](../web/README.md)：控制台开发与浏览器测试；
- [CONTRIBUTING.md](../CONTRIBUTING.md)：贡献流程与检查命令。
