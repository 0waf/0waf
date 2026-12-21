# 贡献指南

感谢参与 0waf。本仓库是公开的控制面、Web 控制台、部署配置与文档仓库；闭源检测核心、NGINX 检测模块与官方规则服务不在本仓库中开发。

## 公开边界

提交前请确认：

- 不提交检测核心、NGINX 模块或规则服务的源码、头文件、内部实现路径、内部函数名或私有测试；
- 不提交指向私有仓库、内部域名、本机路径或内部工具的链接与文字；
- 不提交真实漏洞规则、第三方派生规则、订阅 token、私钥、管理员密码、证书、`.mmdb`、数据库、构建产物或本地编辑器配置文件；
- 规则相关测试只使用本仓库 `rules/testdata/` 中的自研小 fixture，不引入真实规则集；
- 文档自包含，只链接本仓库路径或公开仓库（`0waf`、`waf-bench`、`0waf-site`）与公开镜像页；
- 新增或修改文档后运行 `bash scripts/check-public-boundary.sh`，确保禁止模式扫描与本地 Markdown 链接检查通过。

## 环境要求

- Go `1.26.12`（以 `go.mod` 的 `toolchain` 为准）；
- Node.js 24 与 pnpm `12.26.0`（见 `web/packageManager`）；
- Docker Engine 与 Docker Compose v2（运行容器 E2E 与构建镜像时）；
- Python 3（运行 E2E、备份恢复与运维脚本）；
- 浏览器 E2E 可选安装 Python Playwright 与 Chromium（依赖见 `tests/webui/requirements.txt`）。

公开仓库不包含 C/NGINX 源码，也不在本地编译检测模块。镜像构建通过固定版本基础镜像消费 `0waf/libwaf` 与 `0waf/libwaf-tools`。

## 真实工具获取（`LIBWAF_TOOLS_DIR`）

需要在本地运行真实 `waf-eval` / `waf-pack-check` 校验时，从 `libwaf.lock.json` 固定 digest 的 `0waf/libwaf-tools` 镜像提取二进制到仓库外的工具目录，并通过 `LIBWAF_TOOLS_DIR` 指定；开发阶段也可使用本地可用的固定版本镜像 tag。

```bash
export LIBWAF_TOOLS_DIR="${TMPDIR:-/tmp}/0waf-tools"
mkdir -p "$LIBWAF_TOOLS_DIR"
cid="$(docker create 0waf/libwaf-tools:v0.1.1)"
docker cp "$cid:/usr/local/bin/waf-eval" "$LIBWAF_TOOLS_DIR/waf-eval"
docker cp "$cid:/usr/local/bin/waf-pack-check" "$LIBWAF_TOOLS_DIR/waf-pack-check"
docker rm "$cid"
chmod 0755 "$LIBWAF_TOOLS_DIR/waf-eval" "$LIBWAF_TOOLS_DIR/waf-pack-check"
```

约定：

- 工具来自固定版本镜像，不从私有源码重新编译；
- 在要求真实工具的发布/验收环境中缺失工具应直接失败；本地未配置时，依赖真实工具的测试必须显式输出 `SKIP`，不能伪装为通过；
- 显式设置但缺少可执行工具的 `LIBWAF_TOOLS_DIR` 直接失败；`pkg/wafeval` 真实工具测试从 `LIBWAF_TOOLS_DIR/waf-eval`（或 PATH）查找；
- Phase 0 在未设置 `LIBWAF_TOOLS_DIR` 时，会尝试从本地固定 `0waf/libwaf-tools:v0.1.1` 镜像提取（可用 `LIBWAF_TOOLS_IMAGE` 覆盖）；都没有时本地显式 `SKIP`，要求真实工具的验收环境失败。公开仓库基础 CI 不依赖该镜像。

## 开发与测试命令

### 统一验收与依赖检查

```bash
python3 scripts/acceptance.py --help
python3 scripts/acceptance.py --quick
bash scripts/check-dependencies.sh
```

`acceptance.py --quick` 覆盖 Go、Python E2E harness 单测、rules（如存在）、备份恢复、公开边界与 Web 构建/测试/类型检查；完整模式额外运行 race、Go fuzz smoke 与 E2E 脚本。缺少 Docker/pnpm/真实工具时对应项显式 `SKIP`。

`scripts/check-dependencies.sh` 默认要求 `govulncheck` 可执行并运行漏洞扫描，缺失即失败；CI 与发布任务会安装固定版本 `golang.org/x/vuln/cmd/govulncheck@v1.11.0` 并通过 `--require-govulncheck` 执行。本地无工具时可显式传 `--allow-missing-govulncheck`。

### Go

```bash
go test -count=1 ./...
go vet ./...
CGO_ENABLED=0 go build ./...
go mod verify
```

需要竞态检查时可运行：

```bash
go test -race -count=1 ./...
```

### Web 控制台

```bash
cd web
pnpm install --frozen-lockfile
pnpm test
pnpm typecheck
pnpm build
```

开发服务器与 API 代理配置见 [web/README.md](web/README.md)。

### 公开边界与文档

```bash
bash scripts/check-public-boundary.sh
```

该脚本扫描所有跟踪的文本文件中的禁止模式，并检查 Markdown 相对链接目标是否存在。修改 `docs/`、`README.md` 或 `deploy/README.md` 后必须运行。

### 跨仓库契约与 CI

- `.github/workflows/ci.yml` 运行 Go 测试/vet/build、Python harness 单测、依赖与公开边界检查，以及 Web 测试/类型检查和构建；CI 不访问私有镜像；
- 从固定版本的 `0waf/libwaf-tools` 或 `0waf/libwaf` 镜像校验 common detector 清单与 `rules/common-display.json` 一致：

```bash
python3 scripts/check-libwaf-contract.py --image 0waf/libwaf-tools:v0.1.1
```

- 真实镜像构建、固定 digest 锁文件与跨仓库规则包导入验收在具备固定基础镜像/工具镜像的发布或本地环境执行。

### 容器与 E2E

```bash
docker compose config
docker build -f docker/Dockerfile -t 0waf:latest .
python3 scripts/e2e-phase0.py
python3 scripts/e2e-docker.py --require
python3 scripts/e2e-geoip.py --require
python3 scripts/e2e-events.py --require
python3 scripts/e2e-real-deploy.py --require
python3 scripts/e2e-reload-failure.py --require
```

部分脚本依赖 Docker 与固定基础镜像；缺少条件时必须输出明确 `SKIP`，带 `--require` 时失败。完整测试分层与脚本说明见 [tests/README.md](tests/README.md)。

### 运维脚本

```bash
bash tests/ops/backup_restore.sh
bash scripts/ops-drill.sh
```

## 提交与 Pull Request 约定

- 提交信息使用简洁的 Conventional Commits 风格，例如 `docs(0waf): ...`、`fix(control): ...`、`feat(web): ...`、`test(e2e): ...`；
- 每个 PR 聚焦一个明确目标，避免混入无关重构或格式化改动；
- 变更公共配置、API、Pack、事件 schema、指标或部署行为时，同步更新对应文档与测试；
- PR 描述中说明变更内容、影响范围、已实际运行的验证命令与结果；未运行或跳过的检查必须明确写出；
- 破坏性变更需说明迁移方式与回滚方式；
- 不要提交密钥、token、真实证书、`.mmdb`、SQLite 数据库、构建产物或本地缓存；
- 安全问题不要通过公开 PR/Issue 披露，请先阅读 [SECURITY.md](SECURITY.md)。

## 文档与许可

- 公开代码与文档采用 [Apache License 2.0](LICENSE)；
- 名称与标识使用遵循 [TRADEMARK.md](TRADEMARK.md)；
- 文档索引见 [docs/README.md](docs/README.md)，部署手册见 [deploy/README.md](deploy/README.md)。
