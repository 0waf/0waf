# 0waf Web 控制台

本目录是 0waf 的 React + Vite + TypeScript 控制台（`waf-web-console`）。生产构建产物由 Go 控制面 `wafd control --ui-dir /usr/share/waf/web` 直接托管，不依赖独立前端服务器。

## 环境要求

- Node.js 24+；
- pnpm `12.26.0`（见 `package.json` 的 `packageManager`）。

## 本地开发

```bash
cd web
pnpm install --frozen-lockfile
cp .env.example .env.local
pnpm dev
```

`.env.example` 提供以下开发变量：

| 变量 | 说明 |
| --- | --- |
| `VITE_API_BASE_URL` | 浏览器访问的 API 前缀，默认 `/api/v1` |
| `VITE_API_HEALTH_URL` | 可选显式健康检查 URL；省略时由 API 前缀推导 `/healthz` |
| `VITE_API_PROXY_TARGET` | Vite 开发代理目标，默认 `http://127.0.0.1:8443` |

本地开发通常先启动后端控制面（`wafd control` 或 Compose 容器），再让 Vite 代理 `/api` 与 `/healthz` 到后端。

## 构建与测试

```bash
pnpm test        # Vitest + Testing Library 组件测试
pnpm typecheck   # TypeScript 项目检查
pnpm build       # tsc -b && vite build，输出到 dist/
pnpm preview     # 本地预览生产构建
```

生产构建只连接真实 API，不提供 mock fallback。镜像构建会把 `web/dist/` 复制到运行镜像的 `/usr/share/waf/web`；控制面优先处理 `/api` 与 `/healthz`，其余路径按静态资源与 SPA 回退规则托管。

## 页面与功能

控制台使用中文产品文案，主要页面包括：

- **登录**：单管理员会话登录、退出与 CSRF token 获取；
- **总览**：支持近 24 小时/7 天/30 天切换；展示真实请求与拦截趋势（环回指标采样）、请求处置构成、攻击事件趋势、攻击类型/检测阶段/高频规则、站点防护态势、证书/封禁/规则/日志外发资源与待处理风险，并可跳转筛选后的攻击日志或对应管理页；
- **防护站点**：基础配置、防护策略、拦截页面、高级配置、历史版本与整站回滚；
- **监听器**：HTTP/HTTPS、绑定地址、端口、HTTP/2 的创建与维护；
- **防护策略**：全局默认防护策略与全局自定义漏洞规则库；
- **拦截页面**：全局默认/封禁/CC 静态 HTML、默认模板、启用开关与沙箱预览；
- **证书**：PEM 证书导入、详情、轮换、重新物化与外部 API Key；
- **攻击日志**：事件过滤、总量显示、紧凑导出入口与详情、脱敏请求证据/命中证据、添加例外/白名单与一键封禁；`JSONL.zst` 归档文件分页列表与下载；事件库/归档保留天数配置；
- **封禁管理**：手动封禁列表、生效中的自动封禁（含开始/到期时间与倒计时）、自动封禁策略与解封；
- **审计日志**：总量显示、查询与中文翻译导出；
- **日志外发**：`/syslog` 配置 UDP/TCP/TLS syslog 目标、TLS 文件路径与显式跳过校验、WAF 事件/审计/运维来源开关与运维级别、高级队列参数；展示连接状态与各来源发送/失败/丢弃计数，支持测试发送、保存并实时应用与恢复配置文件默认；
- **系统状态**：控制面、存储、事件、规则、证书、认证、审计、日志外发与部署器状态/漂移；
- **规则更新**：规则源、订阅 token、手动检查、离线导入（最小规则包或签名 feed 规则包）、历史版本与确认回滚（`/rule-feed`）。

## 代码结构

```text
src/
├── api/            # API client、传输层、端点与类型
├── auth/           # 会话与登录状态
├── components/     # 通用组件、站点/策略/证书/事件等表单与面板
├── hooks/          # 异步数据、分页、草稿与导出
├── lib/            # 策略/展示/校验/查询等纯函数
├── pages/          # 页面级组件
├── state/          # Toast 等 UI 状态
├── styles/         # 全局、表单、页面与策略样式
└── test/           # 测试 fixture 与 HTTP 测试工具
```

控制面 API 契约见 [docs/04-go-control-plane.md](../docs/04-go-control-plane.md)。修改界面交互或请求字段时，应同时更新对应测试与文档。

## 浏览器 E2E

浏览器端到端测试由宿主机 Python Playwright 驱动，针对真实容器化控制面运行：

```bash
python3 -m pip install -r tests/webui/requirements.txt
python3 -m playwright install chromium
python3 scripts/e2e-web-ui.py --require
```

可用环境变量或参数：

- `CHROME_BIN` 或 `--chrome-bin <path>`：显式指定浏览器；显式指定但不可用时必须失败；
- `WEB_UI_PORT` 或 `--port <port>`：指定端口；
- `PLAYWRIGHT_BROWSERS_PATH`：Playwright 浏览器目录；
- `--require`：Docker 或浏览器依赖缺失时返回失败，而不是 `SKIP`。

缺少 Docker、Playwright 或 Chromium 时，脚本输出明确 `SKIP` 并以 0 退出；`SKIP` 不计为 `PASS`。

## 公开边界与安全

- 不提交 `node_modules/`、`dist/`、`.vite/`、测试产物、截图或本地 token；
- 不在前端硬编码私有仓库、内部地址、订阅 token、私钥或真实用户数据；
- 会话 Cookie 由浏览器自动携带；写请求由 API 客户端附加 `X-CSRF-Token`；
- 控制台不显示已保存的订阅 token 明文，只显示掩码或“已配置”状态；
- 后端响应中的证书私钥、密码与敏感字段不应被渲染或写入日志。
- 日志外发页只接受 TLS CA/证书/私钥的容器内文件路径，不提供密钥内容上传或回显；明文服务凭据不出现在配置或日志中。

相关文档：

- [README.md](../README.md)：项目总览与快速开始；
- [deploy/README.md](../deploy/README.md)：部署与运维；
- [tests/README.md](../tests/README.md)：测试分层与工具获取；
- [CONTRIBUTING.md](../CONTRIBUTING.md)：贡献规则与检查命令。
