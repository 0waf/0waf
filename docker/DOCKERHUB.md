# 0waf

0waf 是面向单机部署的应用层 Web 应用防火墙（WAF）设备。单个容器内打包 NGINX 数据面、
检测模块、Go 控制面、React 控制台、事件服务与本地部署器，在保留真实客户端源 IP 的同时提供
可观测、可审计、可回滚的站点防护。

当前发布镜像为 `0waf/0waf:v0.1.12`，提供 `linux/amd64` 与 `linux/arm64` 多架构镜像。
生产部署请固定版本 tag 或 digest，不要依赖可变的 `latest`。

## 快速开始

容器必须使用 host 网络模式（`--network host`），不要添加 `-p` 端口映射；业务监听器会直接绑定
宿主机端口。

```bash
docker run -d \
  --name 0waf \
  --restart unless-stopped \
  --network host \
  -v waf-etc:/etc/waf \
  -v waf-lib:/var/lib/waf \
  -v waf-log:/var/log/waf \
  -e WAF_RULE_FEED_URL="<rule-feed-url>" \
  -e WAF_RULE_FEED_PUBLIC_KEY="<ed25519-public-key>" \
  0waf/0waf:v0.1.12

docker exec 0waf cat /var/lib/waf/initial-admin-password
curl -fsS http://127.0.0.1:8443/healthz
```

- Web 控制台与 API：默认仅监听 `http://127.0.0.1:8443`，首次登录用户名为 `admin`，初始密码
  见上。密码只保留在 `/var/lib/waf/initial-admin-password`（`root:root 0600`），首次成功登录后
  自动删除，不会写入容器日志。
- 健康检查：`http://127.0.0.1:8443/healthz`。
- NGINX 诊断：`http://127.0.0.1:18080/__waf/status` 与
  `http://127.0.0.1:18080/__waf/metrics`（仅监听回环地址）。
- 持久化卷：`/etc/waf`（配置、证书与主密钥）、`/var/lib/waf`（SQLite、规则、备份）、
  `/var/log/waf`（日志与事件归档）。

控制面默认不对外监听。需要远程访问时，请显式设置 `WAF_CONTROL_LISTEN`，启用认证、保持
`WAF_COOKIE_SECURE=true`，并仅通过 `WAF_CONTROL_TRUSTED_PROXIES` 信任实际终止 HTTPS 的
反向代理。远程明文 HTTP 会被拒绝。受信任网络中的明文 HTTP 例外需显式开启
`WAF_CONTROL_ALLOW_INSECURE=true`（默认关闭，仅放宽传输层要求，认证仍必须启用）。

## 站点请求头与请求体上限

- 站点可在控制台或 API 配置发往上游的有序请求头列表（默认 `X-Real-IP`、`X-Forwarded-For`、
  `X-Forwarded-Proto`），支持 NGINX 变量；`Host`/`Connection`/`Upgrade` 等保留头不可覆盖。
- `client_max_body_size` 与 WAF `waf_body_stream_limit` 独立配置：默认跟随检测上限，
  可设为 `0` 表示 NGINX 不限制请求体，WAF 仍按自身检测上限判定。

## 规则源

镜像不内置漏洞规则。首次启动时规则目录为空，实例仍会正常启动；可通过以下方式提供规则：

- 配置 `WAF_RULE_FEED_URL` 与 `WAF_RULE_FEED_PUBLIC_KEY`（可选 `WAF_RULE_FEED_TOKEN`），
  从官方托管规则服务拉取签名 feed；
- 在控制面通过 `/api/v1/rule-catalog` 离线导入最小全量规则包或签名 feed 规则包。

在线更新会校验 TLS、schema、SHA-256、Ed25519 签名（含 `key_id`）与单调 `sequence` 防回滚；
任何失败都会保留旧规则。基准规则永久免费，新规则在订阅窗口到期后转免费；订阅失效不会删除
已安装规则。完整环境变量与离线导入说明见部署文档。

## 日志外发（Syslog）

- 控制台“日志外发”页（`/syslog`）或 `WAF_SYSLOG_*` 环境变量可将 WAF 安全事件、
  审计日志与运维日志（`wafd`、入口脚本、NGINX 错误日志）经 UDP/TCP/TLS 以 RFC 5424 +
  JSON 外发到远程 Syslog/SIEM；默认关闭，启用后默认只发送 WAF 安全事件，审计/运维需显式开启。
- TLS 默认校验服务端证书与主机名，支持自定义 CA 与可选 mTLS；
  `WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY=true` 可显式跳过校验，界面与日志会告警。
- 外发使用按来源隔离的有界队列，目标不可达、队列满或消息超长只计数并限频告警，不影响
  请求判定、本地事件/审计存储与查询；首期不做持久化 spool 或历史回补。完整配置见部署手册。

## 攻击日志、归档与保留策略

- 控制台“攻击日志”页（`/events`）提供事件列表、归档文件和保留设置三个页签。
- “归档文件”分页列出 `/var/log/waf/events` 下按站点与 UTC 日期划分的 `JSONL.zst` 文件，支持按站点筛选和下载原始归档。
- “保留设置”可在控制台配置事件库与归档保留天数（0–3650，0 表示不按时间清理）；保存后热应用到 `logd` 并持久化覆盖配置，同时立即触发过期数据清理。

## 配置与安全

- 首次启动自动生成证书主密钥到 `/etc/waf/cert-master.key`（`0400 waf:waf`），请单独加密备份。
- 证书私钥、规则 feed token 与管理员密码哈希均按最小权限保存；规则 feed token 加密存入
  SQLite，只写不回显。
- 审计日志默认保留 90 天、最多 200,000 行；事件库默认保留 30 天、限制为 256 MiB / 200,000 行，归档默认保留 180 天；事件库/归档保留天数可在控制台调整。
- 外部证书 `PATCH` 更新要求新证书 `not_after` 晚于现有证书；重复提交当前相同证书（证书链与私钥匹配）时幂等返回 200，不重复写库、不重新物化、不触发站点重载。
- 镜像内嵌 DB-IP Lite 国家数据库（CC BY 4.0，https://db-ip.com），归属声明随镜像分发到
  `/usr/share/doc/0waf/geoip-NOTICE.txt`。

## 标签与平台

- 发布 tag 与版本一致（如 `v0.1.12`）；提供 `linux/amd64` 与 `linux/arm64` 多架构镜像。
- 基础镜像 `0waf/libwaf` 与 `0waf/libwaf-tools` 由 `libwaf.lock.json` 固定版本与 digest。

## 文档与许可

- 源码与文档：https://github.com/0waf/0waf
- 部署与运维手册：https://github.com/0waf/0waf/blob/main/deploy/README.md
- 官网：https://0waf.seclover.com
- 0waf 采用 Apache License 2.0：https://github.com/0waf/0waf/blob/main/LICENSE
- 基础镜像 `0waf/libwaf` 与 `0waf/libwaf-tools` 为闭源专有许可，其许可与第三方声明随镜像
  位于 `/usr/share/libwaf/`。
- 安全问题请通过 GitHub Security Advisories 私下报告：
  https://github.com/0waf/0waf/security/advisories/new
