# Changelog

本文件格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循
[语义化版本](https://semver.org/lang/zh-CN/)。逐版本的详细验收记录在
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

## [Unreleased]

## [1.3.0] - 2026-12-08

### Changed

- 网页控制台写操作的顺序改为「**先验证、再填表**」：点「＋ 添加面板」/「删除」先进
  `GET /__admin/verify?next=…`，通过 6 位验证码后签一条一次性 step-up 凭据（默认 300s，
  范围 30–900），再 303 到表单/确认页；提交表单时不再问第二次码。
- `web_admin.step_up_ttl_seconds` 默认值 120s → 300s（凭据要覆盖填表与提交的时间）。
- 控制台只保留一个「＋ 添加面板」（列表末尾那个删掉了）。

### Added

- `next` 白名单：只允许以 `/__admin/` 开头的站内路径，`//evil.com`、`/../etc/passwd`、
  `/__admin/..%2f..%2fetc` 等一律 302 到 `/?verify_error=bad_next`。
- step-up 凭据的消费语义：**写盘成功后**才消费；表单校验失败或配置不可写不消费，改完可直接重提。
- 验证码「刚用过」的专用提示（等下一个 30 秒窗口），且**不计入**失败锁定。

### Removed

- 1.2 的 `POST /__admin/targets`、`POST /__admin/targets/confirm`、`meowgate_web_pending`
  cookie 与 pending action 管理器；等价的安全语义在新流程里都有覆盖。
- `web_admin.pending_ttl_seconds` 不再是有效字段（旧配置里的该键仍被接受并忽略）。

### Fixed

- `meowgate targets add 8080 --name 9000` 的报错文案改为「目标名字不能是纯数字（会与按端口路由冲突）」。

## [1.2.0] - 2026-12-08

### Added

- 网页控制台增删面板（`web_admin` 配置段），写操作走 step-up 二次验证，写盘复用 CLI 的
  「整份校验 → 备份 → 原子写 → 热加载」流程。
- `web_admin.{enabled,step_up_ttl_seconds,allow_delete}`，`enabled: false` 时 `/__admin/*` 全部 404。
- 配置可写性检测：不可写时控制台把「＋ 添加面板」置灰并说明原因，提交返回 409 而不是 500。
- 网页表单的 SSRF 收紧：`host` 只接受 IPv4/IPv6 字面量（拒绝域名，防 DNS rebinding），
  非 loopback 还要求 `security.allow_non_loopback_targets: true`。
- TOTP 校验区分「码错」「格式不对」「重放」，重放给出专用提示且不计入失败次数。
- `deploy/meowgate.service` 增加 `ReadWritePaths=/etc/meowgate`（否则 `ProtectSystem=strict`
  下网页写必然失败）。

## [1.1.0] - 2026-12-08

### Added

- **两步登录**：`GET/POST /__auth/login`（用户名 + 密码）后签发 180s 的一次性
  `meowgate_pending` 凭据，再由 `GET/POST /__auth/totp` 校验 6 位动态码并签发会话；
  `auth.two_step_login: false` 回退一步式表单。
- `meowgate targets list/add/remove`：原子写配置、单一 `.bak`、写前完整校验。
- `meowgate reload`（SIGHUP，最多等 2 秒确认）与 `pid_file`；`serve` 支持 SIGHUP 原子热加载，
  坏配置保留旧值并写一条错误日志。
- systemd unit 增加 `ExecReload=/bin/kill -HUP $MAINPID`。

## [1.0.0] - 2026-12-08

### Added

- 首个版本：单文件、仅标准库的认证型反向代理网关。
- 子域名路由（`<name>.<base_domain>`，也支持 `<port>.<base_domain>`）与路径模式
  （`/__p/<name>/`，含 HTML / `Location` / `Set-Cookie` 的 best-effort 改写）。
- 密码（PBKDF2-HMAC-SHA256，600000 次迭代）+ TOTP（RFC 6238，6 位 / 30 秒 / ±1 窗口）登录，
  会话 cookie、CSRF 一次性 token、按 IP 的失败锁定、开放重定向防护、上游白名单与 SSRF 防护。
- WebSocket / SSE 转发、gzip/deflate 处理、hop-by-hop 头剥离、请求头大小与超时限制。
- `init` / `passwd` / `totp` / `scan` / `serve` 子命令，systemd unit、nginx 示例、Dockerfile
  与 compose 示例、部署手册。
