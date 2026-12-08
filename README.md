# meowgate

![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Single file](https://img.shields.io/badge/implementation-single%20file-lightgrey)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

一个自托管的认证型反向代理网关：把绑定在 `127.0.0.1` 上的各种 web 管理面板，通过
`https://<name>.<base_domain>`（或 `/__p/<name>/`）暴露到公网，前面挡「密码 + TOTP 两步验证」。

单个 Python 文件，只用标准库，没有第三方依赖，也不需要编译。

## English summary

meowgate is a single-file, stdlib-only authenticated reverse proxy for admin panels that are
bound to `127.0.0.1` (Portainer, Grafana, *arr, NAS UIs, …). It maps
`https://<name>.<base_domain>` (or the `/__p/<name>/` path prefix) to `127.0.0.1:<port>`,
guards everything with a password + TOTP two-step login, and serves a small web console where
panels can be added or removed — each write requires a fresh TOTP step-up. Config changes are
picked up by SIGHUP, no restart, no dropped connections. TLS is terminated by nginx in front;
meowgate itself only speaks plain HTTP on loopback. No build step, no packages to install.

Quickstart (install → `meowgate init` → systemd → nginx → verify) is in
[快速开始](#快速开始host--nginx--systemd); the full walkthrough is
[docs/DEPLOY-FROM-SCRATCH.md](docs/DEPLOY-FROM-SCRATCH.md).

## 为什么需要它

很多自托管面板（容器管理、监控、下载器、NAS 前端）默认只监听 `127.0.0.1`，而服务器的防火墙
往往只放开了 docker 网段或本机回环，于是出门在外想看面板就只能先 `ssh -L 9000:127.0.0.1:9000`
把端口转发出来：要开终端、要记端口、手机上一堆 App 不方便，SSH 断了页面就白屏。

meowgate 想解决的就是这一步：让 nginx 在 443 上按域名把请求转给网关，网关确认过
「密码 + 动态验证码」之后，再把请求转发到本机对应端口的面板。上游地址只来自配置文件里的
白名单，网关自己不需要 root、不需要监听公网端口、也不碰 TLS。加一个面板 = 改一行配置 +
`SIGHUP`，不用重启服务，也不用重新登录。

## 特性

- **两种路由**：子域名模式（推荐，`portainer.gw.example.com`，也可用端口号
  `9000.gw.example.com`）与路径模式（`/__p/portainer/`，没有泛域名 DNS/证书时的兜底）。
- **两步登录**：先用户名 + 密码，再输 6 位 TOTP 动态码；可退回一步式（`auth.two_step_login`）。
- **写操作 step-up**：登录会话只用于读；网页端增删面板前要再验一次 TOTP，通过后签发一条
  一次性、绑定会话、`scope=targets:write` 的短寿命凭据。
- **热加载**：`meowgate targets add/remove` + `meowgate reload`（SIGHUP）原子替换路由表，
  不重启、不断连接；坏配置不会推给运行中的进程。
- **WebSocket / SSE 转发**：升级请求按隧道透传，SSE 不缓冲（nginx 侧配置已给出）。
- **上游白名单防 SSRF**：目标只能来自配置，默认只允许 loopback；网页表单只接受 IP 字面量。
- **失败锁定**：按客户端 IP 计数，超阈值返回 `429` + `Retry-After`；密码错和验证码错共用计数器。
- **审计日志**：`key=value` 单行文本，登录、锁定、热加载、网页写操作都有事件，可直接喂 fail2ban。
- **零依赖单文件**：`meowgate.py` 一个文件，Python 3.9+ 标准库，`scripts/check_stdlib.py` 守住这条约束。
- **部署方式**：host + systemd（推荐，附 hardening unit）或 Docker `network_mode: host`（可选）。

## 架构

```text
                   浏览器
                     │  https://gw.example.com
                     │  https://portainer.gw.example.com
                     ▼
        ┌───────────────────────────────┐
        │ nginx（host，:443，终结 TLS）  │  Let's Encrypt 泛域名证书（DNS-01）
        │  server_name gw.* *.gw.*      │  proxy_pass http://127.0.0.1:8099
        └───────────────┬───────────────┘
                        │ 明文 HTTP，只走 loopback
                        ▼
        ┌───────────────────────────────────────────────┐
        │ meowgate  127.0.0.1:8099                      │
        │  /__healthz            免鉴权探活 → ok        │
        │  /__auth/login         第一步：用户名 + 密码  │
        │  /__auth/totp          第二步：6 位动态码     │
        │  /                    登录后的控制台          │
        │  /__admin/verify       写操作前：再验一次 TOTP│
        │  /__admin/targets/new  添加面板表单           │
        │  /__admin/targets/delete?name=…  确认删除     │
        │  子域名 / 路径模式路由（只查配置白名单）      │
        └───────┬───────────────┬───────────────┬───────┘
                ▼               ▼               ▼
        127.0.0.1:9000  127.0.0.1:3000  127.0.0.1:8080
        portainer       grafana         *arr
```

域名结构（示例，把 `example.com` 换成你的域名）：

```text
https://gw.example.com                 网关控制台 / 登录页
https://portainer.gw.example.com       target "portainer"，整站反代
https://9000.gw.example.com            按端口路由到同一个目标
```

对应配置：

```json
"public_url": "https://gw.example.com",
"base_domain": "gw.example.com",
"cookie_domain": ".gw.example.com",
"trusted_proxies": ["127.0.0.1/32", "::1/128"]
```

`cookie_domain` 设为 `.gw.example.com` 时，所有 `*.gw.example.com` 面板共享一次登录；
只覆盖网关下面这一层子域，不会把 cookie 发给 `example.com` 下的其他站点。

## 快速开始（host + nginx + systemd）

要求：Linux、Python 3.9+（开发与测试用 3.12.1）、nginx 在 **host 本机**。
命令按「配置放 `/etc/meowgate`、程序装 `/usr/local/bin/meowgate`」书写，可直接复制。
第一次部署、想逐步核对每一步的话，用完整版
[docs/DEPLOY-FROM-SCRATCH.md](docs/DEPLOY-FROM-SCRATCH.md)。

```bash
# 1. 程序 + 运行用户 + 配置目录
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin meowgate
sudo install -m 0755 meowgate.py /usr/local/bin/meowgate
sudo install -d -m 0750 -o meowgate -g meowgate /etc/meowgate

# 2. 生成配置：交互输入密码，TOTP secret 与 otpauth URI 会打印出来
sudo -u meowgate /usr/local/bin/meowgate init \
  -config /etc/meowgate/meowgate.json \
  --public-url https://gw.example.com \
  --listen 127.0.0.1:8099 \
  --target portainer:9000
# 把打印的 secret / URI 录入 1Password、Aegis、Google Authenticator 等

# 2b. init 默认 pid_file=/run/meowgate.pid，服务用户通常写不进去（只影响 reload 时的
#     进程查找方式）。unit 里有 RuntimeDirectory=meowgate，改到这个目录更干净：
sudo sed -i 's#"pid_file": "/run/meowgate.pid"#"pid_file": "/run/meowgate/meowgate.pid"#' \
  /etc/meowgate/meowgate.json

# 3. systemd
sudo install -m 0644 deploy/meowgate.service /etc/systemd/system/meowgate.service
sudo systemctl daemon-reload
sudo systemctl enable --now meowgate
curl -fsS http://127.0.0.1:8099/__healthz          # 输出 ok
```

```bash
# 4. 证书：泛域名证书不包含 gw.example.com 本身，所以两个 -d 都要写
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /root/.secrets/cloudflare.ini \
  -d 'gw.example.com' -d '*.gw.example.com'

# 5. nginx：改 server_name 与证书路径后再 reload
sudo cp deploy/nginx.example.com.conf /etc/nginx/conf.d/meowgate.conf
sudo editor /etc/nginx/conf.d/meowgate.conf
sudo nginx -t && sudo systemctl reload nginx
```

```bash
# 6. 验收
curl -sI https://gw.example.com/__healthz | head -1                  # 200
curl -sI https://gw.example.com/ | grep -i '^location'                # 302 → /__auth/login
curl -sI https://portainer.gw.example.com/ | head -1                  # 302（Host 路由生效）
openssl s_client -connect gw.example.com:443 -servername gw.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -ext subjectAltName                           # 含 gw 与 *.gw
```

浏览器打开 `https://gw.example.com` 完成两步登录即可进入控制台。上线前可以照着
[deploy/CHECKLIST.md](deploy/CHECKLIST.md) 逐条勾。

> nginx 版本差异：`deploy/nginx.example.com.conf` 用 nginx ≥ 1.25.1 的
> `http2 on;` 新写法；如果你的 nginx 更老（Ubuntu 22.04 自带 1.18、Debian 12 自带 1.22、
> Ubuntu 24.04 自带 1.24），改用 [deploy/nginx.example.com.nginx124.conf](deploy/nginx.example.com.nginx124.conf)，
> 否则 `nginx -t` 会报 `unknown directive "http2"`。
>
> Docker 部署（可选）：`deploy/docker-compose.yml` 用 `network_mode: host`，容器里的
> `127.0.0.1` 就是宿主机的 `127.0.0.1`，因此同样不需要动防火墙；但配置默认只读挂载，
> 网页端「＋ 添加面板」会置灰，增删面板请用宿主机上的 CLI。

## 路由怎么工作

请求先按「保留路径 → 主机名」的顺序判定：

| 请求 | 行为 |
|---|---|
| `/__healthz` | 免鉴权返回 `ok`，供 nginx/监控探活 |
| `/__auth/login`、`/__auth/totp`、`/__auth/logout` | 登录两步与登出 |
| `/__admin/*` | 网页控制台写操作（`web_admin.enabled=false` 时全部 404） |
| `/__p/<name>/…` | 路径模式：剥掉前缀后反代到该 target（要求 `path_mode: true`） |
| `Host: gw.example.com` 且路径为 `/` | 控制台（未登录 302 到登录页） |
| `Host: <label>.gw.example.com` | 查 `name == label` 的 target，否则查 `port == label` |
| 其他主机名 / 未匹配路径 | 404 |
| 未登录且 `Accept: application/json` | 401 JSON，而不是 302 |

子域名只匹配 `base_domain` 下**一层**标签（`a.b.gw.example.com` 不会命中）；面板名就是
那个标签，用端口号也可以（`https://9000.gw.example.com` 找 `port=9000` 的目标）。

**子域名 vs 路径模式：**

| | 子域名模式 | 路径模式 |
|---|---|---|
| 访问形式 | `https://<name>.<base_domain>/` | `https://<base_domain>/__p/<name>/` |
| 额外要求 | 泛解析 DNS + 泛域名证书 | 单域名即可，无需额外 DNS |
| 上游应用的视角 | 看到的就是站点根 `/` | 看到的是被剥掉前缀的路径 |
| 兼容性 | 最好 | best-effort（见下） |
| 建议 | 默认用它 | 拿不到泛域名时的兜底 |

路径模式会对 `text/html` 响应做 best-effort 重写：根相对链接（`href` / `src` / `action`、
`<script>`/`<style>` 里的 `"/assets/…"`）、CSS `url(/…)`、`Location` / `Refresh` 响应头、
`Set-Cookie` 的 `Path`。gzip/deflate 会先解压、改写、去掉 `Content-Encoding` 再回写；
非 HTML 或改写失败时按原字节透传。

已知会坏在路径模式下的东西：外部 JS/CSS 里写死的 `/api/…`、`<base href="/">`、前端 history
路由、Service Worker、`manifest.json`、绝对 URL 拼出来的 WebSocket/SSE 地址、OAuth 回调、
CSP/CORS 白名单。**能上子域名就上子域名。**

## 认证与安全模型

**两步登录**（`auth.two_step_login: true`，默认）：

```text
GET  /__auth/login   用户名 + 密码
POST /__auth/login   → 密码正确：签一个 meowgate_pending cookie（默认 180s）
                       密码错误：计入失败次数，回第一步
GET  /__auth/totp    6 位动态码（页面提示「每 30 秒变化一次，本页 N 秒内有效」）
POST /__auth/totp    → 验证码正确：签会话 cookie，跳回 next
                       已用过（重放）：明确提示等下一个 30 秒窗口，且不计入失败次数
```

pending 凭据用**独立于会话的 HMAC 密钥**签名、服务端登记 nonce、一次性；把它塞进会话
cookie 也验不过，拿它访问控制台或子域名只会得到 302/401。

**step-up（写保护）**：会话 cookie 默认 12 小时，足以覆盖「浏览器没关、cookie 被顺走」的
场景。所以读用会话，写要重新证明「人在这儿」：

| 凭据 | 存放 | 默认寿命 | 绑定 | 一次性 |
|---|---|---|---|---|
| 会话 | `meowgate_session` | 12h（`session_ttl_hours`） | 用户名 + 随机 sid，可选 IP | 无状态，登出即清 cookie |
| pending（第一步后） | `meowgate_pending` | 180s（30–1800） | 用户名 + nonce + 目的标记 | 服务端登记 nonce，一次性 |
| step-up（验证后） | `meowgate_stepup` | 300s（30–900） | 会话 + 用户名 + `scope=targets:write` | 写盘成功后原子消费 |

写操作的顺序是「先验证、再填表」：`GET /__admin/verify?next=…` 通过 TOTP 后签一条 step-up
凭据并 303 到表单；表单提交时**不再问第二次码**，但会校验凭据。表单校验失败或写盘失败
**不消费**凭据（改完直接重提）；凭据过期才回验证页。`next` 只允许以 `/__admin/` 开头的站内
路径，`//evil.com`、`/../etc/passwd`、`/__admin/..%2f..%2fetc` 一律 302 回
`/?verify_error=bad_next`。

其余措施：

- **密码**：PBKDF2-HMAC-SHA256，16 字节随机 salt，600000 次迭代，常量时间比较。
- **TOTP**：RFC 6238 / SHA1 / 6 位 / 30 秒，容忍 ±1 个时间窗；同一时间步的码只接受一次。
- **CSRF**：登录/登出/写操作表单都带一次性签名 token，cookie + 表单双提交。
- **防爆破**：按客户端 IP 计数（默认 5 次失败 / 300 秒锁定，窗口 900 秒），锁定期返回
  `429` + `Retry-After`；内存表上限 10000 条；成功登录清零。
- **SSRF**：上游只能来自配置，默认只允许 loopback（要指内网其他机器必须显式
  `security.allow_non_loopback_targets: true`）；网页表单的 `host` 只接受 IPv4/IPv6 字面量，
  拒绝域名（防 DNS rebinding）。
- **转发头**：只有 `trusted_proxies` 里的来源才被信任 `X-Forwarded-*`，网关会重新生成
  `X-Forwarded-For/Proto/Host` 与 `X-Real-IP`；转发给上游前会剥掉网关自己的
  session / pending / CSRF / step-up cookie。
- **请求安全**：拒绝 `Content-Length` 与 `Transfer-Encoding` 并存、冲突长度、未知 TE；
  限制请求头总大小与读头超时；可选请求体上限；上游响应移除 hop-by-hop 头后回写。

**固有取舍**：两步登录的第一步一定要告诉用户「密码对了，去输验证码」，这就暴露了「密码是否
正确」。这是流程本身的代价，无法既显示验证码页又完全隐藏它。缓解手段：报错不区分用户名与
密码、两者都做常量时间比较、密码错和验证码错共用同一个锁定计数器、所有中间态写审计日志。
不能接受这一点就设 `auth.two_step_login: false` 回到一步式表单。

威胁模型、支持版本与部署加固清单见 [SECURITY.md](SECURITY.md)。

## 配置参考

`init` 会生成合法配置（权限 `0600`）。字段名大小写敏感，**未知字段会让启动直接失败**
（防止把 `_comment` 之类的注释塞进 JSON）。完整示例见
[deploy/meowgate.example.json](deploy/meowgate.example.json)。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `listen` | `127.0.0.1:8099` | 监听地址，`host:port`（IPv6 用 `[::1]:8099`）；改动需重启 |
| `public_url` | 无（必填） | nginx 对外 URL，例如 `https://gw.example.com`；只支持站点根路径 |
| `base_domain` | 无（必填） | 网关主机名，必须等于 `public_url` 的主机名 |
| `cookie_domain` | `""`（init 推断 `.base_domain`） | 会话 cookie 域；留空则只在当前主机有效，子域不共享登录 |
| `cookie_name` | `meowgate_session` | 会话 cookie 名 |
| `session_ttl_hours` | `12`（1–720） | 会话有效期 |
| `secure_cookie` | `true` | `Secure` 标记；init 按 `public_url` 的 scheme 自动设 |
| `pid_file` | `/run/meowgate.pid` | `serve` 写入、退出删除；写不进只警告，`reload` 退化为扫 `/proc` |
| `trusted_proxies` | `["127.0.0.1/32","::1/128"]` | 可信代理 CIDR，只有这些来源的 `X-Forwarded-*` 被采信 |
| `sliding_renewal` | `false` | 访问时顺延会话有效期 |
| `session_secret` | `""` | 会话签名密钥（base64url，≥16 字节）；留空则从 TOTP secret + 密码哈希派生 |
| `auth.username` | `admin` | 登录用户名（不能含空白或冒号） |
| `auth.password_hash` | 无（必填） | `pbkdf2-sha256$600000$<salt>$<hash>`，用 `init`/`passwd` 生成 |
| `auth.totp_secret` | 无（必填） | Base32 secret，建议 ≥20 字节随机（`init` 生成） |
| `auth.totp_issuer` | `meowgate` | 验证器里显示的签发者 |
| `auth.totp_account` | `admin` | 验证器里显示的账号（`init` 默认 `用户名@base_domain`） |
| `auth.two_step_login` | `true` | `false` 回退到一步式表单（密码 + 验证码同页提交） |
| `auth.pending_ttl_seconds` | `180`（30–1800） | 密码通过后 pending 凭据的有效期 |
| `security.max_failures` | `5` | 同一 IP 在窗口内允许的失败次数 |
| `security.lockout_seconds` | `300` | 锁定时长，期间返回 429 |
| `security.fail_window_seconds` | `900` | 失败计数窗口 |
| `security.bind_session_ip` | `false` | 会话绑定客户端 IP（要求 `trusted_proxies` 配置正确） |
| `security.totp_replay_protection` | `true` | 同一时间步的验证码只接受一次 |
| `security.max_body_bytes` | `0` | 请求体上限，`0` = 不限；请求体会整块读进内存 |
| `security.allow_non_loopback_targets` | `false` | 允许 target 指向非 loopback 地址（会扩大 SSRF 面） |
| `security.read_header_timeout_seconds` | `10` | 读请求头超时（防 slowloris） |
| `security.idle_timeout_seconds` | `120` | 连接空闲超时 |
| `security.max_header_bytes` | `16384` | 请求头总大小上限（1024–1048576） |
| `web_admin.enabled` | `true` | `false` 时 `/__admin/*` 全部 404，控制台只读 |
| `web_admin.step_up_ttl_seconds` | `300`（30–900） | step-up 凭据有效期，需覆盖「填表 + 提交」 |
| `web_admin.allow_delete` | `true` | `false` 时隐藏删除按钮，删除接口直接 403 |
| `targets[].name` | 无（必填） | 子域名一级标签：小写字母/数字/连字符，不能纯数字、不能以 `__` 开头、不可重名 |
| `targets[].port` | 无（必填） | 上游端口 1–65535，不可重复（按端口路由要唯一） |
| `targets[].scheme` | `http` | `http` 或 `https` |
| `targets[].host` | `127.0.0.1` | 上游主机；非 loopback 需 `allow_non_loopback_targets` |
| `targets[].path_mode` | `true` | 是否启用 `/__p/<name>/` |
| `targets[].rewrite_html` | `true` | 路径模式下是否改写 HTML（子域名模式无效） |
| `targets[].preserve_host` | `false` | 是否保留原始 `Host` 头（按 vhost 判断的应用可能需要） |
| `targets[].notes` | `""` | 控制台里显示的备注（网页表单最多 500 字符） |
| `targets[].tls_insecure_skip_verify` | `false` | 仅对 `https` 上游有意义，跳过证书校验（谨慎） |

`web_admin.pending_ttl_seconds` 是 1.2 的旧字段，1.3 起忽略但仍接受，旧配置可以直接启动。

完整示例：

```json
{
  "listen": "127.0.0.1:8099",
  "public_url": "https://gw.example.com",
  "base_domain": "gw.example.com",
  "cookie_domain": ".gw.example.com",
  "cookie_name": "meowgate_session",
  "session_ttl_hours": 12,
  "secure_cookie": true,
  "pid_file": "/run/meowgate/meowgate.pid",
  "trusted_proxies": ["127.0.0.1/32", "::1/128"],
  "sliding_renewal": false,
  "session_secret": "<init 生成的 base64url>",
  "auth": {
    "username": "admin",
    "password_hash": "pbkdf2-sha256$600000$...$...",
    "totp_secret": "BASE32SECRET",
    "totp_issuer": "meowgate",
    "totp_account": "admin@gw.example.com",
    "two_step_login": true,
    "pending_ttl_seconds": 180
  },
  "security": {
    "max_failures": 5,
    "lockout_seconds": 300,
    "fail_window_seconds": 900,
    "bind_session_ip": false,
    "totp_replay_protection": true,
    "max_body_bytes": 0,
    "allow_non_loopback_targets": false,
    "read_header_timeout_seconds": 10,
    "idle_timeout_seconds": 120,
    "max_header_bytes": 16384
  },
  "web_admin": {
    "enabled": true,
    "step_up_ttl_seconds": 300,
    "allow_delete": true
  },
  "targets": [
    {
      "name": "portainer",
      "port": 9000,
      "scheme": "http",
      "host": "127.0.0.1",
      "path_mode": true,
      "rewrite_html": true,
      "preserve_host": false,
      "notes": "容器管理"
    }
  ]
}
```

## CLI 参考

全局参数 `-config / --config`（默认 `./meowgate.json`），`-version / --version`。
不带子命令时等同于 `serve`。退出码：配置错误 `2`，Ctrl-C `130`。

| 命令 | 作用 |
|---|---|
| `meowgate serve -config …` | 启动网关（前台；通常交给 systemd） |
| `meowgate init -config …` | 交互生成配置、密码哈希、TOTP secret 与 `otpauth://` URI |
| `meowgate passwd -config …` | 改登录密码（只改文件，运行中的进程仍需 `reload`/重启） |
| `meowgate totp -config …` | 打印当前 `otpauth://` URI；`--regenerate` 重新生成 secret |
| `meowgate scan` | 列出本机监听中的 TCP 端口（Linux 读 `/proc`，其他平台回退 `netstat`） |
| `meowgate targets list -config …` | 列出 targets；默认做 200ms 端口探测，`--no-probe` 只看配置 |
| `meowgate targets add <spec> -config …` | 添加 target，`spec` 为 `PORT` 或 `NAME:PORT`（`PORT` 时名字默认 `p<port>`） |
| `meowgate targets remove <name> -config …` | 删除 target |
| `meowgate reload -config …` | 校验配置后给运行中的 `serve` 发 SIGHUP，最多等 2 秒确认 |

`init` 的常用参数：`--public-url`、`--listen`、`--base-domain`、`--cookie-domain`、
`--username`、`--totp-issuer`、`--totp-account`、可重复的 `--trusted-proxy` 与
`--target NAME:PORT[@HOST]`、`--password-stdin` / `--password-file`（非交互）、`--force`（覆盖已有配置）。

`targets add` 的常用参数：`--name`（覆盖 `spec` 里的名字）、`--host`（默认 `127.0.0.1`）、
`--scheme http|https`、`--preserve-host`、`--no-path-mode`、`--notes`。

`targets add/remove` 的行为约定：

- 先在内存里拼出候选配置并跑完整 `validate_config`，**校验不过不写文件**；
- 写盘用「同目录临时文件 + `fsync` + `os.replace`」原子替换，写前把旧文件复制成
  `<config>.bak`（只保留一份）；
- 命令末尾打印新 target 的对外地址与路径模式地址；
- `reload` 先校验再发信号，坏 JSON/坏字段直接报错退出，不会把坏配置推给进程；
  热加载会重建失败计数表与 CSRF 表（锁定状态清零），`session_secret` 不变时会话继续有效。

## 网页控制台

登录后 `https://<base_domain>/` 是控制台：每个面板一行（名字、上游、在线状态、子域名/路径
链接、删除按钮），顶部一个「＋ 添加面板」。

**添加**：点「＋ 添加面板」→ 先到二次验证页（显示「本次操作：添加面板」）→ 输当前 6 位码
→ 303 到表单，填 `name` / `port` / 可选 `notes` / `path_mode` / `preserve_host`
（`host` 默认只读 `127.0.0.1`）→ 提交后校验、备份、原子写、热加载一次完成，**不用重启**。

**删除**：点行末「删除」→ 二次验证页（显示要删的面板名）→ 一屏确认页 → 确认即写入并热加载。

细节：

- 表单校验失败（重名、端口重复、名字非法、非 loopback 等）停在表单页报错，凭据不消费；
- 凭据过期（默认 5 分钟）才回验证页，并提示重新验证；
- 配置文件不可写时「＋ 添加面板」置灰并在页面顶部说明原因，提交返回 409 而不是 500；
- 验证码「刚用过」会明确提示等下一个 30 秒窗口，且不计入失败锁定。

> 截图位置预留在 [`docs/images/`](docs/images/)（目前为空）。控制台是服务端渲染的纯 HTML，
> 无外部静态资源，添加截图不会引入额外依赖。

## 运维

- **热加载 vs 重启**：改 `targets`、`web_admin`、`auth` 等可以在写盘后 `meowgate reload`
  （或 `systemctl reload meowgate`，unit 里有 `ExecReload`）。`listen` 与 `pid_file` 的改动
  会被忽略并告警，改这两个要 `systemctl restart`。
- **证书续期**：泛域名证书用 DNS-01 签发，续期后要让 nginx 重新加载证书。持久化做法：

  ```bash
  sudo install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
  sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh >/dev/null <<'EOF'
  #!/bin/sh
  systemctl reload nginx
  EOF
  sudo chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
  ```

- **备份与 `.bak`**：每次写配置前旧文件被复制成 `<config>.bak`（只保留一份），原子替换
  保证不会出现半截 JSON。手工备份：`sudo cp /etc/meowgate/meowgate.json{,.$(date +%F)}`。
  配置文件里有密码哈希与 TOTP secret，按凭据对待。
- **`session_secret` 丢了会怎样**：留空时密钥从 TOTP secret + 密码哈希派生，**改密码会让所有
  会话立即失效**；`init` 生成的随机 `session_secret` 丢失（例如从备份恢复旧文件）会让现有
  会话全部失效，需要重新登录一次。两种都不会导致数据损坏。
- **日志与审计**：默认输出到 journal（`journalctl -u meowgate`）。三个 logger：
  `meowgate`（启动横幅、热加载、上游错误）、`meowgate.audit`、`meowgate.access`；
  用环境变量 `MEOWGATE_LOG_LEVEL=DEBUG` 提高详细度。审计行是 `key=value` 文本：

  ```text
  event=login_success   ip=203.0.113.9 username=admin sid=… next=/ mode=two_step
  event=login_failed    ip=203.0.113.9 username=admin reason=invalid_credentials
  event=login_blocked   ip=203.0.113.9
  event=web_verify_ok   ip=203.0.113.9 next=/__admin/targets/new scope=targets:write ttl=300 nonce=…
  event=web_target_add  ip=203.0.113.9 name=grafana port=3000 targets=3
  event=config_reload   ip=- path=/etc/meowgate/meowgate.json targets=3
  ```

  事件名包括 `login_attempt`、`login_password_ok`、`login_failed`、`login_totp_failed`、
  `login_pending_rejected`、`login_blocked`、`login_csrf_rejected`、`login_success`、`logout`、
  `web_verify_ok`、`web_verify_denied`、`web_target_add`、`web_target_delete`、
  `web_target_add_denied`、`web_target_delete_denied`、`config_reload`、`config_reload_failed`。
  这个格式可直接给 fail2ban 用（`failregex = ^.*event=login_failed ip=<HOST>(?: |$).*$`）。

## 故障排查

| 现象 | 最可能原因 | 怎么查 |
|---|---|---|
| 502 Bad Gateway | meowgate 没起、端口不是 8099、被防火墙拦了 loopback | `systemctl status meowgate`；`curl -v http://127.0.0.1:8099/__healthz` |
| 404（面板子域） | 主机名标签与 `targets[].name` 不一致，或加完没 `reload` | `meowgate targets list --no-probe`；`sudo meowgate reload -config …` |
| 302 循环 / 登录后又回登录页 | `cookie_domain` 写错（应为 `.gw.example.com`），或 `secure_cookie` 与协议不符 | 浏览器 DevTools 看 Cookie 的 Domain/Secure；`grep cookie_domain /etc/meowgate/meowgate.json` |
| 「＋ 添加面板」置灰 | 服务用户不能写配置或目录，或 unit 少了 `ReadWritePaths` | `sudo -u meowgate test -w /etc/meowgate/meowgate.json && echo ok`；`systemctl show meowgate -p ReadWritePaths` |
| 「这个验证码刚用过」 | TOTP 重放保护：同一 30 秒窗口内的码只能用一次 | 等验证器跳到下一个周期；这条不计入失败次数 |
| 429 Too Many Requests | 失败次数超阈值被锁定（默认 5 次 / 300 秒） | 看 `Retry-After`；`journalctl -u meowgate \| grep login_blocked` |
| 证书告警 / `ERR_CERT_*` | DNS 记录是橙云（代理），或证书没同时包含 `gw` 与 `*.gw` | `dig +short gw.example.com` 应是源站 IP；浏览器看签发者与 SAN |
| 面板白屏 / 一直转圈 | SSE 被缓冲，或多加了 `Content-Security-Policy` | 确认 `proxy_buffering off;` 还在；别在共享 server 块加 CSP |

更多行（含 `nginx -t` 报错对照）见 [deploy/CHECKLIST.md](deploy/CHECKLIST.md) 与
[docs/DEPLOY-FROM-SCRATCH.md](docs/DEPLOY-FROM-SCRATCH.md)。

## 已知限制

- **路径模式对写死绝对路径的应用无效**：外部 JS/CSS 里的 `/api/…`、前端 history 路由、
  Service Worker、OAuth 回调等，HTML 重写管不到。能用子域名就用子域名。
- **没有内置 TLS**：必须由 nginx 之类的反向代理终止 TLS；不要把 8099 明文暴露到公网。
- **单实例、内存态限流**：失败计数、重放缓存、pending/step-up 登记都在进程内存里，重启归零，
  多实例之间不共享。设计上就是单实例工具。
- **会话无服务端撤销列表**：登出只是清 cookie，已签名 cookie 在过期前理论上仍可用；
  缩短 `session_ttl_hours` 或轮换 `session_secret` 可降低风险。
- **请求体整块进内存**：`max_body_bytes` 默认 `0`（不限），大文件上传请自己设上限。
- **WebSocket 只做隧道**：升级链路不做路径改写，路径模式下的 WS 地址要靠应用自己处理。
- **网页写与 CLI 写没有文件锁**：同时改同一份配置时后写的一方胜出（两边都会先备份 + 整份校验）。
- **Python 单文件实现的取舍**：优先正确性与可审计性，不追求 Go 级别的并发吞吐。

## 与替代方案的关系

做同类事情的东西不少：Authelia、Tinyauth、oauth2-proxy、Caddy 的 `forward_auth` 等都是成熟的
认证前置方案，Sidecar/反向代理组合也能达到类似效果。meowgate 的定位更窄：**一个文件、零依赖、
专为 loopback 上的管理面板设计**，不引入数据库、外置 IdP 或额外容器；它换掉的是 `ssh -L`
那一步，不是整个身份体系。需要 SSO、细粒度 ACL、多用户角色或集中审计时，应该选上面那些方案。

## 开发与测试

```bash
python -m unittest discover -s tests -v   # 111 个测试（Windows 上跳过 1 个 POSIX SIGHUP 用例）
python scripts/check_stdlib.py            # 只允许标准库的静态检查
python -m py_compile meowgate.py
python scripts/smoke_v2.py                # 真进程 smoke：两步登录 + targets add + 热加载
python scripts/smoke_v4.py                # 真进程 smoke：先 TOTP → 表单 → 写盘 → 凭据重放 403
make test                                 # 等价于上面第一条；make vet 做静态检查
```

测试全部使用进程内 `http.server` 与假上游，不依赖外网、docker 或 systemd；覆盖 RFC 6238 官方
向量、TOTP 重放/时间窗、PBKDF2、会话签名与篡改、CSRF、锁定与恢复、开放重定向、配置校验、
子域名/路径路由、HTML 与 gzip 重写、二进制透传、WebSocket 隧道、SSE 首包、网页写操作全流程。

**硬约束：只用 Python 标准库。** 不接受第三方运行时依赖（`scripts/check_stdlib.py` 会检查
`meowgate.py`、`tests/`、`scripts/` 的顶层 import）；测试同样只用 `unittest`。细节见
[CONTRIBUTING.md](CONTRIBUTING.md)。

目录结构：

```text
meowgate.py                         单文件实现（仅标准库）
tests/test_meowgate.py              unittest 单元/集成测试
deploy/meowgate.service             systemd unit（含 hardening）
deploy/nginx.conf.example           nginx 示例：两级子域 + catch-all + 路径模式备选
deploy/nginx.example.com.conf       nginx 成品配置（nginx >= 1.25.1，http2 on;）
deploy/nginx.example.com.nginx124.conf  nginx 成品配置（<= 1.24，listen … http2）
deploy/CHECKLIST.md                 上线验收清单（逐条勾）
deploy/meowgate.example.json        配置样板（占位符需用 init 生成真值）
deploy/Dockerfile                   python:3.12-slim，无编译步骤
deploy/docker-compose.yml           network_mode: host 可选部署
docs/DEPLOY-FROM-SCRATCH.md         从零开始的完整部署手册
docs/DEVELOPMENT.md                 开发与验收日志（各版本的测试与实测记录）
scripts/check_stdlib.py             标准库依赖检查
scripts/smoke_v2.py / smoke_v4.py   真进程 smoke 脚本
Makefile                            build / test / lint / dist / clean
```

开发日志（每个版本改了什么、测了什么、哪些只在特定机器上验证过）见
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)；版本变化见 [CHANGELOG.md](CHANGELOG.md)。

## License

[MIT](LICENSE)。
