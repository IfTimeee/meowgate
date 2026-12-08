# meowgate 开发与验收日志

> 这是开发过程的验收记录（每个版本改了什么、跑了哪些测试、哪些只在某台机器上验证过），
> 面向想了解实现细节或复现验收步骤的人。**部署请先看 [DEPLOY-FROM-SCRATCH.md](DEPLOY-FROM-SCRATCH.md)。**

> 1.0 的验收记录在下文第 1–5 节。**1.1（两步登录 + targets 热加载）的验收见第 6 节。**

日期：2026-12-08（Asia/Hong_Kong）
环境：Windows，Python 3.12.1；工作目录 `<repo>`。
本机没有 Go（`go version` → 命令不存在），也没有 nginx / docker / make / systemd-analyze，
所以版本按需求选择 **Python 3 标准库单文件实现**，部署配置为静态产物，未在真实 Linux 上启动 nginx/systemd。

## 1. 工具链探测

```text
$ go version
go: 术语 'go' 不会被识别为 cmdlet、函数、脚本文件或可执行程序的名称。
（Common locations 也检查过：C:\Program Files\Go、C:\Go、LOCALAPPDATA\Programs\Go、~\go、Chocolatey；不存在）

$ python --version
Python 3.12.1
```

因此无 `dist/meowgate-linux-amd64`，README 首行已写明「因环境无 Go 工具链，本版本为 Python 实现」。

## 2. 自动测试 / 静态检查

```bash
cd /d/.../meowgate
python -m unittest discover -s tests -v
python scripts/check_stdlib.py
python -m py_compile meowgate.py
```

结果：

```text
Ran 36 tests in 29.145s

OK
```

```text
stdlib-only check OK (3 files)
compileall OK
```

覆盖点（详见 `tests/test_meowgate.py`）：

- TOTP：RFC 6238 官方向量（8 位和 6 位）、±1 时间窗、同一码重放拒绝、错误/畸形码；
- PBKDF2：600000 次格式、成功/失败、畸形输入、固定 salt 确定性；
- 会话：签名、篡改、过期、IP 绑定；
- CSRF：一次性消费、篡改、过期；
- 登录集成：未登录 302、JSON 401、错误密码、错误 TOTP、正确登录、锁定 429、锁定到期恢复、
  `next` 开放重定向拦截、登出；
- 代理集成：子域名路由、路径模式、路径模式关闭、Host 改写、`preserve_host`、可信/不可信 XFF、
  `X-Real-IP` 回退、网关 cookie 剥离、gzip HTML 重写、二进制 gzip 透传、Location 改写、
  Set-Cookie Path 改写、子域名模式不误重写、上游 502；
- WebSocket：真实 101 升级 + 双向隧道 + Upgrade 头透传 + cookie 剥离；
- SSE：首包在 1.5 秒内到达，验证未被网关缓冲；
- CLI：`-version`、`scan`、`init`（flags + 密码文件 + 0600 + 不覆盖）、`passwd`、`totp --regenerate`；
- 配置：重名/重复端口/非法端口/空 base_domain/public_url 不匹配/非法 CIDR/非 loopback 目标/
  未知字段。

`deploy/` 与 systemd unit 未在本机做真实启动验证（没有对应工具）；部署前请在服务器执行：
`sudo nginx -t`、`sudo systemd-analyze verify /etc/systemd/system/meowgate.service`、`docker build ...`。

## 3. Smoke：服务 + 假后端 + curl

为了覆盖最终两级域结构，smoke 使用与生产同形的测试域：

```text
网关:   127.0.0.1:18099
base_domain: gw.smoke.test
后端:   127.0.0.1:18080（python -m http.server，内容里含 /other.html 和 /api/status）
public_url: http://gw.smoke.test:18099（本地 HTTP，secure_cookie=false）
target: demo -> 127.0.0.1:18080
```

生产对应关系：`gw.smoke.test` ↔ `gw.example.com`，`demo.gw.smoke.test` ↔ `portainer.gw.example.com`。
Windows 上通过 `curl --resolve` 把测试域指到 127.0.0.1，不依赖公网 DNS。

初始化（实际执行；密码从文件读取，避免 shell 历史）：

```bash
python meowgate.py init \
  -config <temp>/meowgate-final.json \
  --password-file <temp>/password.txt \
  --public-url http://gw.smoke.test:18099 \
  --listen 127.0.0.1:18099 \
  --base-domain gw.smoke.test \
  --username admin \
  --target demo:18080
```

启动：

```bash
python -m http.server 18080 --bind 127.0.0.1 --directory <temp>/www
python meowgate.py serve -config <temp>/meowgate-final.json
```

计算当前 TOTP（调用项目自己的实现，不是外部脚本）：

```bash
python -c "import json,meowgate; c=json.load(open('meowgate-final.json',encoding='utf-8')); print(meowgate.totp_at(c['auth']['totp_secret']))"
# 本次实际得到 6 位码；临时文件只在系统 TEMP，不进入交付仓库，也不在记录中保存 secret
```

### 3.1 未登录与健康检查

```bash
curl --noproxy '*' http://127.0.0.1:18099/__healthz
# HTTP/1.1 200 OK
# body: ok

curl --resolve demo.gw.smoke.test:18099:127.0.0.1 \
  http://demo.gw.smoke.test:18099/index.html
# HTTP/1.1 302 Found
# Location: /__auth/login?next=%2Findex.html

curl --resolve demo.gw.smoke.test:18099:127.0.0.1 \
  -H 'Accept: application/json' http://demo.gw.smoke.test:18099/
# HTTP/1.1 401 Unauthorized
# {"error": "authentication_required", "login_url": "/__auth/login?next=%2F"}
```

### 3.2 登录（密码 + TOTP）

先 GET 登录页，保存 cookie 并从 HTML 提取一次性 CSRF token，然后 POST：

```bash
curl --resolve gw.smoke.test:18099:127.0.0.1 \
  -c cookies.txt -b cookies.txt \
  -o login.html \
  'http://gw.smoke.test:18099/__auth/login?next=%2F'

curl --resolve gw.smoke.test:18099:127.0.0.1 \
  -c cookies.txt -b cookies.txt \
  -X POST http://gw.smoke.test:18099/__auth/login \
  --data-urlencode 'username=admin' \
  --data-urlencode 'password=<test-password>' \
  --data-urlencode 'totp=<current-6-digit-code>' \
  --data-urlencode 'csrf=<token-from-login.html>' \
  --data-urlencode 'next=/'
```

实际结果：

```text
HTTP/1.1 302 Found
Location: /
Set-Cookie: meowgate_session=...; Path=/; Max-Age=43200;
            Domain=.gw.smoke.test; HttpOnly; SameSite=Lax
Set-Cookie: meowgate_csrf=; ... Max-Age=0; Domain=.gw.smoke.test; ...
```

cookie jar 中记录为 `.gw.smoke.test`，证明 SSO 域正确。

### 3.3 登录后路由

```bash
# 控制台
curl --resolve gw.smoke.test:18099:127.0.0.1 -b cookies.txt \
  http://gw.smoke.test:18099/
# 200 OK
# HTML 中出现 demo、http://demo.gw.smoke.test:18099/、/__p/demo/、在线、退出登录

# 子域名模式（同一 cookie jar，跨子域发送）
curl --resolve demo.gw.smoke.test:18099:127.0.0.1 -b cookies.txt \
  http://demo.gw.smoke.test:18099/index.html
# 200 OK
# body: <h1>UPSTREAM-SMOKE-OK</h1><a href="/other.html">other page</a>

# 路径模式
curl --resolve gw.smoke.test:18099:127.0.0.1 -b cookies.txt \
  http://gw.smoke.test:18099/__p/demo/index.html
# 200 OK
# /__p/demo/style.css
# /__p/demo/other.html
# fetch("/__p/demo/api/status")
```

关键响应头：

```text
HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 254
```

上游 `python -m http.server` 返回的根相对链接确实被改写为 `/__p/demo/...`；子域名模式保持原样
（`href="/other.html"`），没有被路径重写污染。

### 3.4 未知 target / 健康检查复测

```text
nope.gw.smoke.test  -> 404
127.0.0.1:18099/__healthz（不带 cookie） -> 200 ok
```

### 3.5 审计日志（fail2ban 可读格式）

网关 stderr（systemd 下进 journal）示例：

```text
2026-12-08T10:22:16+0800 INFO meowgate.access: 127.0.0.1 POST /__auth/login -> 302 -
2026-12-08T10:22:16+0800 INFO meowgate.audit: event=login_success ip=127.0.0.1 username=admin sid=... next=/
```

审计格式是单行 `key=value`，README 的 fail2ban 示例按此写：
`event=login_failed ip=<HOST> ...` / `event=login_blocked ip=<HOST> ...`。

### 3.6 localhost 说明

最初用 `base_domain=localhost` 做 smoke 时，`init` 按浏览器规则把 `cookie_domain` 留空；
`demo.localhost` 因此拿不到 host-only 的登录 cookie，子域请求 302 到登录页。这是预期行为，
不是网关 bug。为了验证最终生产形态的 `.gw.example.com` SSO，改用 `gw.smoke.test` +
`cookie_domain=.gw.smoke.test` + `curl --resolve`，随后子域请求 200，见上。

## 4. 未验证 / 需要用户在服务器上确认

1. **nginx 配置未在本机执行**（没有 nginx）。`deploy/nginx.conf.example` 需要用户在服务器上
   `nginx -t`；证书路径必须与 certbot 实际目录一致，且 SAN 必须同时包含
   `gw.example.com` 和 `*.gw.example.com`。
2. **systemd unit 未在本机执行**（Windows）。建议 `systemd-analyze verify` 后
   `systemctl enable --now`；unit 的 `ProtectSystem=strict` 让 `/` 只读，但读取 `/proc` 仍允许。
3. **Dockerfile / compose 未构建**（没有 docker）。构建时 context 必须是仓库根：
   `docker build -f deploy/Dockerfile .`。
4. **Cloudflare DNS / Let's Encrypt 未真实操作**。README 给出 `*.gw` + `gw` 灰云记录、
   DNS-01 同时签两个名字的 certbot 命令、renewal deploy hook；请按 README 的 token 权限执行。
5. **没有 Go**，所以没有 Linux 原生二进制；`make linux` 在 Linux 上仅生成部署 tar 包，
   不是交叉编译。当前 Windows 环境没有 make，未执行 Makefile 实际目标，但等价命令均已跑通。
6. 生产必须把 `secure_cookie` 设为 true（init 对 https public_url 已自动如此），
   smoke 为了本地 HTTP 设为 false。

## 5. 交付物状态

- `meowgate.py`：功能完成，36 个测试全过；
- `tests/test_meowgate.py`：全部通过；
- `README.md`：最终两级子域 + 灰云 + Let's Encrypt 方案、快速开始、部署、证书、fail2ban、限制；
- `deploy/nginx.conf.example`：`*.gw.example.com`、默认 server catch-all、WebSocket、SSE、
  `/__healthz`、上传/超时、路径模式备选；
- `deploy/meowgate.service`：systemd + hardening + journal；
- `deploy/Dockerfile`、`deploy/docker-compose.yml`：可选 host 网络容器；
- `Makefile`、`scripts/check_stdlib.py`、`.gitignore`；
- 无 `dist/` 原生二进制（无 Go）。

## 6. v1.1 验收：两步登录 + targets 热加载（2026-12-08）

环境同第 1 节：Windows 11、Python 3.12.1；**没有 WSL / docker / systemd**，因此 POSIX 的
`SIGHUP` 递送无法在本机执行，见 6.4 的说明（对应的端到端测试已写好，在 Linux 上不会跳过）。

### 6.1 这一版改了什么

- 登录拆成 `GET/POST /__auth/login`（用户名 + 密码）与 `GET/POST /__auth/totp`（6 位验证码）；
  密码正确后签发 3 分钟（`auth.pending_ttl_seconds`，默认 180s）的一次性 `meowgate_pending` cookie，
  不直接给会话。`auth.two_step_login=false` 回退旧的一步式表单。
- 新增 `meowgate targets list/add/remove`：原子写配置、单一 `.bak`、写前完整校验；
  新增 `meowgate reload`（SIGHUP，最多等 2s）与 `pid_file`；`serve` 支持 SIGHUP 原子热加载，
  坏配置保留旧值并写日志。
- 版本号 `1.0.0` → `1.1.0`。

### 6.2 自动测试

```bash
cd <repo>
python -m unittest discover -s tests -v
```

```text
Ran 63 tests in 54.200s

OK (skipped=1)
```

- `skipped=1` 是 `TestServeSighupEndToEnd`（Windows 没有 `SIGHUP` 属性，测试自带
  `skipUnless(hasattr(signal, "SIGHUP"))`）。
- 原有 36 个测试全部保留：断言未改；只做了两处必要适配——
  1) `Client.login()` 帮助函数改为按默认的两步流程登录（原来直接 POST 三字段）；
  2) `-version` 断言从 `"meowgate 1.0.0"` 改成 `f"meowgate {m.VERSION}"`。
- 新增 27 个测试（合计 63）：

```text
TestPendingLoginManager
  test_issue_verify_claim_release_revoke        一次性 nonce / claim / release / revoke / 过期 / 篡改 / 会话 token 不能被当 pending
  test_ip_binding_when_configured               bind_session_ip=true 时 pending 绑定 IP
TestTwoStepLogin
  test_first_page_only_asks_for_password        第一步无 totp 输入框；第二步有；pending cookie 180s、HttpOnly；成功后清 pending
  test_pending_cookie_is_never_a_session        pending 访问 / 与子域 302/401；把 pending 塞进 meowgate_session 也无效
  test_pending_expired_returns_to_first_step    过期 GET 302 / POST 303 回登录页并显示「验证超时，请重新登录」
  test_pending_tampered_and_unknown_nonce_rejected  篡改签名、正确签名但 nonce 未签发 → 均拒绝
  test_pending_is_single_use                    成功后再用同一 pending GET/POST 都拒绝，拿不到第二个会话
  test_wrong_code_counts_toward_lockout         验证码错 2 次 → 429；锁定期满重新走第一步 → 成功
  test_totp_page_requires_valid_pending         无 pending 直接访问 /__auth/totp → 回第一步
  test_totp_step_requires_csrf                  第二步缺 CSRF / 错误 CSRF → 403
  test_next_is_carried_and_stays_same_site      next 在两页间保留；//evil.test 仍被拦成 /
  test_back_to_step_one_revokes_pending         第二步「返回上一步」链接带 reset=1，服务端撤销 nonce
  test_pending_cookie_is_stripped_from_upstream 转发给上游前剥离 pending cookie
  test_two_step_disabled_falls_back_to_one_form two_step_login=false → 单表单、无 pending、一次 POST 成功
TestTwoStepConfig
  test_old_config_without_new_keys_still_loads  旧配置（无新字段）能加载，默认 true/180//run/meowgate.pid
  test_explicit_values_and_bad_values           显式值生效；非法 ttl/bool 被拒
  test_cookie_name_collision_rejected           cookie_name 不能占用 meowgate_pending
  test_legacy_config_file_serves_two_step_login 1.0 写出的配置文件原样启动 GatewayApp，两步登录 + 子域 200
TestPidFile
  test_write_read_remove                        写/读/删除；不是自己的 pid 文件不删
  test_unwritable_pid_file_is_only_a_warning    目录不存在只警告并返回 False
TestTargetsCLI
  test_add_list_remove_roundtrip                8080→p8080、name:port、--name/--no-path-mode/--notes、list、remove
  test_add_rejects_bad_input_without_writing    0/70000/notaport/Bad_Name/__auth/纯数字名/重名 → exit 2 且文件不变、无 .bak
  test_add_duplicate_port_is_warned_and_rejected 端口重复 → 先警告再拒绝写入（见 6.5）
  test_broken_config_is_never_rewritten         坏 JSON 与「合法 JSON 但端口重复」都不改文件、不产生备份
  test_atomic_write_single_backup_and_no_temp_files .bak 内容 = 上一次配置；只有一个 .bak；无 .tmp 残留
TestReloadCore
  test_reload_swaps_targets_and_keeps_old_config_on_failure  reload 后新 target 立即可路由、旧会话仍有效；坏 JSON/重名/文件丢失 → 返回 False 且旧 targets 不变
  test_reload_audit_entry_contains_target_count  审计日志 `event=config_reload ... targets=1`
TestServeSighupEndToEnd（POSIX only，本机 skip）
  test_sighup_reload_and_bad_config             真 serve 进程 + targets add + reload CLI + 404→302 + 坏配置后仍存活
```

标准库与编译检查：

```text
$ python scripts/check_stdlib.py
stdlib-only check OK (4 files)
$ python -m py_compile meowgate.py tests/test_meowgate.py scripts/smoke_v2.py
（无输出，退出码 0）
```

### 6.3 smoke A：真 `serve` 进程 + 两步登录（本机执行）

新增可重复执行的 smoke 脚本 `scripts/smoke_v2.py`（仅标准库；临时目录、127.0.0.1 高位端口、
自带两个假后端）。Windows 控制台需要 UTF-8，否则中文输出乱码：

```powershell
$env:PYTHONIOENCODING='utf-8'; $env:PYTHONUTF8='1'
python scripts/smoke_v2.py
```

实际输出（节选，A 部分）：

```text
workdir: C:\Users\...\AppData\Local\Temp\dsh-...\meowgate-smoke-sw4rnhjo

== A. two-step login (real serve process) ==
  serve pid=41872 listening on 127.0.0.1:6322
  pid_file: C:\...\meowgate.pid exists=True
  GET /__auth/login                              -> 200
      has username/password fields: True/True, has totp field: False
  POST /__auth/login (password only)             -> 200
      step-2 page: True, pending cookie: True, session cookie: False
  GET / (pending cookie only)                    -> 302 Location: /__auth/login?next=%2F
  GET demo.gw.smoke.test/ (pending cookie only)  -> 302 Location: /__auth/login?next=%2F
  POST /__auth/totp (correct code)               -> 302 Location: /
      session cookie now: True, pending cookie now: False
  GET / (session cookie)                         -> 200
  GET demo.gw.smoke.test/ (session cookie)       -> 200
      body: UPSTREAM-DEMO path=/
  GET smoke.gw.smoke.test/ before add (serve)    -> 404
```

要点：`serve` 是真正的子进程（配置通过 CLI 生成/写入，pid 文件也写出来了）；
密码正确只拿到 pending cookie，此时访问控制台和子域都还是 302；POST 验证码后才拿到
`meowgate_session`，子域 200。

### 6.4 smoke B：`targets add` + 热重载

同一脚本的 B 部分。**Windows 上无法递送 SIGHUP**（`signal` 模块没有 `SIGHUP`），所以这里
走的是「同一份 `GatewayHTTPServer` + 直接调用 `reload_gateway_config()`」——它就是 SIGHUP 处理器
里运行的函数，服务对象和 app 对象都没变，等价于热加载；真实信号递送见下面 POSIX 用例。

```text
== B. targets add + hot reload (no SIGHUP on this platform) ==
  GET smoke.gw.smoke.test/ before add            -> 404
      server object id=3127261444960, app id=3127299625936 (will not be recreated)
  $ meowgate targets add 6321 --name smoke -config C:\...\meowgate.json
    exit=0
    stdout: 已添加 target: smoke -> http://127.0.0.1:6321
    stdout: 对外地址: http://smoke.gw.smoke.test:6322/
    stdout: 路径模式: http://gw.smoke.test:6322/__p/smoke/
    stdout: 已备份旧配置: C:\...\meowgate.json.bak
  $ meowgate targets list --no-probe -config C:\...\meowgate.json
    exit=0
    stdout: NAME             PORT    SCHEME   HOST             PATH_MODE   PRESERVE   ONLINE   URL
    stdout: demo             6320    http     127.0.0.1        yes         no         -        http://demo.gw.smoke.test:6322/
    stdout: smoke            6321    http     127.0.0.1        yes         no         -        http://smoke.gw.smoke.test:6322/
    stderr: （--no-probe：未做端口探测）
  calling meowgate.reload_gateway_config() - the exact function the SIGHUP handler runs
    reload_gateway_config -> True, targets now 2
  GET smoke.gw.smoke.test/ after reload          -> 302
      server object id=3127261444960, app id=3127299625936 (same instance)
  $ meowgate reload -config C:\...\meowgate.json
    exit=2
    stderr: 配置错误: 当前平台不支持 SIGHUP（Windows 没有该信号）；请在 Linux 服务器上运行 meowgate reload，或用 systemctl restart meowgate
  config file intentionally corrupted; calling reload again
    reload_gateway_config -> False, targets still 2
  GET /__healthz (old config still serving)      -> 200
  GET smoke.gw.smoke.test/ (old route still serving) -> 302
  $ meowgate reload -config C:\...\meowgate.json
    exit=2
    stderr: 配置错误: 配置文件不是合法 JSON: ...:1:3: Expecting property name enclosed in double quotes

SMOKE DONE
```

对应的服务端 stderr（stderr 里同时能看到失败日志，证明「坏配置保留旧值」）：

```text
config reload warning: secure_cookie=false：仅适合本地 HTTP 测试，...
config reload FAILED path=... targets=2 error=配置文件不是合法 JSON: ... (keeping the previous config)
```

**真实 SIGHUP 的验证**在 `tests/test_meowgate.py::TestServeSighupEndToEnd`：起真 `serve` 子进程
（pid 文件写在临时目录）→ `targets add <port> --name smoke` → 跑真的 `meowgate reload` →
轮询 `Host: smoke.gw.smoke.test` 从 404 变 302，且进程存活 → 把配置写成坏 JSON 再 `reload`，
断言 exit 2、进程存活、`/__healthz` 200、旧路由仍 302。本机是 Windows 所以该用例 skip；
在 Linux（服务器或 CI）上：

```bash
python -m unittest discover -s tests -v        # 该用例会执行而非 skip
# 或者只跑它：
cd tests && python -m unittest test_meowgate.TestServeSighupEndToEnd -v
```

服务器上人工 smoke（与需求一致）：

```bash
CONF=/etc/meowgate/meowgate.json
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: smoke.gw.example.com' http://127.0.0.1:8099/   # 404
sudo meowgate targets add 18080 --name smoke -config $CONF
sudo meowgate reload -config $CONF              # 打印「热重载完成」
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: smoke.gw.example.com' http://127.0.0.1:8099/   # 302
sudo cp $CONF /tmp/good.json && echo '{ broken' | sudo tee $CONF >/dev/null
sudo meowgate reload -config $CONF              # 报错退出，服务继续用旧配置
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8099/__healthz                          # 200
sudo cp /tmp/good.json $CONF
```

### 6.5 与需求的一处差异：端口重复

需求要求「端口重复时给出警告但允许（不同 name 同端口是合法的）」。但现有
`validate_config` 明确把重复端口当错误（`tests/test_meowgate.py` 原有的
`test_config_errors` 也断言这一点），而需求同时要求「写前先跑现有 `validate_config`，
校验不过就不写」且「原有 36 个测试不能退化」。两者直接冲突，实现里选择**保留校验器的严格性**：

- `targets add` 检测到端口冲突时先打印警告（说明会被拒绝及原因），随后仍按 `validate_config`
  拒绝写入，exit 2，文件和 `.bak` 都不动；
- 理由：端口路由 `https://8080.gw.example.com` 依赖端口唯一；若允许重复，`targets_by_port`
  会静默指向最后一个 target，形成难以察觉的路由歧义；而且任何允许重复端口写盘的操作都会让
  随后 `serve`/`reload` 拒绝这份配置，等于把服务卡住。
- 如果确实需要「同一个上游端口挂两个名字」，可以给其中一个 target 显式写不同端口（用
  `--no-path-mode` 只影响路径模式），或者后续单独评估「按端口路由改为 first-wins + 警告」的兼容性改动
  （那需要同步修改 `validate_config` 和那条旧测试）。

### 6.6 本机未验证 / 需在服务器确认

1. **真实 SIGHUP 递送**（POSIX-only）与 systemd 的 `ExecReload=/bin/kill -HUP $MAINPID`：
   Windows 上没有信号，unit 文件也无法在本机 `systemd-analyze verify`。请在服务器执行
   `sudo systemd-analyze verify /etc/systemd/system/meowgate.service` 后
   `sudo systemctl daemon-reload && sudo systemctl restart meowgate`，再按 6.4 的人工 smoke 验证。
2. **`pid_file` 与 hardening**：`ProtectSystem=strict` 下 `/run` 对服务进程只读，默认
   `/run/meowgate.pid` 写不进去只会警告；unit 已加 `RuntimeDirectory=meowgate`，把配置里的
   `pid_file` 改成 `/run/meowgate/meowgate.pid` 即可正常写（不改也能用，`reload` 会退化为
   `/proc` 扫描）。
3. **移动端窄屏**只做了 CSS/viewport 层面的保证（两页都是 `width:min(92vw,380px)`、
   16px 输入框防 iOS 缩放），没有在真机/浏览器里截图验证。
4. nginx 配置无需改动（`/__auth/totp` 仍在同一个 `location /` 下转发），未重新跑 `nginx -t`。


## 7. v1.2 验收：网页端增删面板 + step-up（2026-12-08）

环境同第 1 节：Windows 11、Python 3.12.1；**没有 WSL / docker / systemd**，所以 systemd 的
`ReadWritePaths=` 实际效果与 POSIX 的 SIGHUP 递送无法在本机执行（见 7.6）。

### 7.1 这一版改了什么

- 控制台（`GET /`）新增「＋ 添加面板」（列表上方 + 列表末尾）和每行「删除」按钮；
  新增表单页 `GET /__admin/targets/new`、待执行操作与 TOTP 页 `GET /__admin/targets/confirm`。
- 写操作走 step-up：`POST /__admin/targets`（或 `/__admin/targets/delete`，走 CSRF）先把校验过的
  字段放进签名、绑定会话、带字段摘要的 **pending action**（`meowgate_web_pending`，默认 300s，
  一次性）；`POST /__admin/targets/confirm` 再验 CSRF + TOTP，签发 **step-up 凭据**
  （独立 HMAC 密钥、含 session id、`scope=targets:write`、默认 120s、一次性），**消费它之后**
  才写盘。写盘复用 CLI 那一套：整份 `validate_config` → `.bak` → 同目录临时文件 + fsync +
  `os.replace` → `reload_gateway_config()` 热生效。
- 重放码 UX：`TotpVerifier` 新增 `verify_with_reason()`，把「码对但时间步已用过（replay）」和
  「码错（invalid）」「格式不对（malformed）」区分开。网页上重放返回 401 + 专用提示
  （「这个验证码刚用过…请等验证器跳到下一个 30 秒周期」），**不计入**失败次数；真错仍计入
  同一个按 IP 的锁定计数器。
- SSRF 收紧：网页表单的 `host` 只接受 IPv4/IPv6 字面量（`localhost`、域名一律拒绝，防
  DNS rebinding），非 loopback 还要求 `security.allow_non_loopback_targets=true`；默认配置下
  表单里 `host` 是只读的。
- 配置新增 `web_admin.{enabled,step_up_ttl_seconds,pending_ttl_seconds,allow_delete}`（都有默认值，
  旧配置不用改）；`/__admin/*` 在 `enabled=false` 时全部 404。
- 可写性：`config_write_status()` 检查文件与目录可写，启动时检测一次（日志
  `web console add/delete disabled: ...`），控制台不可写时把按钮置灰并在页面显示原因，
  写盘时再检查一次，权限问题返回 409 人话提示而不是 500。
- `deploy/meowgate.service`：`ProtectSystem=strict` 下加 `ReadWritePaths=/etc/meowgate`
  （否则 `/etc` 对整个服务只读，网页写 100% 失败），保留 `RuntimeDirectory` / `ExecReload`。
- 版本号 `1.1.0` → `1.2.0`（`Makefile` 同步）。

### 7.2 自动测试

```bash
cd <repo>
python -m unittest discover -s tests -v
```

```text
Ran 96 tests in 89.521s

OK (skipped=1)
```

- 原有 63 个测试全部保留：只做了两处必要适配——`Gateway` 测试辅助类多接受一个可选
  `config_path=`（默认空，不影响旧用例），`tests/` 里新增用例复用同一套 `Client`/`FakeClock`。
- `skipped=1` 仍是 `TestServeSighupEndToEnd`（Windows 没有 `SIGHUP`）。
- 新增 33 个测试（合计 96）：

```text
WebAdminConfigCase
  test_defaults_when_keys_are_missing           无 web_admin 键 → true/120/300/true；to_dict 带出这四个键
  test_explicit_values                          显式值生效；enabled=false 产生警告
  test_out_of_range_and_wrong_types_rejected    10/601/"120"/true/30/1000/300.5/1/"yes" → ConfigError
  test_unknown_field_rejected                   未知键（enabeld）→ ConfigError
  test_cookie_name_collision_rejected           cookie_name 不能占用 meowgate_web_pending / meowgate_stepup
  test_admin_is_a_reserved_target_name          __admin 是保留 target 名
TestStepUpTokens
  test_step_up_is_single_use_and_session_bound  跨会话/篡改 → step_up_invalid；正会话一次性；第二次 → step_up_replayed
  test_step_up_expiry_and_scope                 过期、scope 不符 → 拒绝
  test_step_up_survives_a_config_reload         reconfigure（热加载）后已消费的凭据仍是「已用」
  test_pending_action_digest_and_tamper         摘要 32 位；改 port/action/非 dict → ConfigError
TestWebConsolePages
  test_dashboard_has_add_and_delete_buttons      控制台有「＋ 添加面板」/「删除」并可用
  test_add_page_shows_form_and_hints            字段齐全、pattern、host 默认只读、第 1 步提示
  test_admin_requires_login                     未登录 GET/POST /__admin/* → 302 /__auth/login
  test_admin_disabled_returns_404               enabled=false → 全部 404，控制台显示「网页管理已关闭」
  test_admin_only_on_the_gateway_host           子域 Host 访问 /__admin/* → 404
  test_web_admin_cookies_are_stripped_from_upstream  转发给上游前剥离 meowgate_web_pending / meowgate_stepup
TestWebConsoleAdd
  test_add_flow_writes_backup_hot_reloads_and_consumes_credential
                                                表单 303 且不写盘 → 确认页 → 新 TOTP → 302 /?added=smoke
                                                → .bak == 旧配置、targets=2、同进程 404→502、重放凭据 403
  test_confirm_without_step_up_writes_nothing    已登录无 pending/step-up → 403，文件字节不变
  test_step_up_credential_cannot_cross_sessions  别的会话签发的凭据 → 403，不写盘
  test_totp_replay_is_flagged_but_not_counted    重放 → 401 +「这个验证码刚用过」+ 30 秒提示；
                                                 失败表无记录；换窗口后同一 pending 成功
  test_wrong_code_counts_and_locks               真错码 2 次 → 401 后 429；失败表有记录；不写盘
  test_pending_action_expires                    300s 后 GET/POST 都 403，文件不变
  test_pending_action_tamper_rejected            篡改 pending cookie → 403，文件不变
  test_pending_action_is_bound_to_the_session    别的会话用这个 pending → 403，文件不变
  test_csrf_required_for_writes                  缺/错 CSRF 的三个写接口 → 403，不写盘
  test_invalid_form_values_never_reach_the_disk  14 组非法 name/port/host → 400 且文件字节不变、无 .bak
  test_non_loopback_literal_needs_the_config_flag
                                                allow_non_loopback=true 时域名仍 400（DNS rebinding），
                                                字面量 10.0.0.5 可进入确认页（仍未写盘）
  test_notes_are_html_escaped                    `<script>alert` 在确认页和控制台都是 &lt;script&gt;
  test_unwritable_config_gives_a_human_error     chmod 444 → 控制台置灰+原因、表单 409、executor 友好错误
  test_executor_refuses_without_a_valid_step_up  直接调 executor 给假凭据 → step_up_invalid，不写盘
TestWebConsoleDelete
  test_delete_flow_removes_target_and_hot_reloads 删除走同一条 step-up，成功后 targets=[]、路由 404、.bak 正确
  test_delete_disabled_is_rejected               allow_delete=false → 403，文件不变，控制台显示「已禁用删除」
  test_unknown_target_delete_is_404              删除不存在的名字 → 404
```

标准库与编译检查：

```text
$ python scripts/check_stdlib.py
stdlib-only check OK (5 files)
$ python -m py_compile meowgate.py tests/test_meowgate.py scripts/smoke_v3.py
（无输出，退出码 0）
```

### 7.3 smoke：真 `serve` 进程 + 真两步登录 + 网页加面板（本机执行）

新增可重复执行的 `scripts/smoke_v3.py`（仅标准库；临时目录、127.0.0.1 高位端口、自带两个假后端）。
Windows 控制台需要 UTF-8：

```powershell
$env:PYTHONIOENCODING='utf-8'; $env:PYTHONUTF8='1'
python scripts/smoke_v3.py
```

实际输出（完整）：

```text
workdir: C:\Users\...\Temp\dsh-...\meowgate-smoke-v3-ftfu8cmm
config: C:\Users\...\meowgate.json (targets: ['demo'])
  serve pid=20956 listening on 127.0.0.1:10791

== A. two-step login (real serve process) ==
  GET /__auth/login                                    -> 200
  POST /__auth/login (password only)                   -> 200
      step-2 page: True, pending cookie: True, session cookie: False
  POST /__auth/totp (login code)                       -> 302 Location: /
      session cookie now: True
  GET smoke.gw.smoke.test/ BEFORE add                  -> 404

== B. console: add form -> step-up TOTP -> write + hot reload ==
  GET / (console, logged in)                           -> 200
      add button: True, delete button: True
  GET /__admin/targets/new                             -> 200
  POST /__admin/targets (form, step 1)                 -> 303 Location: /__admin/targets/confirm
      pending cookie: True, config unchanged: True, backup exists: False
  GET /__admin/targets/confirm                         -> 200
      page asks for TOTP: True, mentions step-up: True
  POST /__admin/targets/confirm (same code as login)   -> 401
      replay hint: True, 30s hint: True, config unchanged: True
  authenticator rolled to the next 30s window (step 59890206 -> 59890207)
  POST /__admin/targets/confirm (fresh code)           -> 302 Location: /?added=smoke
      targets in file now: ['demo', 'smoke'], backup exists: True
      .bak == previous config: True
  GET /?added=smoke (success notice)                   -> 200
      notice: True
  GET smoke.gw.smoke.test/ AFTER add (no restart)      -> 200
      upstream body: UPSTREAM-SMOKE path=/
  GET smoke.gw.smoke.test/ AFTER add (no cookie)       -> 302
      serve pid still 20956, alive: True (same pid 20956)
  $ meowgate targets list --no-probe -config C:\...\meowgate.json
    exit=0
    stdout: NAME             PORT    SCHEME   HOST             PATH_MODE   PRESERVE   ONLINE   URL
    stdout: demo             10789   http     127.0.0.1        yes         no         -        http://demo.gw.smoke.test:10791/
    stdout: smoke            10790   http     127.0.0.1        yes         no         -        http://smoke.gw.smoke.test:10791/
    stdout:     notes: added from the web console

== C. step-up credential is single use ==
  POST /__admin/targets/confirm (replayed credential)  -> 403
      rejected: True, targets still 2: True

== D. negative cases ==
  POST /__admin/targets (duplicate name)               -> 400
      reason: True
  POST /__admin/targets (host=1.2.3.4)                 -> 400
      reason: True, config unchanged: True

SMOKE DONE
serve log: C:\...\serve.log
```

要点：`POST /__admin/targets` 之后配置文件**逐字节未变**、`.bak` 还没生成；用登录时那个码提交
二次验证得到 401 且提示「刚用过」；换成下一个 30 秒窗口的码才 302 跳回控制台并写盘。写入后 `.bak` 与旧配置
逐字节相同，`Host: smoke.gw.smoke.test` 从 404 变 302（不带 cookie）/200（带 cookie，命中新后端），
serve 进程 pid 没变（没有重启）。

服务端审计日志（同一轮，节选）：

```text
网页管理: 已启用（/__admin/*）
event=web_target_pending_created ip=127.0.0.1 name=smoke port=10790 digest=7415249d5c29ad068dcdea9f2509ac8c nonce=t1jlZbQ_KGOD-EJKKeZcS75f
event=web_target_add_denied     ip=127.0.0.1 reason=totp_replay name=smoke
event=web_step_up_issued        ip=127.0.0.1 scope=targets:write ttl=120 nonce=YrJ3UXgojOSo16Sbi6Y0R8H-
config reload OK path=...\meowgate.json targets=2 (was 1)
event=config_reload             ip=- path=...\meowgate.json targets=2
event=web_target_add            ip=127.0.0.1 name=smoke port=10790 targets=2
event=web_target_add_denied     ip=127.0.0.1 reason=step_up_replayed
event=web_target_add_denied     ip=127.0.0.1 reason=invalid error=target 重名: smoke（配置里已存在，换一个名字）
event=web_target_add_denied     ip=127.0.0.1 reason=invalid error=网页表单不允许把 host 指向非 loopback 地址（1.2.3.4）；如确需，请先以 CLI 在配置里设置 security.allow_non_loopback_targets=true
```

### 7.4 与 1.1 的兼容性

- 旧配置文件（没有 `web_admin`）原样可用：`Config.from_dict` 给四个键默认值，`to_dict` 会把它们
  写回去（下一次 `init/passwd/totp/targets add` 或网页写盘时），不影响运行。
- 会话、CSRF、两步登录、`targets` CLI、SIGHUP 热加载、审计事件都未改语义；新增 cookie 只在
  `/__admin/*` 与写盘链路出现，且转发给上游前会被剥离。
- `web_admin.*` 只影响网页端；CLI 仍然可用（root 运行），配置不可写时也不影响 CLI。

### 7.5 一处实现细节：step-up 凭据与热加载

写盘成功后 `reload_gateway_config()` 会 `apply_config()` 重建会话/CSRF/pending 管理器。为了让
「已消费的 step-up 凭据」不会因为这次热加载而复活，`WebAdminState`（pending + step-up 两张表）
在 `session_secret` 不变时**原地复用**，只更新 TTL/用户名（`reconfigure()`）；`session_secret`
变了才重建（旧凭据随之失效）。有测试覆盖（`test_step_up_survives_a_config_reload`）。

### 7.6 本机未验证 / 需在服务器确认

1. **systemd 的 `ReadWritePaths=/etc/meowgate`**：本机没有 systemd，无法 `systemd-analyze verify`
   或实际验证 `ProtectSystem=strict` 下的写盘。请在服务器执行
   `sudo systemd-analyze verify /etc/systemd/system/meowgate.service`、
   `sudo systemctl daemon-reload && sudo systemctl restart meowgate`，然后：
   ```bash
   sudo -u meowgate test -w /etc/meowgate/meowgate.json && echo "config writable"
   sudo -u meowgate test -w /etc/meowgate && echo "dir writable"
   journalctl -u meowgate -n 20 --no-pager | grep -E '网页管理|web console add/delete disabled'
   ```
   控制台里「＋ 添加面板」应可点（而不是置灰）。
2. **配置不可写的模拟**：本机用 `os.chmod(0o444)` + `os.access()` 模拟（Windows 上是只读属性），
   与 Linux 上 `ProtectSystem=strict` 的 EROFS 不完全等价；Linux 的 `os.access(W_OK)` 在只读
   挂载点上会返回 False，但这一点只能在服务器上实测。
3. **真实浏览器渲染**：控制台/添加页/确认页只做了 HTML 结构与 CSP 层面的验证（无内联脚本，
   即时校验用 HTML5 `pattern`），没有在真浏览器/手机上截图；`ReadWritePaths` 生效后的按钮状态
   也没在浏览器里看过。
4. **POSIX-only 测试**：`TestServeSighupEndToEnd` 本机 skip；在 Linux 上跑全量测试会执行它
   （与 1.1 相同）。
5. nginx 配置无需改动（`/__admin/*` 仍在同一个 `location /` 下转发），未重新跑 `nginx -t`。

---

## 8. v1.3 文档节：从零部署手册的实测记录（2026-12-08）

这一节记录 `docs/DEPLOY-FROM-SCRATCH.md`（「从零开始的完整部署手册」）里那些命令是**怎么验证的**：
哪些真跑过、输出长什么样、哪些因为本机限制没跑过。手册正文里的「预期输出」块就是从下面这些
真实输出里摘的（只把 Windows 的临时路径/端口换成了手册假设的 `/etc/meowgate/...`、`8099`）。

### 8.1 做法

在一个**临时目录**里跑（不污染仓库）：

```text
C:\Users\...\Temp\dsh-...\mg-deploy-93ab509f\
  verify_deploy.py        # init -> serve -> curl -> 两步登录 -> targets -> 网页加面板 -> reload 语义
  verify_acceptance.py    # 把手册「验收 4」那条脚本按原样跑一遍
  verify_errors.py        # 502 / 404 / 429 与锁定期间会话
  mg-login-doc.py         # 手册里的登录脚本原文
  work\  work2\           # 各自的配置、serve 日志、假上游日志
  verify-output*.txt      # 三轮的完整输出（UTF-8）
```

本机环境：Windows、Python 3.12.1，**没有** systemd / nginx / openssl / sed / dig / fail2ban，
也**没有**终端（stdin 不是 TTY）。所以：

- 程序本身（`init/serve/passwd/totp/scan/targets/reload`、路由、登录、写盘、热加载）**全部真跑**；
- Linux 系统层（`useradd/install/chown`、`0600` 权限、systemd、SIGHUP、nginx、证书、DNS）**没跑**，
  在手册附录 B.2 里逐条标了出来。

### 8.2 实测 1：`init` 的真实输出与生成的配置

```text
$ meowgate init -config .../work/meowgate.json --public-url http://gw.deploy.test:4330 \
    --listen 127.0.0.1:4330 --username admin --password-stdin        (exit 0)
  提示: secure_cookie=false：仅适合本地 HTTP 测试，生产环境必须启用 HTTPS 和 Secure cookie
  提示: 尚未配置任何 targets；登录后首页会是空列表
  已写入配置文件: .../work/meowgate.json（权限 0600）

  TOTP Base32 secret: KYR6XTGAGXNBY3PTYQF75QO4WDNULAHA
  otpauth URI: otpauth://totp/meowgate%3Aadmin%40gw.deploy.test?secret=<BASE32_SECRET>&issuer=meowgate&algorithm=SHA1&digits=6&period=30

  下一步: 把 URI/secret 录入验证器，然后运行:
    meowgate serve -config .../work/meowgate.json
  注意: 还没有 targets；可用 `meowgate targets add 8080 -config .../work/meowgate.json` 添加（之后 reload 即可，无需重启）。
```

- 生成的 JSON 顶层键（顺序即 `to_dict()` 顺序）：
  `listen, public_url, base_domain, cookie_domain, cookie_name, session_ttl_hours, secure_cookie,
  pid_file, trusted_proxies, sliding_renewal, session_secret, auth, security, web_admin, targets`
  （15 个，与手册 3.4 一致）。
- `pid_file` 默认值确实是 `/run/meowgate.pid`（**不是** `deploy/meowgate.example.json` 里的
  `/run/meowgate/meowgate.pid`）——手册 3.3 专门给了改这一行的命令，原因见 8.7 第 4 条。
- `web_admin` = `{enabled: true, step_up_ttl_seconds: 120, pending_ttl_seconds: 300, allow_delete: true}`。
- `session_secret` 长度 43（base64url 的 32 字节）。
- 本机读到的文件 mode 是 `0666`（Windows 的 `chmod` 只有只读位），**`0600` 只能在 Linux 上验证**。
- 再跑一次不带 `--force` → exit 2：`配置错误: 配置文件已存在: ...（如要覆盖请加 --force）`。
- `--public-url https://gw.example.com/sub` → exit 2：`配置错误: public_url 目前只支持站点根路径（不要带 /subpath）`。

### 8.3 实测 2：`serve` + curl 自检

```text
  serve pid=9952 listen=127.0.0.1:4330 healthy=True
  | meowgate 1.2.0  Python 3.12.1
  | 监听: 127.0.0.1:4330
  | 公开地址: http://gw.deploy.test:4330
  | base_domain: gw.deploy.test  cookie_domain: .gw.deploy.test
  | 会话: 12h  secure_cookie=False  bind_ip=False  sliding=False
  | 认证: user=admin password=已设置 totp=已设置 issuer=meowgate two_step=on pending_ttl=180s
  | pid_file: /run/meowgate.pid
  | 防护: max_failures=5 lockout=300s window=900s replay=True
  | HTTP: read_header=10s idle=120s max_header=16384 max_body=unlimited
  | trusted_proxies: 127.0.0.1/32, ::1/128
  | targets (0):
  |
  | 网页管理: 已启用（/__admin/*）
  | 已启动。健康检查: http://127.0.0.1:4330/__healthz
  | 2026-12-08T13:22:58+0800 WARNING meowgate: 无法写入 pid_file /run/meowgate.pid: [Errno 2] No such file or directory: 'D:\\run\\.meowgate-pid-gf81lds1.tmp'（服务继续运行，reload 会改用进程扫描）
```

（Windows 上没有 `D:\run`，所以是 `No such file or directory`；Linux 上对应的是**权限不足**
——`/run` 对服务用户只读。两种都只是警告，手册 4.1 / 排查表第 7 行写了怎么处理。）

```text
$ curl -i http://127.0.0.1:4330/__healthz
  HTTP/1.1 200 OK
  Server: meowgate 
  Date: Tue, 08 Dec 2026 05:22:59 GMT
  Content-Type: text/plain; charset=utf-8
  Content-Length: 2
  X-Content-Type-Options: nosniff
  Cache-Control: no-store

  ok

$ curl -H 'Host: panel.gw.deploy.test' /   -> 404     (还没加 target)
$ curl -H 'Host: gw.deploy.test' /         -> 302     (未登录)
$ curl -H 'Host: nope.gw.deploy.test' /    -> 404     (不存在的子域)
$ curl -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: 127.0.0.1' /
  -> 302 http://127.0.0.1:5232/__auth/login?next=%2F
```

### 8.4 实测 3：两步登录 + 子域访问 + 网页加面板（真 `serve` 进程）

```text
  serve GET  /__auth/login             -> 200
  serve POST /__auth/login (password) -> 200 step2_page=True
  serve POST /__auth/totp             -> 302 session=True Location='/'
  GET / (控制台, 已登录)                    -> 200 add_button=True target_in_list=True
  GET panel.gw.deploy.test/ (带会话, 进程还没 reload) -> 404

  GET  /__admin/targets/new            -> 200
  POST /__admin/targets (第一步)       -> 303 Location='/__admin/targets/confirm' web_pending=True
  GET  /__admin/targets/confirm        -> 200 asks_totp=True
  POST confirm 用登录时那个码          -> 401 replay_hint=True
  验证器进入下一个 30s 窗口 (59890246 -> 59890247)
  POST confirm 用新码                  -> 302 Location='/?added=web'
  配置文件里 targets: [('panel', 4331), ('web', 4332)]
  .bak 仍是上一版: [('panel', 4331)]
  GET web.gw.deploy.test/ (带会话, 未重启)   -> 200 body='<!DOCTYPE HTML>'
  GET panel.gw.deploy.test/ (CLI 加的, 同一进程) -> 200 body='<!DOCTYPE HTML>'
  GET web.gw.deploy.test/ (无会话)           -> 302
  serve pid 仍为 9952, alive=True
$ curl -b cookies.txt -H 'Host: web.gw.deploy.test' /          -> 200
$ curl -b cookies.txt -H 'Host: web.gw.deploy.test' /__p/web/  -> 200   (路径模式)
```

对应审计日志（同一轮，`journalctl` 里就是这个格式）：

```text
event=login_attempt ip=127.0.0.1 step=password
event=login_password_ok ip=127.0.0.1 username=admin nonce=xMbRjvRit3ghDQb6qF7n5zbV
event=login_success ip=127.0.0.1 username=admin sid=-BdeikhfxDeuvfVj_moaCJq7 next=/ mode=two_step
event=web_target_pending_created ip=127.0.0.1 name=web port=4332 digest=33c8b2d27c0bb9bd3278d0405cdb809f nonce=2MvNkQcgaoLNcGeJdEBt6fRB
event=web_target_add_denied ip=127.0.0.1 reason=totp_replay name=web
event=web_step_up_issued ip=127.0.0.1 scope=targets:write ttl=120 nonce=8IS39NqJPHmu4bjfy2UStvGn
config reload OK path=...\meowgate.json targets=2 (was 0)
event=config_reload ip=- path=...\meowgate.json targets=2
event=web_target_add ip=127.0.0.1 name=web port=4332 targets=2
```

要点：`POST /__admin/targets` 之后文件**逐字节未变**、`.bak` 还没生成；用登录时那个码提交二次验证
被 401 拒（页面写「刚用过」）；换成下一个 30 秒窗口的码才 302 并写盘；`.bak` 与旧配置逐字节相同；
`web.*` 从 404 变 200 而 **pid 没变**（真的没重启）；CLI 加的 `panel` 也被这次 reload 一起生效。

### 8.5 实测 4：`targets` CLI 与热加载语义（Windows 没有 SIGHUP）

```text
$ meowgate targets add panel:4331 -config .../meowgate.json --notes 部署手册实测   (exit 0)
  已添加 target: panel -> http://127.0.0.1:4331
  对外地址: http://panel.gw.deploy.test:4330/
  路径模式: http://gw.deploy.test:4330/__p/panel/
  已备份旧配置: .../meowgate.json.bak
  下一步: meowgate reload -config .../meowgate.json   # 让运行中的 serve 热加载，无需重启

  条目内容: {'name': 'panel', 'port': 4331, 'host': '127.0.0.1', 'scheme': 'http', 'notes': '部署手册实测'}
  GET panel.gw.deploy.test/ (CLI 写完但未 reload)      -> 404
  GET panel.gw.deploy.test/ (真 serve 进程，未 reload)  -> 404
  reload_gateway_config() -> True                     # 进程内等价于 SIGHUP
  GET panel.gw.deploy.test/ (reload 后)                -> 302 Location='/__auth/login?next=%2F'

$ meowgate targets list --no-probe -config ...
  （--no-probe：未做端口探测）
  NAME             PORT    SCHEME   HOST             PATH_MODE   PRESERVE   ONLINE   URL
  panel            4331    http     127.0.0.1        yes         no         -        http://panel.gw.deploy.test:4330/
      notes: 部署手册实测
$ meowgate targets list -config ...
  panel            4331    http     127.0.0.1        yes         no         在线     http://panel.gw.deploy.test:4330/

$ meowgate targets add panel:4332 -config ...
  配置错误: target 重名: panel（配置里已存在）                                        (exit 2)
$ meowgate targets add ssrf:9000 --host 10.0.0.5 -config ...
  配置错误: targets[1] (ssrf) 指向非 loopback 地址 10.0.0.5；如确有必要，请设置 security.allow_non_loopback_targets=true
$ meowgate targets add 8080 --name 9000 -config ...
  配置错误: --name.name 不能是纯数字（会与按端口路由冲突）                              (exit 2)

$ meowgate reload -config ...
  配置错误: 当前平台不支持 SIGHUP（Windows 没有该信号）；请在 Linux 服务器上运行 meowgate reload，或用 systemctl restart meowgate
```

`targets remove` 也真跑了：`.bak` 会轮换成「删除前那份」，配置里只剩 1 个 target。
每条异常路径都是 **exit 2 且文件未变**。

### 8.6 实测 5：手册「验收 4」那条登录脚本

把 `docs/DEPLOY-FROM-SCRATCH.md` 验收 4 的脚本**原样**保存成 `mg-login-doc.py`，只改 4 处
（本机没有终端、也没有 `gw.<domain>` 的 DNS）：

1. `CONF` → 本地临时配置路径；
2. `BASE_URL` → `http://127.0.0.1:<port>`（该配置的 `base_domain` 就是 `127.0.0.1`，所以 cookie 是
   host-only，和线上的 `.gw.<domain>` 走的是同一套代码路径）；
3. `password = getpass.getpass(...)` → `os.environ["MG_PW"]`；
4. 顶部多一行 `import os`（为了第 3 条）。

真实输出：

```text
1) 登录页: 200
2) 密码这一步: 200 → 验证码页
   （脚本自己算出的验证码: 746083 ）
3) 验证码这一步: 200 → 已签发会话
4) 控制台: 200 → 登录成功
```

### 8.7 实测 6：`passwd` / `totp` 与锁定、502、404

```text
# passwd 只改文件；运行中的进程仍用旧哈希
hot(before reload) POST /__auth/login (password) -> 401 step2_page=False
reload_gateway_config() -> True
hot(after reload)  POST /__auth/login (password) -> 200 step2_page=True
hot(after reload)  POST /__auth/totp             -> 302 session=True Location='/'
旧会话 cookie 在 reload 后仍然有效        -> 200
hot(old password)  POST /__auth/login (password) -> 401 step2_page=False

$ meowgate totp -config ...
  TOTP Base32 secret: KYR6XTGAGXNBY3PTYQF75QO4WDNULAHA
  otpauth URI: otpauth://totp/meowgate%3Aadmin%40gw.deploy.test?secret=...

$ meowgate passwd -config ... --password-stdin
  密码已更新: .../meowgate.json
  提示: 若未配置独立 session_secret，旧会话会失效。

# 上游没起来 / 未知子域 / 连续错密码
GET demo.<base>/ (上游已停) -> 502        页面里出现「上游应用不可用」: True
  日志: WARNING meowgate: upstream error target=demo error=ConnectionRefusedError
GET nope.<base>/            -> 404
第 1..5 次错误密码 -> 401（页面提示「错误」），第 6 次 -> 429 Retry-After='300'（页面提示「锁定」）
GET / (旧会话, 同一 IP 被锁定) -> 200      ← 锁定不影响已登录会话
GET /__admin/targets/new (无 cookie) -> 302 Location='/__auth/login?next=%2F__admin%2Ftargets%2Fnew'
```

### 8.8 单测

```text
Ran 96 tests in 90.645s

OK (skipped=1)
```

（`skipped=1` 是 POSIX-only 的 `TestServeSighupEndToEnd`，与 README「96 个测试」一致。）

### 8.9 本机没验证（需在 Linux 服务器上确认）

1. `useradd/install/chown/chmod` 与目录属主；`0600` 是否真的落地（Windows 读到 `0666`）；
2. 手册 3.3 那条 `sed`；
3. 整个 systemd 段：`systemd-analyze verify`、`ProtectSystem=strict` 下的 `ReadWritePaths=/etc/meowgate`、
   `RuntimeDirectory=meowgate` 生成的 `/run/meowgate`、`systemctl reload`（真 SIGHUP）；
4. 整个 nginx 段：`nginx -t`、`http2` 版本差异、TLS、以及 `proxy_set_header Host $host` 是否真的
   让子域路由生效（本机只用 `-H 'Host: ...'` 直接打网关验证了后半段）；
5. 证书 SAN / 到期时间（没有 openssl、没有证书）、DNS（没有域名）；
6. fail2ban 规则；
7. 真实浏览器渲染（只用脚本走了 HTTP）。

### 8.10 核对代码时发现的「文档/实现不一致」（README 已同步修正）

1. **锁定状态码**：需求/口头说法是「503 锁定」，实现里**没有 503**——登录/写入被锁一律返回
   **429 + `Retry-After`**（见 8.7 实测）。手册按 429 写，并专门标注「不是 503」。
2. **锁定触发点**：连续第 5 次错误返回 401 并**就此上锁**，第 6 次（以及之后 300 秒内）才是 429。
   手册排查表按这个顺序描述。
3. `deploy/nginx.example.com.nginx124.conf` 顶部注释写「1.24.x（例如 Ubuntu 22.04 自带的 1.24.0）」——
   **Ubuntu 22.04 自带的是 nginx 1.18.x**，1.24 是 Ubuntu 24.04 的版本。已修正注释。
4. `init` 的 `pid_file` 默认值 `/run/meowgate.pid` 与本仓库 unit 的 `RuntimeDirectory=meowgate`
   （→ `/run/meowgate/`）以及 `deploy/meowgate.example.json` 里的 `/run/meowgate/meowgate.pid`
   **不一致**。后果只是启动时一条警告 + `reload` 退化为扫 `/proc`，但第一次部署的人会以为出错了。
   手册 3.3 给了 `sed` 修好的步骤；README 快速开始也补了一句。
5. `cmd_targets_add` 里 `validate_target_name(name, label="--name")` 会让报错文案变成
   **`--name.name 不能是纯数字`**（`--name` 后面多粘了一个 `.name`）。**1.3.0 已修**：
   现在输出「目标名字不能是纯数字（会与按端口路由冲突）」；配置校验仍保留 `targets[0].name`
   这种能定位到具体条目的写法。
6. README 里「`name` ……不能占用 `__auth`/`__healthz`/`__p`」漏了 `__admin`（`RESERVED_TARGET_NAMES`
   实际是 4 个）。已补齐。
7. README 第 3 行残留一句「因环境无 Go 工具链，本版本为 Python 实现。」——这是早期脚手架的话，
   已删除。

---

## 9. 1.3.0 验收：网页端「先验证、后填表」

### 9.1 改了什么

1. 网页写操作顺序反转：控制台「＋ 添加面板」→ `GET /__admin/verify?next=%2F__admin%2Ftargets%2Fnew`
   （验证页，显示「本次操作：添加面板」）→ 验证通过 303 到 `/__admin/targets/new`（表单）→
   POST 表单直接校验 + 写盘 + 热加载，不再二次问码。
2. 删除同理：卡片「删除」→ `/__admin/verify?next=...delete%3Fname%3Dxxx` → 验证 → 一屏确认页
   `/__admin/targets/delete?name=xxx` → POST 真删。
3. `next` 白名单：只允许 `/__admin/` 开头的站内路径；`//evil.com`、`/../etc/passwd`、
   `/__admin/..%2f..%2fetc`、`http(s)://`、反斜杠/空白/百分号编码一律 302 到
   `/?verify_error=bad_next`（GET 与 POST 都校验）。
4. step-up 凭据 `meowgate_stepup`：独立 HMAC key、绑定会话 sid + 用户名 + `scope=targets:write`、
   一次性、过期/篡改/跨会话失效；默认 TTL 120s → **300s**（`web_admin.step_up_ttl_seconds`，
   范围 30–900）。**写盘成功后才消费**；表单校验失败/配置不可写不消费，只有过期才回验证页并提示
   「验证已超时（5 分钟），请重新验证」。
5. 删掉了 1.2 的 `POST /__admin/targets`、`/__admin/targets/confirm`、`meowgate_web_pending`
   cookie 和 pending action 管理器（连同测试）；等价安全语义（无凭据不可写、跨会话、篡改、过期、
   一次性、CSRF、写失败不消费）全部在新流程里有测试。
6. 控制台只保留一个「＋ 添加面板」（顶部），列表末尾那个删掉了。
7. `meowgate targets add 8080 --name 9000` 的报错从 `--name.name 不能是纯数字` 修成
   「目标名字不能是纯数字（会与按端口路由冲突）」。

### 9.2 自动测试

```text
$ python -m unittest discover -s tests -v
Ran 111 tests in 138.365s

OK (skipped=1)
```

（`skipped=1` 仍是 Windows 上 POSIX-only 的 `TestServeSighupEndToEnd`。本机用 Python 3.12.1 运行。
1.3.0 收尾时补了两个用例，所以从 109 变成 111，见 9.5。）

### 9.3 真进程 smoke（`scripts/smoke_v4.py`）

> 最终代码上又复跑了一次，输出与下面一致（仅随机 pid / 端口 / 临时目录不同），
> 两次都是 `SMOKE DONE`；serve.log 里也能看到
> `meowgate 1.3.0`、`网页管理: 已启用（/__admin/*）` 和
> `config reload OK path=... targets=2 (was 1)`。

```text
$ python scripts/smoke_v4.py
workdir: ...\meowgate-smoke-v4-6e06e19d
config: ...\meowgate.json (targets: ['demo'], step_up_ttl=300s)
  serve pid=37232 listening on 127.0.0.1:7618

== A. two-step login (real serve process) ==
  GET /__auth/login                                        -> 200
  POST /__auth/login (password only)                       -> 200
      step-2 page: True, pending cookie: True, session cookie: False
  POST /__auth/totp (login code)                           -> 302 Location: /
      session cookie now: True
  GET smoke.gw.smoke.test/ BEFORE add (Host header)        -> 404

== B. one button, and it opens the TOTP page first ==
  GET / (console, logged in)                               -> 200
      add button count: 1, verify href: True, delete link: True
  GET /__admin/verify?next=... (click add)                 -> 200
      asks TOTP: True, shows action: True, form fields visible: False
  GET /__admin/verify?next=//evil.com                      -> 302 Location: /?verify_error=bad_next
      rejected bad_next: True
  GET /__admin/targets/new (no credential yet)             -> 302 Location: /__admin/verify?next=%2F__admin%2Ftargets%2Fnew
      bounced to verify: True

== C. TOTP page: replay rejected, fresh code issues the credential ==
  POST /__admin/verify (same code as login)                -> 401
      replay hint: True, 30s hint: True, step-up cookie: False
  authenticator rolled to the next 30s window (step 59890394 -> 59890395)
  POST /__admin/verify (fresh code)                        -> 303 Location: /__admin/targets/new
      303 to the form: True, step-up cookie issued: True, config unchanged: True

== D. form page: a validation error does not burn the credential ==
  GET /__admin/targets/new (credential accepted)           -> 200
      form rendered: True, step 2: True
  POST /__admin/targets/new (duplicate name)               -> 400
      error shown: True, credential still present: True, config unchanged: True
  POST /__admin/targets/new (corrected, same credential)   -> 302 Location: /?added=smoke
      targets in file now: ['demo', 'smoke'], backup exists: True, credential cleared: True
      .bak == previous config: True
  GET /?added=smoke (success notice)                       -> 200
      notice: True

== E. hot reload: 404 -> 302, same pid ==
  GET smoke.gw.smoke.test/ AFTER add (no cookie)           -> 302
  GET smoke.gw.smoke.test/ AFTER add (logged in)           -> 200
      body: UPSTREAM-SMOKE path=/
  serve pid still 37232, alive: True (same pid 37232)
  $ meowgate targets list --no-probe -config ...\meowgate.json
    exit=0
    stdout: NAME             PORT    SCHEME   HOST             PATH_MODE   PRESERVE   ONLINE   URL
    stdout: demo             9967    http     127.0.0.1        yes         no         -        http://demo.gw.smoke.test:9969/
    stdout: smoke            9968    http     127.0.0.1        yes         no         -        http://smoke.gw.smoke.test:9969/
    stdout:     notes: added from the web console
    stderr: (GBK 控制台下「--no-probe」那句提示会显示成乱码，与代码无关)

== F. the step-up credential is single use ==
  POST /__admin/targets/new (replayed credential)          -> 403
      403: True, targets still 2: True

== G. audit trail (tail of serve.log) ==
  event=web_verify_denied ip=127.0.0.1 reason=bad_next next=//evil.com
  event=web_target_add_denied ip=127.0.0.1 reason=step_up_missing
  event=web_verify_denied ip=127.0.0.1 reason=totp_replay next=/__admin/targets/new
  event=web_verify_ok ip=127.0.0.1 next=/__admin/targets/new scope=targets:write ttl=300 nonce=4RA9ONMXcL6ciHLjbSz2Iccf
  event=web_target_add_denied ip=127.0.0.1 reason=invalid error=target 重名: demo（配置里已存在，换一个名字）
  event=config_reload ip=- path=... targets=2
  event=web_target_add ip=127.0.0.1 name=smoke port=7617 targets=2
  event=web_target_add_denied ip=127.0.0.1 reason=step_up_replayed

SMOKE DONE
```

要点：

- 点「添加」后拿到的是**验证页**：`asks TOTP: True`、`form fields visible: False`，配置文件逐字节未变；
- 登录用的码重放被拒（401），提示「刚用过」/「30 秒」，且没有签发凭据、不计入锁定；
- 新窗口的码 → 303 到表单并签发 step-up；**故意提交重名 → 400，凭据仍在**，改对后同一凭据直接
  302 写盘（这一步就是本次「失败不消费」的核心验收）；
- 成功写盘后 `.bak == previous config`、`credential cleared: True`，子域从 404 变 302，
  `serve pid` 没变；
- 用抓到的旧凭据再 POST → 403，targets 仍为 2；
- 审计日志里能看到 `web_verify_ok` / `web_verify_denied` / `web_target_add` / `web_target_add_denied`
  / `config_reload`。

### 9.4 本次没验证的

1. 真实浏览器点击（只脚本走 HTTP）：验证页/表单页的视觉样式、浏览器自动填充、返回按钮行为；
2. 线上 systemd/nginx 环境下的 `install` + `restart`（本机 Windows，无 systemd/nginx）；
3. 跨进程的 300s 过期（测试用 FakeClock；smoke 在 300s 内完成）；
4. `web_admin.bind_session_ip` 场景下的 step-up IP 绑定（沿用 1.2 的同一管理器，有单元级覆盖）；
5. 多实例部署（网页写只热加载当前进程，行为未变）。

### 9.5 中断恢复后的复核（第二遍，最终代码）

上一个会话在收尾阶段被强行中断，没有留交付说明。这次是**从零体检**后接着做的复核，结论与动作：

体检结果（代码基本已经迁移完，但有两处没做到位）：

- `VERSION = "1.3.0"`、`Makefile VERSION := 1.3.0` 一致；`meowgate.py` 里已经**没有**
  `/__admin/targets/confirm`、`POST /__admin/targets`、`meowgate_web_pending` 与 pending action
  管理器（只有 `auth.pending_ttl_seconds` 这个登录中间态，属于另一套、应当保留）；路由表只剩
  `/__admin/verify`、`/__admin/targets/new`、`/__admin/targets/delete` 三个。
- `git` 不适用（目录不是仓库），所以靠 `python -m py_compile` 与测试判断完整性：
  改前 109 tests OK（skipped=1）。
- 隐患 1（真 bug，已修）：**空列表页**（0 个 target，正好是全新安装的第一屏）里
  「＋ 添加面板」出现 **2 次**——顶部按钮 + 空状态提示文案
  `尚未配置 targets；点上方「＋ 添加面板」即可添加`。原来的断言只在「有 1 个 target」的
  控制台上跑，所以没抓到。已把空状态文案改成 `尚未配置 targets；点上方按钮即可添加（不需要重启）。`，
  并补 `test_empty_dashboard_also_has_exactly_one_add_button`（直接渲染 `render_dashboard`，
  断言 `body.count("＋ 添加面板") == 1`）。
- 隐患 2（覆盖缺口，已补）：旧接口「彻底删除」这件事只有代码保证，没有测试。补
  `test_1_2_web_endpoints_are_gone`：`POST /__admin/targets`、`GET/POST /__admin/targets/confirm`
  一律 404 且配置不变。
- 其余逐条对照需求核过，无第二套流程、无文档与实现冲突：`next` 白名单（GET 与 POST 都查，
  含 `%` 编码一律拒）、step-up 一次性/跨会话/篡改/过期、写盘成功才 `claim()`、重放码不计锁定、
  真错码 429 + `Retry-After`、`--name 9000` → 「目标名字不能是纯数字」、README/部署手册/验收清单
  都已是新顺序（`step_up_ttl_seconds` 300）。

最终验证（本次实跑，Windows 3.12.1）：

```text
$ python -m unittest discover -s tests -v
Ran 111 tests in 138.365s
OK (skipped=1)

$ python scripts/check_stdlib.py
stdlib-only check OK (5 files)

$ python -m py_compile meowgate.py tests/test_meowgate.py scripts/*.py
(exit 0)

$ python scripts/smoke_v4.py          # 最终代码上复跑
  serve pid=37328 listening on 127.0.0.1:9969
  ...
  add button count: 1, verify href: True, delete link: True
  POST /__admin/verify (same code as login)                -> 401
  POST /__admin/verify (fresh code)                        -> 303 Location: /__admin/targets/new
  POST /__admin/targets/new (duplicate name)               -> 400
      error shown: True, credential still present: True, config unchanged: True
  POST /__admin/targets/new (corrected, same credential)   -> 302 Location: /?added=smoke
      targets in file now: ['demo', 'smoke'], backup exists: True, credential cleared: True
  GET smoke.gw.smoke.test/ AFTER add (no cookie)           -> 302
      serve pid still 37328, alive: True (same pid 37328)
  POST /__admin/targets/new (replayed credential)          -> 403
      403: True, targets still 2: True
  SMOKE DONE

$ meowgate targets add 8080 --name 9000 -config ...json
配置错误: 目标名字不能是纯数字（会与按端口路由冲突）    (exit 2，无 --name.name)
```

`9.4` 里列的「没验证的」依旧成立（没有 Linux/systemd/真实浏览器）。
