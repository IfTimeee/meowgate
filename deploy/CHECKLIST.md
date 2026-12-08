# 上线检查清单（nginx + meowgate）

> 目标：`https://gw.example.com` 打开控制台，`https://<target>.gw.example.com` 打开面板（把
> `example.com` 换成你自己的域名）。
> 前置：DNS 的 `gw` 与 `*.gw` 两条 A/AAAA 记录都是**灰云（DNS only）**；
> 证书已签在 `/etc/letsencrypt/live/gw.example.com/`（SAN 同时含 `gw.example.com` 与 `*.gw.example.com`）。
> 按顺序做，任何一步不过就先停下修，别 reload。
>
> 下文统一按「项目目录在 `/opt/meowgate`、配置在 `/etc/meowgate`」书写；实际路径按你的部署改。
> 如果面板装在宝塔 / 1Panel 这类面板里，命令路径照旧，只是面板端口（如 `8888`）作为 `--target` 加进来即可。

## 0. 配置文件从哪来（先看）

- [ ] `deploy/meowgate.example.json` **只是样板**，里面的 `password_hash` / `totp_secret` 是
      `REPLACE_ME_BY_meowgate_init` 占位符。**不要手填**，必须用 `meowgate init` 生成真实配置：
      ```bash
      sudo -u meowgate /usr/local/bin/meowgate init -config /etc/meowgate/meowgate.json \
        --public-url https://gw.example.com --listen 127.0.0.1:8099 \
        --target demo:8080 --target portainer:9000
      ```
      （样板里的 `base_domain` / `public_url` / `cookie_domain` / `listen` / `trusted_proxies`
      就是 init 该给你的值；JSON 不支持注释，所以「怎么改」的说明写在每个 target 的 `notes` 里。）
- [ ] 网关拒绝未知字段：顶层加 `_comment` / `notes` 会直接报「包含未知字段」，
      **不要**往 JSON 里塞注释，说明只写 `targets[].notes`。
- [ ] `nginx.conf` 用 `deploy/nginx.example.com.conf`：
      ```bash
      sudo cp deploy/nginx.example.com.conf /etc/nginx/conf.d/meowgate.conf
      ```
      文件名必须以 `.conf` 结尾，否则 `conf.d/*.conf` 不会 include 到它。

## 1. 网关自己在跑

- [ ] `systemctl status meowgate --no-pager` → `active (running)`，没有反复 restart
- [ ] `curl -fsS http://127.0.0.1:8099/__healthz` → 输出 `ok`
- [ ] `ss -ltnp | grep 8099` → 只监听 `127.0.0.1:8099`（不是 `0.0.0.0`）
- [ ] `journalctl -u meowgate -n 50 --no-pager` → 没有 `ConfigError` / 端口占用；
      `serve` 启动时会打印配置摘要（含 `targets (N)` 列表），把它和配置对一眼
      （备注：meowgate 的子命令是 `serve / init / passwd / totp / scan / targets / reload`，
      **没有** `check`，配置写错时 `serve` 会直接报错退出，用 `journalctl` 看原因；
      1.1 起加端口用 `meowgate targets add ... -config /etc/meowgate/meowgate.json` +
      `meowgate reload`，不用重启）

## 2. nginx 能看见这份配置

- [ ] `nginx -v` → 记录版本；**< 1.25.1 必须改语法**：把 443 的
      `listen 443 ssl;` 改成 `listen 443 ssl http2;`（IPv6 同理），并删掉 `http2 on;`
- [ ] `nginx -T | grep -n meowgate` → 能看到本文件内容（看不到就是 conf.d 没被 include，
      去 `nginx.conf` 的 `http {}` 里确认 `include /etc/nginx/conf.d/*.conf;`，
      有的发行版是 `/etc/nginx/sites-enabled/*`，那就把文件放那边）
- [ ] `nginx -T | grep -n default_server` → 若已经有 `default_server`，
      **保持**本文件末尾那段 catch-all 注释状态（启用会报 duplicate default server）

## 3. 语法过再 reload

- [ ] `sudo nginx -t` → `syntax is ok` + `test is successful`
- [ ] `sudo systemctl reload nginx`（`-t` 不过就**不要** reload）
- [ ] `journalctl -u nginx -n 20 --no-pager` → 没有 `unknown directive "http2"`、
      `cannot load certificate`

## 4. 从外网验（本机 curl 走公网域名）

- [ ] 探活 200（免鉴权）：
      `curl -sI https://gw.example.com/__healthz | head -1` → `HTTP/1.1 200`
- [ ] 控制台要登录：
      `curl -sI https://gw.example.com/ | grep -iE '^(HTTP|location)'`
      → `302` 且 `location:` 指向 `/__auth/login?...`
- [ ] 子域 target 也要登录（证明 Host 路由生效）：
      `curl -sI https://demo.gw.example.com/ | grep -iE '^(HTTP|location)'` → `302` → 登录页
- [ ] 80 只跳转、不做 ACME：
      `curl -sI http://gw.example.com/ | head -2` → `301` + `location: https://...`
- [ ] 证书 SAN 同时含 gw 与 *.gw：
      ```bash
      openssl s_client -connect gw.example.com:443 -servername gw.example.com </dev/null 2>/dev/null \
        | openssl x509 -noout -subject -ext subjectAltName
      ```
      → 输出里必须有 `DNS:gw.example.com` 和 `DNS:*.gw.example.com`
- [ ] 浏览器：登录（密码 + 6 位 TOTP）后，控制台里 target 显示「在线」，
      点子域名链接能直接进面板且**不用再登一次**（`cookie_domain=.gw.example.com` 生效）
- [ ] WebSocket 生效：打开一个用 WS 的面板（如 Portainer 容器终端/日志），能实时刷新
- [ ] 续期钩子存在：
      `ls -l /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh` → 存在且 0755

## 5. 报错对照表（先怀疑哪个）

| 现象 | 最可能原因 | 怎么查 |
| --- | --- | --- |
| **502 Bad Gateway** | meowgate 没起 / 端口不是 8099 / 被防火墙拦 loopback | `systemctl status meowgate`；`ss -ltnp \| grep 8099`；`curl -v http://127.0.0.1:8099/__healthz` |
| **404** | `Host` 没匹配上 target：域名一级标签和 `targets[].name` 不一致，或改完 targets 没执行 `meowgate reload` | `journalctl -u meowgate -n 50`（启动摘要里有 targets 列表）；`sudo grep -n '"name"' /etc/meowgate/meowgate.json`；`curl -H 'Host: demo.gw.example.com' -i http://127.0.0.1:8099/` 直连对比 |
| **已 `targets add` 但仍 404** | 没跑 `meowgate reload`，或 reload 因坏配置失败（服务保留旧配置） | `sudo meowgate reload -config /etc/meowgate/meowgate.json`；`journalctl -u meowgate -n 30 \| grep 'config reload'` |
| **登录后每个子域还要再登** | `cookie_domain` 没设或写错（应是 `.gw.example.com`） | `sudo grep -n cookie_domain /etc/meowgate/meowgate.json`；浏览器 DevTools 看 Cookie 的 Domain |
| **证书告警 / `ERR_CERT_*`** | 记录还是**橙云**（Cloudflare 代理），或用了旧证书 | `dig +short gw.example.com` 若不是自己源站 IP 就是橙云；浏览器证书详情看签发者是不是 Let's Encrypt |
| **`nginx -t` 报 duplicate default server** | 现有 `nginx.conf` / `sites-enabled/default` 已有 default_server | 保持 catch-all 注释；或把 444 并进那块 |
| **`nginx -t` 报 unknown directive "http2"** | nginx < 1.25.1 用了新写法 | 见第 2 节第一条 |
| **面板白屏 / 一直转圈** | SSE 被缓冲，或某处多加了 CSP | 确认 `proxy_buffering off;` 还在；确认没有 `add_header Content-Security-Policy` |
| **上传大文件中途失败** | `client_max_body_size` 或 `security.max_body_bytes` 太小 | 前者 2g；后者 `0` 为不限制 |

## 6. 三个最容易踩的坑（改配置时逐条回看）

- [ ] **`listen` 的 http2 语法**：`http2 on;` 只在新版存在；旧版要 `listen 443 ssl http2;`，
      两者混用会 `nginx -t` 直接失败。同一台机升级/回滚时记得一起改。
- [ ] **重复 `default_server`**：80/443 每个监听地址只能有一个；本文件里的 catch-all 默认是注释状态，
      确认没有冲突再启用。
- [ ] **`proxy_set_header Host $host;` 被删或改成 `$proxy_host`**：meowgate 靠 Host 一级标签路由，
      删了之后所有子域名都会落到控制台（表现为 target 打不开 / 404），而且不报错，很难查。

## 7. 网页端加/删面板（1.3+：先验证，再填表，逐条勾）

前置：unit 已按 1.2 更新（`ProtectSystem=strict` + `ReadWritePaths=/etc/meowgate`），并且
`/etc/meowgate` 与 `meowgate.json` 属主是服务用户。先做这两条自检：

```bash
sudo -u meowgate test -w /etc/meowgate/meowgate.json && echo "config writable"
sudo -u meowgate test -w /etc/meowgate && echo "dir writable"
journalctl -u meowgate -n 20 --no-pager | grep -E '网页管理|web console add/delete disabled'
```

- [ ] `meowgate -version` → `meowgate 1.3.0`
- [ ] `systemctl show meowgate -p ReadWritePaths` → 含 `/etc/meowgate`
- [ ] 启动日志里有 `网页管理: 已启用（/__admin/*）`，**没有** `web console add/delete disabled`
- [ ] 浏览器打开 `https://gw.example.com/`，登录（密码 → 6 位验证码）
- [ ] 控制台里「＋ 添加面板」**只出现一次**（顶部），每个面板行末有「删除」
- [ ] 记下当前面板数：`sudo meowgate targets list --no-probe -config /etc/meowgate/meowgate.json | tail -n +2 | wc -l`
- [ ] 点「＋ 添加面板」→ **直接进入二次验证页**（不是表单）：显示「本次操作：添加面板」+ 6 位码框；
      此时**还没有表单、也没写盘**：
      `sudo grep -c '"name": "smoketest"' /etc/meowgate/meowgate.json` → 0；
      `ls /etc/meowgate/meowgate.json.bak` → 不存在
- [ ] **负向 1（故意输错验证码）**：输 `000000`（或任何错码）提交
      → 页面停在二次验证页，提示「动态验证码不正确」，配置文件仍是 0 个 smoketest；
      `journalctl -u meowgate -n 5 | grep web_verify_denied` 里 `reason=totp_invalid`
- [ ] **重放提示**：输入你刚才登录时用的那个码（同一个 30 秒窗口内）
      → 提示「这个验证码刚用过（重放保护），请等验证器跳到下一个 30 秒周期…」，
      且 `reason=totp_replay`（这条**不**计入失败锁定，连续几次也不会 429）
- [ ] 等验证器跳到下一个 30 秒，输入新码 → **303 跳到表单页** `/__admin/targets/new`，
      页面写「第 2 步 / 共 2 步…填错可以直接改完重提，不需要重新验证」
- [ ] **负向 2（故意填重复名字）**：`name` 填现有面板名（如 `demo`），端口随便填 → 提交
      → 停在表单页，红字「target 重名: demo…」，文件不变；**验证凭据没有被消费**：
      把 `name` 改成 `smoketest`、`port` 填一个真实监听的端口，**不用再输验证码**直接提交
      → 302 回控制台
- [ ] 顶部绿色「已添加面板 smoketest：https://smoketest.gw.example.com/」
- [ ] 列表里立刻出现 smoketest（在线/离线状态正常），**没有重启服务**：
      `systemctl show meowgate -p MainPID --value` 前后一致
- [ ] 配置文件已更新：`sudo grep -c '"name": "smoketest"' /etc/meowgate/meowgate.json` → 1；
      `ls -l /etc/meowgate/meowgate.json.bak` 存在且内容是加之前的配置
- [ ] 路由已热生效（不重启）：
      `curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: smoketest.gw.example.com' http://127.0.0.1:8099/` → 302
      （加之前同样命令是 404）
- [ ] **负向 3（非法字段）**：再点「＋ 添加面板」，先过验证码，然后在表单里填 `Smoke_Test` /
      `../x` / `中文` / 端口 `0` 或 `70000` → 都停在表单页报错，文件不变；改对后直接提交成功
- [ ] 非 loopback 的 host 被拒：表单里 `host` 默认只读 `127.0.0.1`；手工构造 `host=1.2.3.4`
      提交 → 「网页表单不允许把 host 指向非 loopback 地址」，且凭据仍可用
- [ ] 点 smoketest 行末「删除」→ **先**进二次验证页（「本次操作：删除面板 smoketest」）→ 输新验证码
      → 一屏确认页（显示名字/上游/对外地址 + 「确认删除」）→ 点「确认删除」
      → 回控制台显示「已删除面板 smoketest」，列表少一个，`Host: smoketest...` 又变回 404
- [ ] 恢复现场：如果 smoketest 只是测试，确认配置文件里没有残留（或从 `.bak` 恢复后
      `sudo meowgate reload -config /etc/meowgate/meowgate.json`）
- [ ] 审计日志齐全：
      `journalctl -u meowgate --since '10 min ago' | grep -E 'web_verify_ok|web_verify_denied|web_target_add |web_target_delete |web_target_add_denied|config_reload'`

如果「＋ 添加面板」是灰色的：先看页面上的原因文案，再按第 7 节开头的自检命令处理
（`chown meowgate:meowgate /etc/meowgate /etc/meowgate/meowgate.json` + unit 里的
`ReadWritePaths=/etc/meowgate` + `daemon-reload` + `restart`）；不想放开写权限就继续用 CLI。
