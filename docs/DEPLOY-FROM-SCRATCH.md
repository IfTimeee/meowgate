# meowgate 从零开始的完整部署手册

目标读者：**第一次接触这个项目、服务器上一片空白**的人。
读完并照着做完，你会得到：

```text
https://gw.<domain>              -> 网关控制台（密码 + 动态验证码两步登录）
https://<面板名>.gw.<domain>     -> 你本机 127.0.0.1:<端口> 上的面板（已加密码保护）
```

适用环境：Ubuntu 22.04 / Debian 12 这类带 systemd 的机器、**系统自带的 nginx**、
公网 IPv4、Python 3.9+。
不涉及 Docker，不涉及宝塔/1Panel 之类的面板，不需要编译任何东西。

> 版本基准：本手册按 **meowgate 1.3.0** 编写（`meowgate -version` 会打印 `meowgate 1.3.0`）。
> 所有命令都按 1.3.0 的真实 `--help`、真实配置文件字段核对过；哪些真跑过、哪些没跑过，
> 见文末「附录 B：本手册的验证状态」。

---

## 0. 先把三个占位符换成你自己的

全文只有三个占位符，**照抄命令前先替换**：

| 占位符 | 含义 | 举例 |
|---|---|---|
| `<domain>` | 你的主域名（不含 `gw.` 前缀） | 你的域名是 `example.com`，全文 `<domain>` 就是 `example.com`，网关地址是 `gw.example.com` |
| `<面板名>` | 一个面板的子域名一级标签：小写字母/数字/连字符，不能是纯数字，不能以 `__` 开头 | `portainer`、`grafana`、`nas` |
| `<端口>` | 那个面板在**本机**监听的端口（不是公网端口） | `9000`、`3000`、`8080` |

另外两个**不要改**的固定值：

- 网关自己的监听端口是 **8099**（只监听 `127.0.0.1`），全文照抄即可；
- 配置文件路径是 **`/etc/meowgate/meowgate.json`**，程序装在 **`/usr/local/bin/meowgate`**。

### 0.1 假定你已经具备的东西（本手册不再教）

1. 一个域名 `<domain>`，DNS 托管在 Cloudflare（或任何 DNS 服务商）；
2. 两条**灰云 / DNS only** 的 A 记录（**必须是灰云**，橙云会因两级子域证书不匹配而报错）：

   ```text
   类型   名称             内容
   A      gw                源站公网 IP
   A      *.gw              源站公网 IP
   ```

3. 一张**泛域名证书**，就在这台机器上，路径是

   ```text
   /etc/letsencrypt/live/gw.<domain>/fullchain.pem
   /etc/letsencrypt/live/gw.<domain>/privkey.pem
   ```

   它的 SAN 必须**同时**包含 `gw.<domain>` 和 `*.gw.<domain>`
   （`*.gw.<domain>` 不包含 `gw.<domain>` 本身，所以两者都要有）。

   一句话自检（详情见 1.2；SAN 检查见验收 3）：

   ```bash
   sudo ls -l /etc/letsencrypt/live/gw.<domain>/
   ```

   **只要这两个文件在，就继续往下走；签证书的事不在本手册范围内。**

### 0.2 假定你还没有的东西（本手册要装出来的）

nginx 站点配置、`meowgate` 用户/目录/配置/systemd 服务、任何 target —— 全都要新建。

---

## 1. 开始前检查（5 条，全部通过再动手）

在服务器上以有 sudo 权限的普通用户登录，逐条执行。

### 1.1 Python 版本 ≥ 3.9

```bash
python3 -V
```

预期输出（形式）：

```text
Python 3.12.1
```

- 只要 `3.9` 或更高就行（本手册实测环境是 3.12.1）。
- Ubuntu 22.04 自带 3.10，Debian 12 自带 3.11，都够。
- 如果提示 `python3: command not found`：`sudo apt update && sudo apt install -y python3`。

> meowgate 是**单文件、只用标准库**的 Python 程序：不需要 pip、不需要 venv、
> 不需要 `requirements.txt`。装它就是 `cp` 一个文件。

### 1.2 证书文件在

```bash
sudo ls -l /etc/letsencrypt/live/gw.<domain>/
```

预期：看到 `fullchain.pem` 和 `privkey.pem` 两个软链接（指向 `../../archive/...`）。

看不到就停在这里——证书不是本手册的内容。

### 1.3 DNS 已经指到这台机器

```bash
getent hosts gw.<domain>
getent hosts test.gw.<domain>      # 随便一个不存在的面板名，验证 *.gw 泛解析
```

预期：两行都打印出**这台机器的公网 IP**。

如果 `getent` 输出为空但你有 `dig`：

```bash
dig +short gw.<domain> A
dig +short test.gw.<domain> A
```

> 两条记录如果是橙云（Proxied），解析出来会是 Cloudflare 的 IP（`104.x`/`172.67.x` 之类），
> 不是你的源站 IP —— 那就是错的，去 DNS 面板改成灰云（DNS only）。

### 1.4 80 / 443 / 8099 没有被别的程序占着

```bash
sudo ss -ltnp | grep -E ':(80|443|8099)\b' || echo "三个端口都空闲"
```

预期：

- 现在（还没装 nginx 配置时）应该是 `三个端口都空闲`；
- 但 Ubuntu/Debian 如果已经装过 nginx 并带着 `/etc/nginx/sites-enabled/default`，
  80 端口会显示 `nginx` 在监听 —— 这是**正常的**，第 7 步的 `nginx -t` 会提醒你处理默认站点；
- 如果 **8099** 被别的程序占了，换一个端口也行（后面 `--listen` 和 nginx 的 `proxy_pass` 要一起改）。

另一种查法（不依赖 `ss`，用 meowgate 自带的端口扫描；本手册实测过它能列本机监听端口）：

```bash
sudo /usr/local/bin/meowgate scan | head -5
```

（还没装程序时这条会报 `No such file`，装完第 2 步再回来跑。）

### 1.5 你在这个机器上有 root（sudo）权限

```bash
sudo -v && echo "sudo ok"
```

---

## 2. 装程序、建用户、建目录

### 2.1 把仓库弄到服务器上

任选一种（都不涉及编译）：

```bash
# A. 你已经在服务器上 clone 了仓库
cd ~/meowgate && ls meowgate.py

# B. 从你自己的电脑传上去（在你自己的电脑上执行）
scp meowgate.py 你@服务器IP:/tmp/meowgate.py
```

后面所有 `deploy/...` 路径都是指仓库里的文件；如果你只传了 `meowgate.py`，
第 6 步的 nginx 配置和第 5 步的 systemd unit 在本手册里都有完整内容，直接复制粘贴即可。

确认一下版本：

```bash
cd ~/meowgate && python3 meowgate.py -version
```

预期（本手册实测原样输出）：

```text
meowgate 1.3.0
```

> `-version` 和 `--version` 都能用；`-config` 和 `--config` 也都能用（argparse 里两个都注册了）。
> 本手册统一写 `-config`，和 systemd unit 里的 `ExecStart` 保持一致。

### 2.2 建系统用户

```bash
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin meowgate
```

预期：**没有输出**。检查：

```bash
getent passwd meowgate
```

```text
meowgate:x:99x:99x::/nonexistent:/usr/sbin/nologin
```

（uid/gid 的具体数字是系统分配的，多少都正常；重点是 `/nonexistent` 和 `nologin`。）

> 如果提示 `useradd: user 'meowgate' already exists`，说明之前装过，跳过这条即可。

### 2.3 装程序到 /usr/local/bin（是 meowgate.py 的副本）

```bash
sudo install -m 0755 meowgate.py /usr/local/bin/meowgate
```

预期：没有输出。检查：

```bash
ls -l /usr/local/bin/meowgate
sudo -u meowgate /usr/local/bin/meowgate -version
```

```text
-rwxr-xr-x 1 root root 242789 ... /usr/local/bin/meowgate
meowgate 1.3.0
```

> **重要**：`/usr/local/bin/meowgate` 只是 `meowgate.py` 的一份拷贝。
> 以后升级=重新 `install` 一次（见第 11 步），不是在原地改文件。

### 2.4 建配置目录

```bash
sudo install -d -m 0750 -o meowgate -g meowgate /etc/meowgate
```

预期：没有输出。检查：

```bash
ls -ld /etc/meowgate
```

```text
drwxr-x--- 2 meowgate meowgate ... /etc/meowgate
```

**目录属主必须是 `meowgate`**。原因：网页控制台增删面板时，程序要以服务用户身份
在这个目录里创建临时文件和 `.bak` 备份；目录不可写，网页上的「＋ 添加面板」就会变灰。

---

## 3. 用 `init` 生成配置（密码 + TOTP 录入）

### 3.1 生成

用**服务用户**的身份跑 `init`（这样生成的文件属主就是 `meowgate`，省一次 `chown`）：

```bash
sudo -u meowgate /usr/local/bin/meowgate init \
  -config /etc/meowgate/meowgate.json \
  --public-url https://gw.<domain> \
  --listen 127.0.0.1:8099 \
  --username admin
```

执行过程会依次问你（输入不回显）：

```text
设置密码:                 <- 输入你的登录密码，至少 8 位（强烈建议 12 位以上）
再次输入密码:              <- 再输一遍
现在添加一个 target 吗？[y/N]:    <- 现在先按 N 回车，面板后面第 9 步在网页里加更方便
```

> 想一开始就把面板写进配置，也可以加 `--target <面板名>:<端口>`（可重复），
> 格式是 `NAME:PORT`，还能写 `NAME:PORT@HOST`：
> ```bash
> ... --target portainer:9000 --target grafana:3000
> ```

预期输出（**真实输出**，本手册实测；路径和域名换成你的）：

```text
提示: 尚未配置任何 targets；登录后首页会是空列表
已写入配置文件: /etc/meowgate/meowgate.json（权限 0600）

TOTP Base32 secret: <BASE32_SECRET>
otpauth URI: otpauth://totp/meowgate%3Aadmin%40gw.example.com?secret=<BASE32_SECRET>&issuer=meowgate&algorithm=SHA1&digits=6&period=30

下一步: 把 URI/secret 录入验证器，然后运行:
  meowgate serve -config /etc/meowgate/meowgate.json
注意: 还没有 targets；可用 `meowgate targets add 8080 -config /etc/meowgate/meowgate.json` 添加（之后 reload 即可，无需重启）。
```

（这是 **https + 不带 `--target`** 时的真实输出，本手册实测；路径/域名按手册假设替换过。
两种差异要知道：①带了 `--target` 时最后那条 `注意: 还没有 targets` 不会出现；
②用 `--public-url http://...` 试的话会多一条 `提示: secure_cookie=false：...` 警告。）

### 3.2 `otpauth://` 怎么用

`otpauth URI` 那一整行（以 `otpauth://totp/` 开头）就是给验证器 App 用的标准录入串：

| 你的验证器 | 怎么录 |
|---|---|
| 1Password / Bitwarden / Aegis / Authenticator Pro 等 | 新建「登录/OTP」条目时一般有「扫描二维码」或「粘贴 URI / 手动输入」，把**整行 URI** 粘进去 |
| Google Authenticator（手机） | 只能扫码或手输：手输时填 `账号 = admin@gw.example.com`、`密钥 = TOTP Base32 secret` 里那串（去掉空格）、时间基准默认即可 |
| 想在终端里出二维码 | `sudo apt install -y qrencode` 然后 `qrencode -t ANSIUTF8 'otpauth://...'`（把整行粘进去） |

三个关键参数（程序写死在实现里，别改）：**SHA1 / 6 位 / 30 秒**。

录完**立刻**核对一次：验证器显示的 6 位码，应该和下面这条命令算出来的一致
（把 secret 换成你自己的）：

```bash
python3 - <<'PY'
import base64, hashlib, hmac, struct, time
secret = "<BASE32_SECRET>"      # ← 换成你的 TOTP Base32 secret
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
d = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = d[-1] & 15
print("%06d" % ((struct.unpack(">I", d[o:o+4])[0] & 0x7FFFFFFF) % 1000000))
PY
```

> 这条命令本身没在 Linux 上跑过（本机是 Windows），但**同一段算法**在实测脚本里
> 被用来真登录成功了多次（见附录 B），可以信任。

**忘了/丢了 secret**：`sudo meowgate totp -config /etc/meowgate/meowgate.json` 会重新打印
secret 和 URI；要换新的就加 `--regenerate`（旧验证器条目立即失效）。

### 3.3 把 `pid_file` 改成 systemd 会创建的那个路径

这一步**不要跳过**。`init` 写进去的是程序默认值 `/run/meowgate.pid`，而本手册的 systemd
unit 用 `RuntimeDirectory=meowgate` 给服务准备了 `/run/meowgate/` 这个可写目录。
两者对不上的后果：`serve` 每次启动都打印一条 `无法写入 pid_file` 警告（不影响转发），
`meowgate reload` 只能退化成扫 `/proc` 找进程。

```bash
sudo sed -i 's#"pid_file": "/run/meowgate.pid"#"pid_file": "/run/meowgate/meowgate.pid"#' \
  /etc/meowgate/meowgate.json
sudo grep pid_file /etc/meowgate/meowgate.json
```

预期：

```text
  "pid_file": "/run/meowgate/meowgate.pid",
```

> 说明：这条 `sed` 在 Linux 上没跑过（本机没有 sed），不过它要替换的那一行与
> `init` 的真实输出逐字一致（`  "pid_file": "/run/meowgate.pid",`）。
> 你也可以直接 `sudo nano /etc/meowgate/meowgate.json` 手动改这一行。

### 3.4 看一眼生成的配置（字段名与默认值的权威版本）

```bash
sudo cat /etc/meowgate/meowgate.json
```

一个刚 `init` 出来的文件长这样（**字段顺序和值都是真实的**；`listen`/`public_url` 是你传的，
`secure_cookie` 由 `--public-url` 的 scheme 决定，`cookie_domain` 自动推断）：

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
  "trusted_proxies": [
    "127.0.0.1/32",
    "::1/128"
  ],
  "sliding_renewal": false,
  "session_secret": "<SESSION_SECRET>",
  "auth": {
    "username": "admin",
    "password_hash": "pbkdf2-sha256$600000$<salt_base64>$<hash_base64>",
    "totp_secret": "<BASE32_SECRET>",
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
  "targets": []
}
```

你要懂的就 6 个字段，其余保持默认：

| 字段 | 默认 | 你什么时候会动它 |
|---|---|---|
| `public_url` | 你 `--public-url` 传的 | 换域名时改，**主机名必须等于 `base_domain`**，且不能带 `/subpath` |
| `base_domain` | 从 `public_url` 的主机名推出 | 一般不动；子域名就是 `<面板名>.<base_domain>` |
| `cookie_domain` | 自动 `.` + `base_domain` | **就让它是 `.gw.example.com`**，否则面板子域拿不到登录态，会陷入 302 循环 |
| `secure_cookie` | `https` → `true` | 生产必须 `true`；本地用 http 调试才置 false |
| `pid_file` | 默认 `/run/meowgate.pid` | 本手册已改成 `/run/meowgate/meowgate.pid` |
| `web_admin.*` | 全开 | `"enabled": false` 关掉网页增删面板；`"allow_delete": false` 只许加不许删 |

安全性相关的默认值（`security.*`）：5 次失败锁 300 秒、TOTP 防重放、只允许 loopback 上游、
请求头 16KB 上限、读头 10 秒超时。这些默认值对个人自用完全够，**不建议改**。

### 3.5 确认文件权限是 0600

```bash
sudo ls -l /etc/meowgate/meowgate.json
```

预期：

```text
-rw------- 1 meowgate meowgate ... /etc/meowgate/meowgate.json
```

`-rw-------`＝0600，属主 `meowgate`。这个文件里有密码哈希、TOTP secret、会话密钥，
**不能**让别人读。

> 如果你是用 `sudo`（root）跑的 `init`，这里会显示 `root root`。那就补一条：
> ```bash
> sudo chown meowgate:meowgate /etc/meowgate/meowgate.json
> ```
> 属主必须是 `meowgate`，否则第 9 步网页加面板的按钮会变灰。

---

## 4. 前台试跑 + 本机自检（装 systemd 之前先确认程序自己能跑）

### 4.1 前台启动

```bash
sudo -u meowgate /usr/local/bin/meowgate serve -config /etc/meowgate/meowgate.json
```

预期输出（**真实输出**，本手册实测；只是路径/端口不同）：

```text
meowgate 1.3.0  Python 3.12.1
监听: 127.0.0.1:8099
公开地址: https://gw.example.com
base_domain: gw.example.com  cookie_domain: .gw.example.com
会话: 12h  secure_cookie=True  bind_ip=False  sliding=False
认证: user=admin password=已设置 totp=已设置 issuer=meowgate two_step=on pending_ttl=180s
pid_file: /run/meowgate/meowgate.pid
防护: max_failures=5 lockout=300s window=900s replay=True
HTTP: read_header=10s idle=120s max_header=16384 max_body=unlimited
trusted_proxies: 127.0.0.1/32, ::1/128
targets (0):

网页管理: 已启用（/__admin/*）
已启动。健康检查: http://127.0.0.1:8099/__healthz
```

怎么确认这步成功了：

- 看到 `已启动。健康检查: ...` 就是起来了，进程会**占住这个终端**（这是前台模式，正常）；
- 如果这里出现 `警告: 无法写入 pid_file ...`，在**前台试跑**阶段可以忽略
  （`/run/meowgate/` 是 systemd 启动时才创建的）；只要 3.3 改过 `pid_file`，
  第 5 步装完服务后这条警告就会消失（没改的话它会一直在，但只是警告，不影响转发）；
- 如果出现 `配置错误: ...`，按提示改 `/etc/meowgate/meowgate.json`；
- 如果出现 `配置错误: 无法监听 127.0.0.1:8099: [Errno 98] Address already in use`，
  说明 8099 被占了，回到 1.4 排查。

### 4.2 另开一个终端做本机自检

```bash
curl -i http://127.0.0.1:8099/__healthz
```

预期（**真实输出**）：

```text
HTTP/1.1 200 OK
Server: meowgate 
Date: Tue, 08 Dec 2026 05:22:59 GMT
Content-Type: text/plain; charset=utf-8
Content-Length: 2
X-Content-Type-Options: nosniff
Cache-Control: no-store

ok
```

只要最后一行是 `ok`、状态码 `200`，就说明：进程活着、端口通、配置文件读进来了。

再测两条（把域名换成你的）：

```bash
# 控制台首页：未登录 -> 302 跳登录页
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' -H 'Host: gw.<domain>' http://127.0.0.1:8099/

# 不存在的面板子域 -> 404
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Host: nope.gw.<domain>' http://127.0.0.1:8099/
```

预期（**真实输出**；实测时端口是 5232，这里按手册的 8099 写，形式完全一致）：

```text
302 http://127.0.0.1:8099/__auth/login?next=%2F
404
```

> 为什么要带 `-H 'Host: ...'`？因为 meowgate 完全靠 `Host` 头路由（nginx 会把原始
> `Host` 原样转给它）。直接 curl `127.0.0.1:8099` 时 `Host` 是 `127.0.0.1:8099`，
> 匹配不到 `base_domain`，只会得到 404。

### 4.3 停止前台进程

在那个终端按 <kbd>Ctrl</kbd>+<kbd>C</kbd>，预期：

```text
已停止。
```

（程序会顺手删掉自己的 pid 文件。）

---

## 5. 装 systemd 服务 + 开机自启

### 5.1 unit 文件

仓库里已经有 `deploy/meowgate.service`，直接装：

```bash
sudo install -m 0644 deploy/meowgate.service /etc/systemd/system/meowgate.service
```

> unit 里的 `Documentation=file:/usr/local/share/doc/meowgate/README.md` 指向一份本手册
> 并没有安装的 README（它只是 `systemctl status` 里显示的一个链接），**不影响运行**，不用管。

如果你手上没有这个文件，把下面整段存成 `/etc/systemd/system/meowgate.service`
（内容与仓库里的**一致**，`ExecStart`/`User`/`ReadWritePaths`/`RuntimeDirectory`/`ExecReload`
都是逐行核对过的）：

```ini
[Unit]
Description=meowgate authenticated reverse proxy gateway
Documentation=file:/usr/local/share/doc/meowgate/README.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=meowgate
Group=meowgate
WorkingDirectory=/etc/meowgate
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/local/bin/meowgate serve -config /etc/meowgate/meowgate.json
# SIGHUP 会重读配置并原子替换路由表；配置坏了就保留旧配置，只写一条错误日志
ExecReload=/bin/kill -HUP $MAINPID
# ProtectSystem=strict 下 /run 是只读的，下面这行给服务一个自己的可写目录，
# 用来放 pid_file=/run/meowgate/meowgate.pid
RuntimeDirectory=meowgate
RuntimeDirectoryMode=0750
StandardOutput=journal
StandardError=journal
SyslogIdentifier=meowgate
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
KillSignal=SIGTERM
LimitNOFILE=65536
UMask=0077

# 加固
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
# ProtectSystem=strict 会把整个文件系统（包括 /etc）对本服务只读。
# 网页控制台写配置（同目录临时文件 + os.replace）并把旧文件留成 <config>.bak，
# 所以必须把 /etc/meowgate 这一个目录单独放回可写。少了这行，在网页上点
# 「添加面板」就会因为「配置文件不可写」而按钮置灰（用 sudo 跑 CLI 仍然可以）。
ReadWritePaths=/etc/meowgate
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RemoveIPC=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```

> **不要**给这个 unit 加 `ProtectProc=invisible`：那会让独立的 `meowgate scan` 读不到
> `/proc/net/tcp` 和 `/proc/*/fd`，扫不出本机端口。

### 5.2 启动并设置开机自启

```bash
sudo systemd-analyze verify /etc/systemd/system/meowgate.service   # 可选，静态检查 unit
sudo systemctl daemon-reload
sudo systemctl enable --now meowgate
```

`systemd-analyze verify` 预期：**没有任何输出**（有输出就是 unit 写错了）。

### 5.3 确认这步成功了

```bash
systemctl status meowgate --no-pager
```

预期关键行：

```text
   Active: active (running) since ...
 Main PID: 12345 (python3)
```

```bash
sudo journalctl -u meowgate -n 25 --no-pager
```

预期：看到和 4.1 一样的那段启动横幅（`meowgate 1.3.0 ...`、`已启动。健康检查: ...`），
并且**没有** `无法写入 pid_file` 的警告。

```bash
ls -l /run/meowgate/meowgate.pid && cat /run/meowgate/meowgate.pid
```

预期：pid 文件存在，内容是服务进程号（和 `systemctl status` 里的 `Main PID` 一致）。

```bash
curl -fsS http://127.0.0.1:8099/__healthz && echo
```

预期：`ok`。

### 5.4 顺手确认配置属主（网页写盘的前提）

```bash
sudo ls -l /etc/meowgate/
```

预期：`meowgate.json` 和目录 `meowgate` 的属主都是 `meowgate`。
不是的话：

```bash
sudo chown meowgate:meowgate /etc/meowgate/meowgate.json /etc/meowgate
sudo chmod 0600 /etc/meowgate/meowgate.json
```

---

## 6. nginx：把 443 的流量交给 meowgate

### 6.1 版本差异（先看这条，否则 `nginx -t` 直接报错）

```bash
nginx -v
```

- **`nginx/1.25.1` 及以上**：用下面 6.2 的写法（`listen 443 ssl;` + 独立一行 `http2 on;`）。
- **低于 1.25.1**（Ubuntu 22.04 自带 1.18.x、Debian 12 自带 1.22.x、Ubuntu 24.04 自带 1.24.x）：
  `http2 on;` 这条指令不存在，会报 `nginx: [emerg] unknown directive "http2"`。
  把 443 的两行 `listen` 改成带参数的老写法，并**删掉** `http2 on;` 那一行：

  ```nginx
      listen 443 ssl http2;
      listen [::]:443 ssl http2;
  ```

> 仓库里对应两个文件，内容一样、只差这一点：
> `deploy/nginx.example.com.conf`（≥1.25.1 的新写法）和
> `deploy/nginx.example.com.nginx124.conf`（1.24 及更早的老写法）。
> 两个都可以直接 `cp` 生效，只把域名换成你的。

### 6.2 配置文件（存成 `/etc/nginx/conf.d/meowgate.conf`）

这段是从仓库的 `deploy/nginx.example.com.conf` 抄下来的结构，只把 `example.com`
换成了 `<domain>` 占位符，并去掉了针对某个具体域名的注释。

**文件名必须以 `.conf` 结尾**：Ubuntu/Debian 的 `/etc/nginx/nginx.conf` 里只有
`include /etc/nginx/conf.d/*.conf;` 和 `sites-enabled/*` 两条 include。

```bash
sudo tee /etc/nginx/conf.d/meowgate.conf > /dev/null <<'EOF'
# WebSocket：把 $http_upgrade 映射成 Connection 头的值。
# 这段必须在 http{} 里（conf.d/*.conf 就是被 include 进 http{} 的）。
# 已经有同名 map 的话不要再写一份，重复定义会让 nginx -t 报 "duplicate map"。
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

# :80 只做 301 跳 HTTPS。证书是泛域名证书，不依赖 :80 上的 ACME 校验，
# 所以这里不需要 /.well-known/acme-challenge/ 的 location。
server {
    listen 80;
    listen [::]:80;
    server_name gw.<domain> *.gw.<domain>;

    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;                    # nginx >= 1.25.1；更低版本删掉这行，改看 6.1

    # 注意 *.gw.<domain> 不包含 gw.<domain> 本身，两个都要写。
    server_name gw.<domain> *.gw.<domain>;

    ssl_certificate     /etc/letsencrypt/live/gw.<domain>/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/gw.<domain>/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:MEOWGATE_SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    server_tokens off;

    # 安全头。注意 nginx 的 add_header 不跨层级合并：一旦某个 location 里也写了
    # add_header，server 级的这几个头在该 location 内就全部失效。
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "same-origin" always;
    #
    # 故意不加 Content-Security-Policy 和 X-Frame-Options：
    # 面板大量用内联脚本和 iframe 嵌套自身页面（终端/日志/文件预览），加了会白屏或拒载。

    # 上传上限。灰云没有 Cloudflare 的 100MB 限制，这里就是最终公网限制。
    # 注意 meowgate 会把请求体读进内存（security.max_body_bytes 默认 0=不限）。
    client_max_body_size 2g;

    proxy_http_version 1.1;
    # 【关键】必须原样传 Host：meowgate 靠 Host 里的一级标签做 target 路由。
    # 删掉这行或改成 $proxy_host，所有子域名都会落到控制台/404。
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Port $server_port;
    # WebSocket
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    # SSE / 长连接不能被缓冲，否则日志、终端、进度条会「卡住不动」
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_connect_timeout 5s;
    proxy_cache_bypass $http_upgrade;

    # 免鉴权探活：meowgate 在鉴权之前处理 /__healthz，返回纯文本 ok。
    # 用 = 精确匹配，避免探活被 302 到登录页，也不污染访问日志。
    location = /__healthz {
        proxy_pass http://127.0.0.1:8099;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        access_log off;
    }

    # 其余全部交给网关：控制台、/__auth、/__admin、/__p/<name>/、子域名面板
    location / {
        proxy_pass http://127.0.0.1:8099;
    }
}
EOF
```

替换占位符（**把 `example.com` 换成你自己的域名**，也就是你在所有命令里当作 `<domain>` 的那个）：

```bash
sudo sed -i 's/<domain>/example.com/g' /etc/nginx/conf.d/meowgate.conf
grep -n 'server_name\|ssl_certificate ' /etc/nginx/conf.d/meowgate.conf
```

预期（行号就是上面那段配置里的真实行号）：

```text
14:    server_name gw.example.com *.gw.example.com;
25:    server_name gw.example.com *.gw.example.com;
27:    ssl_certificate     /etc/letsencrypt/live/gw.example.com/fullchain.pem;
28:    ssl_certificate_key /etc/letsencrypt/live/gw.example.com/privkey.pem;
```

`grep` 里还有没有残留的 `<domain>`？确认空输出：

```bash
grep -n '<domain>' /etc/nginx/conf.d/meowgate.conf || echo "占位符已全部替换"
```

> 你的 nginx 是 < 1.25.1 的话，现在就按 6.1 把 443 的两行 `listen` 改掉、删掉 `http2 on;`。

### 6.3 处理 Debian/Ubuntu 自带的默认站点

```bash
ls /etc/nginx/sites-enabled/
```

如果看到 `default`，它会在 80 端口上抢答（`server_name _;` 之类的默认 server）。
建议直接停用它（这个文件只是 nginx 的欢迎页）：

```bash
sudo rm -f /etc/nginx/sites-enabled/default
```

---

## 7. `nginx -t` / reload，并走通第一条 HTTPS 请求

### 7.1 语法检查

```bash
sudo nginx -t
```

预期：

```text
nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
```

常见报错与处置：

| 报错 | 原因 | 处置 |
|---|---|---|
| `unknown directive "http2"` | nginx < 1.25.1 用了新写法 | 按 6.1 改成 `listen 443 ssl http2;` 并删掉 `http2 on;` |
| `duplicate map ... "$connection_upgrade"` | 已有别的配置文件定义过同名 map | 删掉 6.2 里那段 `map`，只留一份 |
| `cannot load certificate ... No such file` | 证书路径错 | 回到 1.2，确认 `live/gw.<domain>/` 名字和域名完全一致 |
| `duplicate default server for 0.0.0.0:80` | 你另外启用了 `default_server` 块 | 一个 listen 地址只能有一个 `default_server`，删掉多余的 |
| `[emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)` | 80 被别的程序占着 | `sudo ss -ltnp \| grep :80` 找出是谁 |

### 7.2 生效

```bash
sudo systemctl reload nginx
sudo systemctl status nginx --no-pager | head -3
```

预期：`Active: active (running)`。

> 用 **reload** 而不是 restart：reload 不断连接。

### 7.3 走通第一条 HTTPS 请求

```bash
curl -fsS https://gw.<domain>/__healthz && echo
```

预期：`ok`。

```bash
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' https://gw.<domain>/
```

预期：

```text
302 https://gw.<domain>/__auth/login?next=%2F
```

到这里，链路已经通了：**浏览器 → Cloudflare DNS（灰云）→ 你的 nginx:443 → meowgate:8099**。

如果这条 200/302 没出现，先看 `sudo tail -n 50 /var/log/nginx/error.log`，
再去第 12 步的排查表。

---

## 8. 五条验收命令

全部通过 = 部署完成。前三条是纯命令，第四条是一条脚本化登录，第五条是「一条收集证据的命令 + 浏览器里点两下」。

### 验收 1：网关在本机活着（healthz 200）

```bash
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8099/__healthz
```

预期：`200`。想看 body：`curl -fsS http://127.0.0.1:8099/__healthz` → `ok`。

> **实测**：本手册真跑过，返回 `HTTP/1.1 200 OK` + body `ok`。

### 验收 2：面板子域未登录时 302 到登录页

```bash
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' https://<面板名>.gw.<domain>/
```

预期（`302` + 跳登录页，`next` 里带着你刚访问的路径）：

```text
302 https://gw.<domain>/__auth/login?next=%2F
```

注意：**这里必须是 302，不能是 404**。404 的意思是「这个面板名没有对应的 target」——
先确认这个面板真的加进去了、并且已经生效：网页控制台加的会自动热生效；CLI 加的还要 `reload`（见 10.2）。

> **实测**：本机用 `Host: panel.gw.deploy.test` 打到网关，未加 target 时 `404`，
> 加完 target 并热加载后变成 `302 Location: /__auth/login?next=%2F`。

### 验收 3：证书 SAN 同时覆盖 `gw.<domain>` 和 `*.gw.<domain>`

```bash
sudo openssl x509 -in /etc/letsencrypt/live/gw.<domain>/fullchain.pem -noout -ext subjectAltName
```

预期：

```text
X509v3 Subject Alternative Name:
    DNS:gw.example.com, DNS:*.gw.example.com
```

两个名字**都要在**。少 `*.gw.<domain>` → 面板子域会报证书不匹配；少 `gw.<domain>` →
控制台本身报证书不匹配。

顺带看一眼浏览器实际拿到的证书（可选）：

```bash
echo | openssl s_client -connect gw.<domain>:443 -servername gw.<domain> 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName
```

> **未实测**：这两条 `openssl` 命令本机没有 openssl，也没法连你的域名，所以没跑过。
> 它们是 OpenSSL 的标准用法；如果报错，先用 `sudo ls -l /etc/letsencrypt/live/gw.<domain>/`
> 确认文件在。

### 验收 4：真的能用「密码 + 动态验证码」登进控制台

浏览器里做（最直观）：

1. 打开 `https://gw.<domain>/`，应该跳到登录页；
2. 输入用户名（默认 `admin`）和密码 → 下一步；
3. 打开验证器，输入 6 位动态码 → 应该进入控制台，标题是「meowgate 控制台」，右上角有「退出登录」。

不想开浏览器，就用下面这条脚本（它把两步登录完整走一遍，最后确认控制台页面拿到了）。
存成 `/tmp/mg-login.py`：

```bash
cat > /tmp/mg-login.py <<'PY'
# 验收用：脚本化走完两步登录，证明「密码 + TOTP 能登进控制台」。
# 用法（在服务器上，需要 root 才能读 0600 的配置文件）：
#   sudo python3 /tmp/mg-login.py
import base64
import getpass
import hashlib
import hmac
import http.cookiejar
import json
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request

CONF = "/etc/meowgate/meowgate.json"      # ← 配置文件路径
BASE_URL = "https://gw.<domain>"          # ← 改成你的网关地址（不要带结尾斜杠）

conf = json.load(open(CONF, encoding="utf-8"))
user = conf["auth"]["username"]
password = getpass.getpass(f"网关密码（{user}）: ")

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def post(path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE_URL + path, data=data, method="POST")
    try:
        with opener.open(req) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def csrf(page):
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


with opener.open(BASE_URL + "/__auth/login") as resp:
    page = resp.read().decode("utf-8", "replace")
    print("1) 登录页:", resp.status)

status, page = post("/__auth/login", {
    "username": user, "password": password, "csrf": csrf(page), "next": "/",
})
print("2) 密码这一步:", status, "→ 验证码页" if 'name="totp"' in page else "→ 失败（密码错或被锁定）")
if 'name="totp"' not in page:
    raise SystemExit(1)

secret = conf["auth"]["totp_secret"]
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
counter = int(time.time()) // 30
digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
offset = digest[-1] & 0x0F
code = "%06d" % ((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000)
print("   （脚本自己算出的验证码:", code, "）")

status, page = post("/__auth/totp", {"totp": code, "csrf": csrf(page), "next": "/"})
print("3) 验证码这一步:", status, "→", "已签发会话" if status == 200 else "失败")

with opener.open(BASE_URL + "/") as resp:
    body = resp.read().decode("utf-8", "replace")
    ok = "退出登录" in body
print("4) 控制台:", resp.status, "→", "登录成功" if ok else "没拿到控制台页面")
PY

sudo python3 /tmp/mg-login.py
```

预期（**真实输出**，本手册实测时只把 `CONF`/`BASE_URL` 指到本地临时实例、密码来源换成环境变量）：

```text
1) 登录页: 200
2) 密码这一步: 200 → 验证码页
   （脚本自己算出的验证码: 746083 ）
3) 验证码这一步: 200 → 已签发会话
4) 控制台: 200 → 登录成功
```

### 验收 5：在网页里加一个面板（先验证，再填表）

浏览器里做（这是唯一必须人手点的地方）：

1. 控制台点「＋ 添加面板」——先出现的是**二次验证页**，不是表单；
2. 页面显示「本次操作：添加面板」，输入验证器里**当前**的 6 位码 → 提交；
3. 验证通过后才出现表单：填 `<面板名>`、`<端口>`、备注（可选）→ 点「添加面板 →」；
4. 成功后跳回控制台，出现「已添加面板 <面板名>」。**这次不会再问验证码**。

命令侧收集证据（三条，一起跑）：

```bash
sudo python3 -c "import json;d=json.load(open('/etc/meowgate/meowgate.json'));print([(t['name'],t['port']) for t in d['targets']])"
sudo ls -l /etc/meowgate/meowgate.json.bak
sudo journalctl -u meowgate --since '-10min' --no-pager | grep -E 'web_verify_ok|web_target_add|config reload OK'
```

预期：

```text
[('portainer', 9000)]
-rw------- 1 meowgate meowgate 1234 ... /etc/meowgate/meowgate.json.bak
... event=web_verify_ok ip=... next=/__admin/targets/new scope=targets:write ttl=300 nonce=...
... config reload OK path=/etc/meowgate/meowgate.json targets=1 (was 0)
... event=web_target_add ip=... name=portainer port=9000 targets=1
```

再访问一次（这一步证明「不用重启就生效」）：

```bash
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' https://<面板名>.gw.<domain>/
```

预期：`302 https://gw.<domain>/__auth/login?...`（加之前是 404）。

> **实测（1.3，`scripts/smoke_v4.py`）**：点添加后 GET 的是验证页（没有表单字段），输入码之前
> 配置文件**逐字节未变**、`.bak` 还没生成；用登录时那个码提交被拒（401，页面提示「刚用过」）；
> 等验证器跳到下一个 30 秒窗口 → 303 到表单；先故意提交一个重名 → 400 且**凭据还在**，改成
> 正确的名字直接 302 写盘，`.bak` 等于旧配置，子域从 404 变 302/200，**进程 pid 没变**；
> 事后再用同一份凭据 POST → 403。

---

## 9. 网页控制台怎么用

### 9.1 页面结构

```text
https://gw.<domain>/                     控制台（登录后，只有一个「＋ 添加面板」）
  ├─ [＋ 添加面板]                       -> /__admin/verify?next=%2F__admin%2Ftargets%2Fnew
  │     验证页（本次操作：添加面板）-> 表单 /__admin/targets/new
  ├─ 每行一个面板：名字 / 上游 / 在线状态 / 打开 / [删除]
  │     [删除] -> /__admin/targets/delete?name=xxx -> 验证页 -> 确认页
  └─ [退出登录]
```

### 9.2 加面板（先验证，后填表）

1. 点「＋ 添加面板」——先跳到二次验证页，页面写着「本次操作：添加面板」和 6 位码输入框；
   **这一步还没有表单，也不会写盘**。
2. 输入验证器里**当前**的 6 位码 → 「验证并继续 →」。
3. 验证通过后才出现表单（`/__admin/targets/new`），填：

   | 字段 | 说明 |
   |---|---|
   | `name` | 子域名一级标签。小写字母/数字/连字符，不能纯数字，不能以 `__` 开头，不能重名；输入框有 HTML5 校验，大写/中文/`../` 会被浏览器直接拦下 |
   | `port` | 面板在**本机**监听的端口，1–65535；**不能和已有面板重复**（按端口路由不能有歧义） |
   | `notes` | 备注，会显示在列表里 |
   | `path_mode` 开关 | 是否同时提供 `https://gw.<domain>/__p/<name>/` 这种路径访问 |
   | `preserve_host` 开关 | 转发时保留原始 `Host`；某些按 vhost 判断的应用需要打开 |
   | `host` | 高级项，默认 `127.0.0.1` 且**只读**。网页表单只接受 IP 字面量（拒绝 `localhost`、域名，防 DNS rebinding），且默认只允许 loopback |

4. 点「添加面板 →」提交——**这次不会再问验证码**，服务端直接校验 + 备份 + 写盘 + 热加载。
   验证凭据默认 5 分钟（`web_admin.step_up_ttl_seconds=300`）内有效。
5. 填错了（重名、端口非法、host 非 loopback、配置不可写…）页面会停在表单上给出具体原因，
   **凭据不会被消费**：改完直接再提交即可。只有超过 5 分钟才回到验证页，提示
   「验证已超时（5 分钟），请重新验证」。
6. 成功 → 跳回控制台显示「已添加面板 xxx」，列表立刻出现新面板，**路由已经热生效，不用重启**。

### 9.3 删面板

行末「删除」→ 先跳二次验证页（「本次操作：删除面板 xxx」）→ 输 6 位码 → 一屏确认页
（名字/上游/对外地址/备注 + 「确认删除」）→ 点「确认删除」写盘 + 热生效。这一屏不会再问
验证码；删除成功后凭据立即作废，旧配置备份成 `.bak`。
`web_admin.allow_delete` 设成 `false` 时，删除入口不显示，删除接口直接 403。

### 9.4 「这个验证码刚用过」是正常的

同一个 30 秒窗口里的码只能用一次（防重放）。刚用它登录、紧接着去验证又输同一个码，会看到：

```text
这个验证码刚用过（重放保护），请等验证器跳到下一个 30 秒周期，再输入新的 6 位验证码。
```

**这不算失败，不计入锁定次数**，等验证器刷新（最多 30 秒）再输新码即可；还没进表单，不需要
重填任何东西。真输错了才会计入锁定，连续 5 次后返回 **429**（带 `Retry-After`，不是 503）。

### 9.5 按钮是灰的？

控制台顶部会写原因，最常见的就是「配置文件不可写：…（服务用户 meowgate 没有写权限）」。
处置见第 12 步排查表第 4 行。

---

## 10. 日常运维

### 10.1 看/加/删面板（命令行，等价于网页操作）

```bash
CONF=/etc/meowgate/meowgate.json

# 看（默认会用 200ms TCP 探测一次每个端口，ONLINE 列显示 在线/离线）
sudo meowgate targets list -config $CONF

# 只看配置，不探测（更快，不碰面板）
sudo meowgate targets list --no-probe -config $CONF

# 加：只给端口，名字自动叫 p<端口>（下面这条 -> p8080）
sudo meowgate targets add 8080 -config $CONF

# 加：NAME:PORT（推荐，名字就是子域名一级标签）
sudo meowgate targets add portainer:9000 -config $CONF

# 加：带其余参数
sudo meowgate targets add 3000 --name grafana --no-path-mode --notes "监控" \
  --host 127.0.0.1 --scheme http -config $CONF

# 删
sudo meowgate targets remove grafana -config $CONF
```

`targets add` 的真实输出（**实测**）：

```text
已添加 target: panel -> http://127.0.0.1:4331
对外地址: http://panel.gw.deploy.test:4330/
路径模式: http://gw.deploy.test:4330/__p/panel/
已备份旧配置: .../meowgate.json.bak
下一步: meowgate reload -config .../meowgate.json   # 让运行中的 serve 热加载，无需重启
```

`targets list` 的真实输出（**实测**）：

```text
NAME             PORT    SCHEME   HOST             PATH_MODE   PRESERVE   ONLINE   URL
panel            4331    http     127.0.0.1        yes         no         在线     http://panel.gw.deploy.test:4330/
    notes: 部署手册实测
```

规则（`targets add` 与网页表单是同一套校验）：

- 端口 1–65535，且**每个 target 的端口必须唯一**；
- 名字只能小写字母/数字/连字符，不能纯数字，不能以 `__` 开头，不能重名，
  `__auth`/`__healthz`/`__p`/`__admin` 是保留名；
- `host` 默认 `127.0.0.1`，指向非 loopback 会被**直接拒绝**（要放松必须先把配置里的
  `security.allow_non_loopback_targets` 改成 `true`）；
- 写盘前会先把旧文件备份成 `<config>.bak`（**只保留一份**，每次覆盖），
  然后「同目录临时文件 + `os.replace`」原子替换。

> **跑完 CLI 记得 `chown`**：以 root 跑 `sudo meowgate targets add/remove` 后，配置文件会变成
> `root:root 0600`（原子替换生成的新文件属于执行者），网页控制台随后就写不进去了。
> 补一条：
> ```bash
> sudo chown meowgate:meowgate /etc/meowgate/meowgate.json
> ```
> 这也是为什么建议尽量用**网页控制台**加面板：它由服务用户自己写，属主不会变。

### 10.2 让改动生效：`reload` 还是 `restart`

| 改了什么 | 怎么生效 |
|---|---|
| 除 `listen` 和 `pid_file` 之外的几乎所有字段：`targets`（加/删面板）、`security.*`、`web_admin.*`、`cookie_domain`、`session_secret`、`auth.*` | **热加载**：`sudo meowgate reload -config /etc/meowgate/meowgate.json` 或 `sudo systemctl reload meowgate` |
| `listen`、`pid_file` | 必须 `sudo systemctl restart meowgate`（热加载会忽略并写一条警告） |
| 换了 `meowgate.py`（升级） | 也必须 `restart`（代码在内存里） |

```bash
sudo meowgate reload -config /etc/meowgate/meowgate.json
```

预期（这两行是程序里的**真实字符串**，但 `reload` 本身**没在 Linux 上实测过**——
本机的 Windows 上它会直接报错退出，见下面的提示）：

```text
已向 PID 12345 发送 SIGHUP（配置校验通过，targets=2）
热重载完成: 用时 0.06s，targets=2（详见服务日志）
```

`reload` 的行为要点：

- 先**完整校验**配置；JSON 坏了/字段错了它直接报错退出，**不会**把坏配置推给运行中的进程；
- 找不到进程时会报 `找不到正在运行的 serve 进程`；它优先读 `pid_file`，读不到就扫 `/proc`；
- 服务端收到 SIGHUP 后重建路由表，**失败则保留旧配置**并写一条 `config reload FAILED`；
- 热加载**不会**踢掉已登录的会话（只要 `session_secret` 没变）；
- 热加载会清空内存里的失败计数（锁定状态归零）。

> **Windows 上没有 SIGHUP**，在本机执行 `meowgate reload` 会直接报
> `当前平台不支持 SIGHUP（Windows 没有该信号）`（**实测**）。Linux 服务器上不存在这个问题。

### 10.3 改密码 / 换 TOTP

```bash
# 改密码（会覆盖配置文件，权限仍为 0600）
sudo meowgate passwd -config /etc/meowgate/meowgate.json

# 非交互（脚本里用）：从 stdin 读一行，或从文件读
printf '%s\n' '新密码' | sudo meowgate passwd -config /etc/meowgate/meowgate.json --password-stdin
sudo meowgate passwd -config /etc/meowgate/meowgate.json --password-file /root/pw.txt

# 看当前 TOTP secret / otpauth URI
sudo meowgate totp -config /etc/meowgate/meowgate.json

# 换一个新的 TOTP secret（旧验证器条目立即失效，记得重新录入）
sudo meowgate totp -config /etc/meowgate/meowgate.json --regenerate

# 改完必做：让运行中的进程重新读配置
sudo systemctl reload meowgate
```

> **这条最容易踩**：`passwd` 只是改**文件**，运行中的进程还在用**旧**密码哈希。
> 必须 `systemctl reload meowgate`（或 restart）之后新密码才生效。
> 本手册实测确认过这个语义：改完文件后立刻用新密码登录 → 401；热加载之后同一密码 → 200，
> 而旧密码变成 401；同时**旧会话 cookie 在热加载后仍然有效**（因为 `session_secret` 没变）。

### 10.4 证书续期之后

泛域名证书用 DNS-01 续期，续期只换 `/etc/letsencrypt/live/gw.<domain>/` 下的文件内容，
**nginx 需要 reload 才会读新证书**。

- 如果你签证书用的是 certbot 的 nginx 插件（`--nginx`），续期成功后它会自己 reload nginx；
- 用 DNS-01 / standalone / webroot 签的话**不会**自动 reload —— 建议加一个 deploy hook：

  ```bash
  sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh > /dev/null <<'SH'
  #!/bin/sh
  systemctl reload nginx
  SH
  sudo chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
  ```

手动续期之后的检查：

```bash
sudo certbot renew --dry-run          # 演练，不影响现网
sudo systemctl reload nginx           # 续期成功之后（有 hook 的话可省）
```

验证新证书生效（看 `notAfter` 是不是往后续了）：

```bash
echo | openssl s_client -connect gw.<domain>:443 -servername gw.<domain> 2>/dev/null \
  | openssl x509 -noout -dates
```

> meowgate 自己**不参与**证书：它只说明文 HTTP。证书全在 nginx 那一层。

### 10.5 日志与审计

```bash
# 服务日志（启动横幅、配置热加载、上游错误）
sudo journalctl -u meowgate -n 50 --no-pager
sudo journalctl -u meowgate -f                      # 实时跟

# 只看审计事件
sudo journalctl -u meowgate --no-pager | grep 'meowgate.audit'

# 只看访问日志
sudo journalctl -u meowgate --no-pager | grep 'meowgate.access'
```

真实的审计行长这样（**实测输出**）：

```text
event=login_attempt ip=127.0.0.1 step=password
event=login_password_ok ip=127.0.0.1 username=admin nonce=xMbRjvRit3ghDQb6qF7n5zbV
event=login_success ip=127.0.0.1 username=admin sid=-BdeikhfxDeuvfVj_moaCJq7 next=/ mode=two_step
event=login_failed ip=127.0.0.1 username=admin reason=invalid_credentials
event=login_blocked ip=127.0.0.1 username=
event=web_verify_ok ip=127.0.0.1 next=/__admin/targets/new scope=targets:write ttl=300 nonce=8IS39N...
event=web_verify_denied ip=127.0.0.1 reason=totp_replay next=/__admin/targets/new
event=web_target_add ip=127.0.0.1 name=web port=4332 targets=2
event=web_target_add_denied ip=127.0.0.1 reason=invalid error=target 重名: demo（配置里已存在，换一个名字）
event=config_reload ip=- path=/etc/meowgate/meowgate.json targets=2
```

上游出错时（**实测**，面板没启动）：

```text
WARNING meowgate: upstream error target=demo error=ConnectionRefusedError
```

调日志级别（默认 `INFO`）：

```bash
sudo systemctl edit meowgate      # 在 [Service] 段加：
# [Service]
# Environment=MEOWGATE_LOG_LEVEL=DEBUG
sudo systemctl daemon-reload && sudo systemctl restart meowgate
```

### 10.6 备份与恢复

要备份的只有**一样东西**：

```bash
sudo cp -a /etc/meowgate/meowgate.json /root/meowgate-$(date +%F).json
```

这一个文件里有：密码哈希、TOTP secret、`session_secret`、所有面板配置。
丢了它 = 要重新 `init` 一遍（密码、验证器都要重录）。

`sessions`、CSRF、失败计数、pending/step-up 凭据全部**只在内存里**，重启即清空，不需要备份。

自动备份 `.bak`：

- 每次 `targets add/remove` 或网页写盘，都会把**写之前的**配置复制成
  `/etc/meowgate/meowgate.json.bak`（只保留一份，下次写盘就覆盖掉）；
- 所以要回滚，只有「最近一次改动」可回滚：

  ```bash
  sudo systemctl stop meowgate
  sudo cp -a /etc/meowgate/meowgate.json.bak /etc/meowgate/meowgate.json
  sudo chown meowgate:meowgate /etc/meowgate/meowgate.json
  sudo systemctl start meowgate
  ```

**`session_secret` 丢了的后果**（值得单独说清楚）：

| 情况 | 后果 |
|---|---|
| `session_secret` **在**，只改密码 | 已有会话继续有效（本手册实测：热加载后旧 cookie 仍返回 200） |
| `session_secret` **丢了/被改**（重新 `init`、手抖删掉、换机器恢复时漏了） | 所有已登录会话**立刻全失效**，所有人要重新登录；pending / step-up 凭据也一起作废。数据不会丢，只是要重新登录 |
| `session_secret` 为空 | 程序会**从 `totp_secret` + `password_hash` 派生**一个（能跑，但改密码或换 TOTP 就会把所有会话踢掉）。所以 `init` 默认会生成一个，**别删** |

### 10.7 停止 / 卸载

```bash
sudo systemctl stop meowgate          # 临时停
sudo systemctl disable --now meowgate # 停 + 取消开机自启
sudo rm -f /etc/systemd/system/meowgate.service /etc/nginx/conf.d/meowgate.conf
sudo systemctl daemon-reload && sudo systemctl reload nginx
sudo rm -rf /etc/meowgate /usr/local/bin/meowgate
sudo userdel meowgate
```

---

## 11. 从 1.x 旧版本升级

**1.3.0 的配置对 1.0.x / 1.1.x / 1.2.x 完全向后兼容**：旧配置里没有 `web_admin` 的键、
没有 `auth.two_step_login`、没有 `auth.pending_ttl_seconds`，都有默认值，能直接跑。
1.2 配置里的 `web_admin.pending_ttl_seconds` 在 1.3 已不再使用，但**仍然会被接受并忽略**，
所以不用改配置也能启动；想清理可以之后手动删掉这一行。

### 11.1 从 1.2 升到 1.3（当前版本）

```bash
# 0. 先备份（一条命令，别省）
sudo cp -a /etc/meowgate/meowgate.json /root/meowgate-before-1.3.json

# 1. 覆盖程序（/usr/local/bin/meowgate 是 meowgate.py 的副本）
sudo install -m 0755 meowgate.py /usr/local/bin/meowgate

# 2. unit 没有变化；如果 1.2 时已经装过带 ReadWritePaths=/etc/meowgate 的 unit，
#    这一步可以跳过。没装过就补上，否则网页端「添加面板」会一直置灰。
sudo install -m 0644 deploy/meowgate.service /etc/systemd/system/meowgate.service
sudo systemctl daemon-reload
sudo systemctl restart meowgate

# 3. 确认版本 + 确认网页端可写
meowgate -version        # 期望输出 meowgate 1.3.0
sudo -u meowgate test -w /etc/meowgate/meowgate.json && echo "config writable"
sudo -u meowgate test -w /etc/meowgate && echo "dir writable"
sudo journalctl -u meowgate -n 20 --no-pager | grep -E '网页管理|web console add/delete disabled'
```

预期：`meowgate 1.3.0`、`config writable`、`dir writable`，日志里是
`网页管理: 已启用（/__admin/*）`（**不是** `web console add/delete disabled: ...`）。

1.2 升级到 1.3 的唯一行为变化是网页端顺序：**先过 TOTP，再填表**。旧接口
`POST /__admin/targets`、`/__admin/targets/confirm` 已删除，收藏夹里如果存了旧地址会 404，
从控制台重新点「＋ 添加面板」即可。`web_admin.step_up_ttl_seconds` 默认从 120 提到 300
（填表时间窗更长）；显式写了旧值（如 120）的配置会保持旧值，想用新默认就把那一行删掉。

### 11.2 从 1.0.x / 1.1.x 升到 1.3（多数人已经跳过）

先按 11.1 覆盖程序并重启；1.1 的 unit 升级到 1.2 时引入的 `ReadWritePaths=/etc/meowgate`
需要一并装上。1.1 引入两步登录（`auth.two_step_login` 默认 `true`）和 `pid_file`，
想保留老的「一步式」表单（用户名 + 密码 + 验证码一次提交），在 `auth` 里加：

```json
"two_step_login": false
```

（不推荐：两步式的第一步不会把验证码和密码放进同一个请求。）

### 11.3 升级后的通用检查清单

```bash
meowgate -version                                             # 版本对
sudo systemctl status meowgate --no-pager | head -3            # active (running)
sudo meowgate targets list --no-probe -config /etc/meowgate/meowgate.json   # 面板都还在
curl -fsS http://127.0.0.1:8099/__healthz && echo              # ok
```

补一句经验：**升级只 `restart` 一次就够**，之后加面板全走热加载。
升级不会踢掉会话（除非你同时换了 `session_secret`），但建议重新登录一次确认两步登录正常。

---

## 12. 故障排查表

先记住三个位置：

| 看什么 | 命令 |
|---|---|
| 服务状态 | `systemctl status meowgate --no-pager` |
| 服务日志 / 审计 | `sudo journalctl -u meowgate -n 50 --no-pager` |
| nginx 日志 | `sudo tail -n 50 /var/log/nginx/error.log` |

| # | 现象 | 最可能的成因 | 处置 |
|---|---|---|---|
| 1 | 面板页 **502**（页面写「上游应用不可用」），日志有 `WARNING meowgate: upstream error target=xxx error=ConnectionRefusedError` | 面板本身没跑，或端口填错（`<端口>` 不是面板真实监听端口），或面板只监听别的地址 | `sudo meowgate targets list -config /etc/meowgate/meowgate.json` 看 `ONLINE` 列；`sudo ss -ltnp \| grep :<端口>`；先把面板起起来再试 |
| 2 | 面板子域 **404**（不是 302） | ① 这个 `<面板名>` 没有对应 target；② target 加进配置了但**没 reload**；③ 名字写错（`grafana` vs `Grafana`，大写不合法） | `sudo meowgate targets list --no-probe -config ...` 确认名字在；`sudo meowgate reload -config ...`；名字只能小写 |
| 3 | **302 循环**：登录成功后又弹回登录页，或子域一直 302 | ① `cookie_domain` 为空或写错（登录 cookie 只在 `gw.<domain>` 有效，面板子域收不到）；② 用 http 访问但 `secure_cookie=true`（浏览器拒绝非 HTTPS 的 Secure cookie）；③ 反向代理没传 `Host $host`（`base_domain` 匹配不上）；④ nginx 前面还有一层代理，`trusted_proxies` 没放行导致 IP 判断异常（仅在开了 `bind_session_ip` 时） | 看 `sudo grep -E 'cookie_domain\|secure_cookie' /etc/meowgate/meowgate.json`：应该是 `.gw.<domain>` 和 `true`；确认网址是 `https://`；确认 nginx 里有 `proxy_set_header Host $host;` |
| 4 | 控制台「＋ 添加面板」**置灰**，或提交后 409/「配置文件不可写」 | 服务用户不能写 `/etc/meowgate` 或 `meowgate.json`：属主变成 root（常见于用 `sudo meowgate targets add` 之后）、或 unit 少了 `ReadWritePaths=/etc/meowgate` | `sudo -u meowgate test -w /etc/meowgate/meowgate.json && echo ok`；`sudo -u meowgate test -w /etc/meowgate && echo ok`；不行就 `sudo chown meowgate:meowgate /etc/meowgate/meowgate.json /etc/meowgate`；再确认 unit 里有 `ReadWritePaths=/etc/meowgate` 并 `daemon-reload && restart` |
| 5 | 二次验证页提示「**这个验证码刚用过**（重放保护）」 | 你在同一个 30 秒窗口里已经用过这个码（比如刚用它登录） | 等验证器跳到下一个 30 秒周期再输新码；**还没进表单，不用重填任何内容**；这不是失败，不计入锁定 |
| 6 | 验证页/登录页报「**登录尝试被暂时锁定**」，HTTP **429**（带 `Retry-After`；注意是 **429，不是 503**，本项目锁定一律返回 429） | 同一 IP 连续输错 5 次密码/验证码（`security.max_failures=5`，锁 `lockout_seconds=300` 秒）；重放同一个码**不会**触发 | 等 5 分钟；或 `sudo systemctl reload meowgate`（热加载会清空内存里的失败计数）；确认不是自己忘了密码——**已登录的会话不受锁定影响**（本手册实测） |
| 7 | `serve` 启动日志有 `无法写入 pid_file ...`，其他一切正常 | `pid_file` 指向了服务用户不可写的路径（默认 `/run/meowgate.pid`） | 把配置里的 `pid_file` 改成 `/run/meowgate/meowgate.pid`，`systemctl restart meowgate`（unit 里有 `RuntimeDirectory=meowgate`）。不修也能用：`reload` 会退化成扫 `/proc` |
| 8 | `nginx -t` 报 `unknown directive "http2"` | nginx < 1.25.1 | 按 6.1 改成 `listen 443 ssl http2;` 并删掉 `http2 on;` |
| 9 | 浏览器报证书不匹配（`NET::ERR_CERT_COMMON_NAME_INVALID`） | 证书 SAN 少了 `*.gw.<domain>` 或 `gw.<domain>`；或 nginx 还在用旧证书（续期后没 reload） | 验收 3 查 SAN；`sudo systemctl reload nginx` |
| 10 | `meowgate reload` 报「找不到正在运行的 serve 进程」 | 服务没起；或配置里的 `pid_file` 与实际不符，且进程扫描没匹配到 | `systemctl status meowgate`；`ps aux \| grep 'meowgate serve'`；也可以直接 `sudo systemctl reload meowgate` |
| 11 | 改完密码登录不上 | 只改了文件没让进程重读 | `sudo systemctl reload meowgate` |
| 12 | 面板能打开但样式/接口全 404（只在路径模式 `/__p/<name>/` 下出现） | 路径模式是 best-effort：面板写死了根相对 URL | 改用子域名模式访问（`https://<面板名>.gw.<domain>/`），这是本项目推荐用法 |

---

## 13. 安全要点（短，但都重要）

1. **只监听 loopback**。配置里 `"listen": "127.0.0.1:8099"` 不要改成 `0.0.0.0:8099`。
   nginx 和 meowgate 在同一台机器上，走 `127.0.0.1` 就够了，**不需要**动防火墙。
2. **绝对不要把 8099 开到公网**。它是明文 HTTP，绕过 nginx 就等于绕过 TLS 和证书。
   想更保险：`sudo ufw deny 8099/tcp`（只在这台机器对外开放了别的端口时才有意义）。
3. **密码 12 位以上、别复用**；它是第一道门。TOTP secret 和密码哈希都在
   `/etc/meowgate/meowgate.json`（0600）里，只有 root 和 `meowgate` 用户能读。
4. **`session_secret` 是会话的根密钥**：泄露 = 别人能伪造会话；丢失 = 所有人被踢下线。
   不要把它贴到聊天工具/工单里。备份文件同样要 0600。
5. **灰云意味着源站暴露**：DNS 直接解析到你的公网 IP，Cloudflare 不参与，也就**没有**
   WAF / DDoS 防护。所以：只开 80/443；SSH 换端口 + 只允许密钥登录；系统及时打补丁。
6. **失败锁定已经内置**：5 次错误锁 300 秒（按 IP，密码错和验证码错共用计数）。
   想再加一层可以用 fail2ban（见下）。
7. **两步登录的固有代价**：第一步一定会暴露「密码对不对」。缓解手段是
   ①第一步失败与验证码失败共用同一个计数器；②所有中间态都写审计日志
   （`login_password_ok` / `login_pending_rejected` / `login_totp_failed` / `login_blocked`）。
   不能接受这点就在 `auth` 里把 `two_step_login` 设成 `false`。
8. **可选：fail2ban 盯审计日志**。meowgate 把日志写进 journal，用 systemd backend 最省事：

   ```ini
   # /etc/fail2ban/jail.d/meowgate.conf
   [meowgate]
   enabled  = true
   backend  = systemd
   journalmatch = _SYSTEMD_UNIT=meowgate.service
   filter   = meowgate
   maxretry = 5
   findtime = 600
   bantime  = 3600
   ```

   ```ini
   # /etc/fail2ban/filter.d/meowgate.conf
   [Definition]
   failregex = ^.*meowgate\.audit: event=login_failed ip=<HOST>.*$
               ^.*meowgate\.audit: event=login_blocked ip=<HOST>.*$
   ignoreregex =
   ```

   ```bash
   sudo systemctl restart fail2ban && sudo fail2ban-client status meowgate
   ```

   > 这一段**没实测**（本机没有 fail2ban）。它依赖的日志格式是真的
   > （`event=login_failed ip=...`，见 10.5 的实测输出）；先 `sudo fail2ban-regex`
   > 用真实 journal 输出试一遍再启用。

---

## 附录 A：装完之后，东西都在哪

| 路径 | 是什么 |
|---|---|
| `/usr/local/bin/meowgate` | 程序本体（`meowgate.py` 的副本，`0755 root:root`） |
| `/etc/meowgate/meowgate.json` | 配置：密码哈希、TOTP secret、`session_secret`、面板列表（`0600 meowgate:meowgate`） |
| `/etc/meowgate/meowgate.json.bak` | 上一次写盘前的配置（只有一份） |
| `/etc/systemd/system/meowgate.service` | systemd unit |
| `/run/meowgate/meowgate.pid` | 运行中的 pid（systemd 的 `RuntimeDirectory` 创建，重启即消失） |
| `/etc/nginx/conf.d/meowgate.conf` | nginx 站点配置 |
| `/etc/letsencrypt/live/gw.<domain>/` | 你的证书（不归 meowgate 管） |
| journal（`journalctl -u meowgate`） | 访问日志 + 审计日志 + 启动横幅 |

常用命令一张表：

```bash
sudo systemctl {start|stop|restart|reload|status} meowgate
sudo journalctl -u meowgate -f
sudo meowgate {serve|init|passwd|totp|scan|reload|targets {list|add|remove}} ...
sudo meowgate targets list -config /etc/meowgate/meowgate.json
meowgate -version
```

---

## 附录 B：本手册的验证状态

这台机器是 **Windows + Python 3.12.1**，没有 systemd、没有 nginx、没有 /dev/tty。
所以：**所有跟 meowgate 程序本身有关的命令都真跑过；所有跟 Linux 系统/nginx/systemd
有关的步骤都没跑过。**逐条列清楚：

### B.1 真跑过（在临时目录里，未污染仓库）

| 步骤 | 怎么跑的 | 结果 |
|---|---|---|
| `meowgate -version` | 直接跑 | `meowgate 1.3.0` |
| `meowgate init --password-stdin` | 密码从文件喂进 stdin | 生成配置；打印 secret + `otpauth://` URI；再跑一次被拒（`配置文件已存在`）；`--public-url` 带 `/sub` 被拒 |
| 配置文件字段与默认值 | 读生成出来的 JSON | 与 `to_dict()` 完全一致（15 个顶层键、`web_admin` 4 个键、`trusted_proxies` 两个 loopback） |
| `meowgate serve`（后台真进程） | 起真进程 + `python -m http.server` 当上游 | 启动横幅、`/__healthz` → `200 ok`、`Host: gw.<base>` → `302`、未知子域 → `404` |
| `meowgate targets add / remove / list` | 真跑 | 写盘 + `.bak`（与旧配置逐字节一致）+ 打印对外地址/路径模式 + `targets list` 的 `--no-probe`/探测两种输出 |
| `targets add` 异常路径 | 真跑 | 重名、非 loopback 上游、纯数字名字，全部 exit 2 且不写盘 |
| 热加载语义 | 进程内调 `reload_gateway_config()`（Windows 没有 SIGHUP） | reload 前 404（CLI 已写入但进程未读），reload 后 302 |
| `meowgate reload` | 真跑 | Windows 上 exit 2：`当前平台不支持 SIGHUP（Windows 没有该信号）` |
| 两步登录 | 脚本算 TOTP，真 POST | `GET 登录页 200` → `POST 密码 200（验证码页）` → `POST 验证码 302` → 控制台 `200` |
| 网页加面板全流程 | 真跑 | 表单 `303` → confirm 页 `200` → 用同一个码 `401`（提示「刚用过」）→ 等下一个窗口 → `302 /?added=web`，配置写入、`.bak` 是上一版，子域 `404 → 200`，**pid 未变** |
| 路径模式 | 真跑 | `/__p/<name>/` → 200 |
| `meowgate scan` | 真跑 | 列出本机监听端口（Windows 走 netstat 回退；本机沙箱禁止管道，`PROCESS` 列全是 `?`，Linux 上会解析出进程名） |
| `totp` / `passwd` | 真跑 | 打印 URI；改密码后**未 reload** 时新密码 401、旧密码可用；reload 后新密码 200、旧密码 401，且旧会话仍有效 |
| 502 / 404 / 429 | 真跑 | 上游停 → `502`（页面写「上游应用不可用」）；未知子域 `404`；连错 5 次后下一次 `429` + `Retry-After: 300`；锁定期间已登录会话仍 `200` |
| 验收 4 的登录脚本 | 真跑（只改了 `CONF`/`BASE_URL` 两个常量、密码来源换成环境变量） | `1) 200 / 2) 200 → 验证码页 / 3) 200 已签发会话 / 4) 200 登录成功` |

### B.2 没跑过（需要你在 Linux 服务器上确认）

| 步骤 | 为什么没跑 | 建议自检 |
|---|---|---|
| `useradd` / `install` / `chown` / `chmod` / 目录属主 | 本机没有 Linux 用户与权限模型 | `ls -l /etc/meowgate /usr/local/bin/meowgate` |
| 配置文件权限真的是 `0600` | Windows 上 `chmod` 只有只读位（本机读到 `0666`） | `sudo ls -l /etc/meowgate/meowgate.json` 必须是 `-rw-------` |
| `sed` 改 `pid_file` | 本机没有 sed | `sudo grep pid_file /etc/meowgate/meowgate.json` |
| systemd unit（`ExecStart`/`ReadWritePaths`/`RuntimeDirectory`/`ExecReload`） | 本机没有 systemd | `sudo systemd-analyze verify /etc/systemd/system/meowgate.service`；`systemctl status meowgate` |
| `systemctl reload meowgate`（= SIGHUP） | Windows 没有 SIGHUP | 改一个 target 后 `systemctl reload meowgate`，看日志 `config reload OK ... targets=N (was M)` |
| nginx 全部步骤（`nginx -t`、reload、TLS、`Host` 透传） | 本机没有 nginx | `sudo nginx -t`，然后 `curl -fsS https://gw.<domain>/__healthz` |
| 证书 SAN 与到期时间（`openssl`） | 本机没有 openssl，也没有你的证书 | 验收 3 那两条命令 |
| DNS（`getent hosts` / `dig`） | 没有真实域名 | 1.3 那两条 |
| fail2ban 规则 | 本机没有 fail2ban | `sudo fail2ban-regex ...` 先试 |
| 真实浏览器渲染 | 只用脚本走了 HTTP | 手机 + 电脑各登一次，看控制台/添加页/二次验证页 |

**如果你在哪一步卡住了，先把这三条的输出发出来**，基本能定位 90% 的问题：

```bash
systemctl status meowgate --no-pager
sudo journalctl -u meowgate -n 50 --no-pager
sudo nginx -t
```
