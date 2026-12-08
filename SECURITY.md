# Security Policy

## 这个项目在做什么（威胁模型）

meowgate 的作用只有一个：把**原本只监听 `127.0.0.1` 的内网管理面板**搬到能用公网域名访问的位置，
并用「密码 + TOTP」挡住它。因此默认假设是：

- 使用者是**少量可信的自己人**（个人或小团队），不是面向公网注册的多租户服务；
- 面板本身仍可能很脆弱（默认口令、无审计、历史漏洞），网关是它前面唯一的那道门；
- 网关进程只应监听 loopback，TLS 在 nginx 上终止。

由此带来的边界，请在部署前想清楚：

1. **网关一旦被绕过或攻破，等于把内网面板直接交出去**。密码、TOTP secret、配置文件
   （含密码哈希与 TOTP secret）都应当按「root 凭据」对待。
2. **不要给陌生人开账号**：只支持单用户。需要多用户/角色/SSO 时，这个项目不是合适的选择。
3. **两步登录会暴露「密码是否正确」**（第一步必须告诉用户去输验证码）。这是流程固有代价，
   README 的「认证与安全模型」一节写了缓解措施与关闭方式（`auth.two_step_login: false`）。
4. **路径模式不是安全边界**，只是兼容性折中；它不改变鉴权逻辑，但更容易出兼容性故障。
5. 上游目标由**配置白名单**决定，绝不来自 URL 参数；默认只允许 loopback 上游。
   打开 `security.allow_non_loopback_targets` 会扩大 SSRF 面，请确认你确实需要。

## 支持版本

| 版本 | 状态 |
|---|---|
| 1.3.x | 接收安全修复 |
| 1.2.x 及更早 | 不再维护，请升级到 1.3.x |

升级步骤见 README「运维」一节与 [docs/DEPLOY-FROM-SCRATCH.md](docs/DEPLOY-FROM-SCRATCH.md)。

## 报告漏洞

**请不要开公开 issue。** 用 GitHub 的
[Private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
（仓库 Security 标签页 → "Report a vulnerability"）私下联系维护者。

如果暂时无法使用该渠道，请通过仓库主页维护者公开的联系方式联系，并在标题里写明
`SECURITY`，同样不要公开细节。

报告里请尽量包含：

- 受影响版本（`meowgate -version`）与部署方式（host systemd / Docker）；
- 复现步骤或最小 PoC（curl 命令、配置片段即可，**不要**附带真实的密码、TOTP secret、
  域名或服务器 IP）；
- 影响判断（能读到什么、能改什么、是否需要已登录）。

我们会尽快确认收到，并在修复发布后致谢（如果你希望具名）。修复前的窗口期里，请给升级留出时间。

## 部署加固清单

- [ ] **只监听 loopback**：`"listen": "127.0.0.1:8099"`，并用 `ss -ltnp | grep 8099` 确认；
- [ ] **不要对公网开放 8099**：防火墙只放 80/443 与你实际需要的 SSH 端口；
- [ ] **强密码 + 独立 TOTP**：密码至少 12 位随机；TOTP secret 与验证器备份分开存放；
- [ ] **配置文件权限**：`chown meowgate:meowgate` + `chmod 0600`；目录 `0750`；
- [ ] **`session_secret` 由 `init` 生成**并纳入备份，不要手工填弱值（最少 16 字节随机）；
- [ ] **`secure_cookie: true`**（生产 HTTPS 必须），且 `cookie_domain` 只覆盖网关自己的子域；
- [ ] **nginx 终止 TLS**，不要用自签证书对外；泛域名证书续期后记得 `reload`；
- [ ] **灰云暴露源站 IP**：如果 DNS 不走 CDN 代理，源站 IP 是公开的，没有 WAF/DDoS 清洗，
      请自行评估（只开必要端口、限制 SSH 来源、保持系统更新）；
- [ ] **可选 fail2ban**：审计日志是 `key=value` 文本，可用
      `failregex = ^.*event=login_failed ip=<HOST>(?: |$).*$` 自动封禁；这只是纵深防御，
      网关自身已有按 IP 的失败锁定（默认 5 次 / 300 秒）；
- [ ] **锁定状态在内存里**：重启即清零，不要把它当作唯一防线；
- [ ] **定期升级** nginx、certbot、Python 与 meowgate 本身。
