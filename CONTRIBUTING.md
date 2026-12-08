# Contributing

欢迎 issue 和 PR。这个项目的目标很小：**一个文件、零依赖、能长期自己维护**。所以下面这条
约束优先于一切代码风格偏好。

## 硬约束：只用 Python 标准库

- 运行时**不允许**任何第三方依赖（包括 `requests`、`uvicorn`、`pydantic`、`cryptography` 之类）。
  密码哈希、TOTP、HMAC 会话、HTTP 服务与代理都用标准库实现，这是这个项目存在的理由。
- 测试同样只用 `unittest`，不引入 pytest 等测试框架。
- 提交前跑一遍静态检查，它会扫描 `meowgate.py`、`tests/`、`scripts/` 的顶层 import：

  ```bash
  python scripts/check_stdlib.py
  ```

  输出 `stdlib-only check OK (…)` 才算通过。

## 本地开发

要求 Python 3.9+（开发与 CI 环境是 3.12）。

```bash
git clone <your-fork-url> meowgate
cd meowgate

# 全部测试（111 个；Windows 上会跳过 1 个 POSIX-only 的 SIGHUP 用例）
python -m unittest discover -s tests -v

# 或
make test

# 静态检查：stdlib-only + 语法编译
make vet
```

真进程 smoke（会起临时 `serve` 进程与假上游，跑完自动清理）：

```bash
python scripts/smoke_v2.py    # 两步登录 + targets add + 热加载
python scripts/smoke_v4.py    # 先 TOTP → 表单 → 写盘 → 凭据重放 403
```

SIGHUP 相关行为在 Windows 上无法验证（没有该信号），需要在 Linux 上跑；对应的端到端测试
自带 `skipUnless(hasattr(signal, "SIGHUP"))`。

## 提交 PR 时

- 保持单文件实现：新功能优先写进 `meowgate.py`，不要拆成包；新增文件要有明确理由。
- 改行为就补测试，测试名用 `test_<行为>` 的英文短句，和现有风格一致。
- 配置字段的新增/删除要同步更新：`Config.from_dict`/`to_dict`、`validate_config`、
  `deploy/meowgate.example.json`、README 的「配置参考」、`CHANGELOG.md`。
- 文档用中文为主；命令行输出、日志字段、JSON 字段名保持英文。
- 提交信息用 Conventional Commits（`feat:` / `fix:` / `docs:` / `chore:` …）。
- 不要提交真实的域名、IP、密码哈希、TOTP secret、`meowgate.json` 或 `.bak` 文件。
  示例一律用 `example.com` 与 `REPLACE_ME` 占位符。

## 安全问题

请不要用公开 issue 报告漏洞，流程见 [SECURITY.md](SECURITY.md)。
