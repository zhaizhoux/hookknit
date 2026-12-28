# hookknit

**面向 Claude Code `.claude/settings.json` 的静态安全体检、实时 `PreToolUse` 沙盒回放测试器与一键加固脚手架。**

纯 Go 1.22+ 标准库零外部依赖，单二进制文件毫秒级拦截静默失效的 Hook 事件名、缺失可执行权限、Shell 注入隐患与放行漏洞，避免 AI 编程会话误执行 `rm -rf /` 或泄露 `.env`。

## 核心特性

- **8 条高信号静态审计规则（`HK001`–`HK008`）**：覆盖未知事件拼写错误（如 `PreToolCall`）、非法正则 `matcher`、脚本缺失或未 `chmod +x`、未设 `timeout`、未加引号的 `$TOOL_INPUT` Shell 注入、高危 `permissions.allow`（如 `Bash(*)`）、重复注册与缺少 `Bash` 护栏，输出 `0–100` 健康评分（`A`–`F`）。
- **真实 stdin 干跑测试器（`hookknit test`）**：向你配置的真实 Hook 命令注入标准 Claude Code JSON 载荷与 `$CLAUDE_PROJECT_DIR`，自动校验退出码 `2` 拦截及结构化 JSON（`{"decision":"block"}` / `permissionDecision: "deny"`）结果。
- **一键加固脚手架（`hookknit init`）**：直接生成零依赖 POSIX `.claude/hooks/pre-tool-guard.sh` 与 `.claude/settings.json`，开箱即获 `100/100 (Grade A)` 并 `4/4` 通过默认安全套件。
- **CI 友好**：支持 `--format table|json`、`--fail-on high|medium|low|none` 与自定义 `--cases suite.json`。

## 快速开始

```bash
go install github.com/zhaizhoux/hookknit/cmd/hookknit@latest

# 1) 运行 100% 离线端到端演示
hookknit demo

# 2) 在 CI 中审计项目 Hook 配置
hookknit lint .claude/settings.json --fail-on high

# 3) 干跑测试实际 Hook 拦截效果
hookknit test .claude/settings.json

# 4) 一键初始化加固配置与守卫脚本
hookknit init .
```

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
