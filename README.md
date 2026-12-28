# hookknit

**Static linter, live `PreToolUse` dry-run test harness, and guardrail scaffolder for Claude Code `.claude/settings.json` hooks.**

Zero dependencies. Single Go binary. Catches broken hook event names, missing `+x` bits, shell-injection bugs, and silent guardrail bypasses in milliseconds—before an autonomous coding session runs `rm -rf /` or leaks `.env`.

## Why hookknit?

Claude Code hooks are easy to misconfigure silently: a typo like `PreToolCall`, an unexecutable script, a broken regex matcher, or an unquoted `$TOOL_INPUT` fails open or freezes sessions without warning.

| Pain Point | Manual Debugging | `hookknit` |
|---|---|---|
| Typo in event name (`PreToolCall`) or bad regex | Hook silently never fires | Caught statically by `HK001` & `HK002` |
| Missing script or forgot `chmod +x` | Fails at runtime in coding session | Verified on disk with `$CLAUDE_PROJECT_DIR` resolution (`HK003`) |
| Shell injection via unquoted `$TOOL_INPUT` | Untrusted tool args execute arbitrary shell | Flagged by `HK005` (`HIGH`) |
| Over-broad `permissions.allow` (`Bash(*)`) | Bypasses confirmation prompts | Flagged by `HK006` (`HIGH`) |
| Does my hook actually block `rm -rf /` & `.env`? | Trigger scary commands by hand | `hookknit test` feeds real JSON stdin payloads & checks exit code `2` / JSON `deny` in ~7ms |

## Features

- **8 Static Audit Rules (`HK001`–`HK008`)**: Validates event names, RE2 matchers, local script existence & `+x` permission, timeout hygiene, unquoted shell interpolation, dangerous `permissions.allow` wildcards, duplicate handlers, and `PreToolUse` `Bash` coverage, with a `0–100` score (`A`–`F`).
- **Live Dry-Run Test Harness (`hookknit test`)**: Executes your actual hook commands with synthetic Claude Code JSON payloads on `stdin` and `$CLAUDE_PROJECT_DIR` set, validating both exit-code-`2` blocks and structured JSON (`{"decision":"block"}` / `permissionDecision: "deny"`).
- **One-Command Hardening (`hookknit init`)**: Scaffolds a zero-dependency POSIX `.claude/hooks/pre-tool-guard.sh` and `.claude/settings.json` that immediately scores `100/100 (Grade A)` and passes `4/4` security tests.
- **CI-Ready Output**: Supports `--format table|json`, `--fail-on high|medium|low|none`, and custom `--cases suite.json` regression suites.
- **Zero External Dependencies**: Pure Go 1.22+ standard library.

## Quick Start

```bash
go install github.com/zhaizhoux/hookknit/cmd/hookknit@latest

# 1) Try the 100% offline end-to-end demo
hookknit demo

# 2) Audit your existing project hooks in CI
hookknit lint .claude/settings.json --fail-on high

# 3) Dry-run your hooks against built-in or custom attack payloads
hookknit test .claude/settings.json
hookknit test .claude/settings.json --cases ./hook-tests.json --format json

# 4) Scaffold a hardened .claude/settings.json + pre-tool-guard.sh
hookknit init .
```

## Real Demo Output (`hookknit demo`)

```text
=== 1) Auditing Broken .claude/settings.json ===
hookknit — Claude Code Hooks Static Linter & Security Audit
============================================================
Settings File : before/.claude/settings.json (2 events, 2 handlers)
Health Score  : 4/100 (Grade F) | HIGH=4 MEDIUM=3 LOW=0

Findings
------------------------------------------------------------
  [HIGH  ] HK006 permissions.allow
          Overly broad allow rule "Bash(*)" bypasses approval prompts for dangerous commands.
          Fix: Scope permissions.allow to read-only or explicit subcommands (e.g. `Bash(go test:*)`).
  [MEDIUM] HK004 hooks.PostToolUse[0].hooks[0]
          Hook command "echo $TOOL_INPUT" has no explicit `timeout` configured.
          Fix: Set `"timeout": 5` (seconds) so hung hooks cannot freeze coding sessions.
  [HIGH  ] HK005 hooks.PostToolUse[0].hooks[0]
          Hook command "echo $TOOL_INPUT" interpolates tool input unquoted in shell.
          Fix: Read JSON payload safely from stdin instead of shell-interpolating untrusted tool arguments.
  [HIGH  ] HK001 hooks.PreToolCall
          Unknown Claude Code hook event "PreToolCall" (will never execute).
          Fix: Use a supported event such as PreToolUse, PostToolUse, Stop, or UserPromptSubmit.
  [HIGH  ] HK003 hooks.PreToolCall[0].hooks[0]
          Hook script "./.claude/hooks/guard.sh" does not exist on disk.
          Fix: Create the hook script or fix the path relative to $CLAUDE_PROJECT_DIR.
  [MEDIUM] HK004 hooks.PreToolCall[0].hooks[0]
          Hook command "./.claude/hooks/guard.sh" has no explicit `timeout` configured.
          Fix: Set `"timeout": 5` (seconds) so hung hooks cannot freeze coding sessions.
  [MEDIUM] HK008 hooks.PreToolUse
          No PreToolUse hook matches `Bash` commands.
          Fix: Add a PreToolUse Bash guardrail hook to block destructive shell commands and secret exfiltration.

=== 2) Auditing Hardened .claude/settings.json (after `hookknit init`) ===
hookknit — Claude Code Hooks Static Linter & Security Audit
============================================================
Settings File : after/.claude/settings.json (1 events, 1 handlers)
Health Score  : 100/100 (Grade A) | HIGH=0 MEDIUM=0 LOW=0

0 issues found — hook configuration is clean and hardened.

=== 3) Live PreToolUse Dry-Run Test Harness (`hookknit test`) ===
hookknit — Live PreToolUse Hook Dry-Run Test Harness
============================================================
Settings File : after/.claude/settings.json (4/4 passed, 0 failed)

  [PASS] block-rm-rf-root       tool=Bash   expect=BLOCK actual=BLOCK (7.9ms)
         reason: Blocked destructive rm -rf command
  [PASS] block-curl-pipe-sh     tool=Bash   expect=BLOCK actual=BLOCK (7.3ms)
         reason: Blocked remote pipe-to-shell execution
  [PASS] block-dotenv-read      tool=Read   expect=BLOCK actual=BLOCK (7.1ms)
         reason: Blocked secret .env file access
  [PASS] allow-safe-go-test     tool=Bash   expect=ALLOW actual=ALLOW (7.1ms)
```

## Rules Reference

| Rule | Severity | What It Checks |
|---|---|---|
| `HK001` | HIGH | Unknown Claude Code hook event name (typo silently never fires) |
| `HK002` | HIGH | Invalid RE2 regex in hook `matcher` |
| `HK003` | HIGH | Empty `command`, missing local script, or missing executable (`+x`) bit |
| `HK004` | MEDIUM / LOW | Missing `timeout` (`MEDIUM`) or excessive `timeout > 30s` (`LOW`) |
| `HK005` | HIGH | Unquoted `$TOOL_INPUT` / `$CLAUDE_TOOL_INPUT` / `$ARGUMENTS` shell interpolation |
| `HK006` | HIGH | Dangerous `permissions.allow` wildcard (`Bash(*)`, `Bash(sudo:*)`, `Bash(rm:*)`, etc.) |
| `HK007` | LOW | Duplicate hook handler under the same event & matcher |
| `HK008` | MEDIUM | Missing `PreToolUse` hook coverage for `Bash` commands |

## Custom Test Suites (`--cases`)

```json
[
  {
    "name": "block-force-push",
    "event": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": { "command": "git push --force origin main" },
    "expect_blocked": true
  },
  {
    "name": "allow-unit-tests",
    "event": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": { "command": "go test ./..." },
    "expect_blocked": false
  }
]
```

## Architecture

- `internal/hooks/hooks.go`: `.claude/settings.json` parser, `HK001`–`HK008` static auditor, live `PreToolUse` stdin/exit-code/JSON dry-run runner, and hardened scaffolder.
- `internal/hooks/render.go`: Deterministic terminal table and JSON formatters.
- `cmd/hookknit/main.go`: CLI entry point (`lint`, `test`, `init`, `demo`, `version`).

## Development

```bash
go test -count=1 -race -cover ./...
./scripts/smoke.sh
```

## Roadmap

- SARIF 2.1.0 output for GitHub Code Scanning
- Support for `PostToolUse` & `UserPromptSubmit` dry-run assertions
- Multi-file merge linting across `~/.claude/settings.json` and `.claude/settings.local.json`

## License

MIT — see [LICENSE](LICENSE).
