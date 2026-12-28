package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zhaizhoux/hookknit/internal/hooks"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "lint":
		return runLint(args[1:], stdout, stderr)
	case "test":
		return runTest(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "demo":
		return runDemo(stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "hookknit v%s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "hookknit: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `hookknit — Claude Code hooks static linter, live dry-run tester & guardrail scaffolder

Usage:
  hookknit lint [settings.json] [--format table|json] [--fail-on high|medium|low|none]
  hookknit test [settings.json] [--cases suite.json] [--format table|json]
  hookknit init [dir]
  hookknit demo
  hookknit version
`)
}

func splitFlagsAndPositional(args []string, valueFlags map[string]bool) ([]string, []string) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return flags, pos
}

func runLint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table or json")
	failOn := fs.String("fail-on", "high", "exit non-zero threshold: high, medium, low, or none")

	flagArgs, posArgs := splitFlagsAndPositional(args, map[string]bool{
		"--format": true, "-format": true,
		"--fail-on": true, "-fail-on": true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}

	target := ".claude/settings.json"
	if len(posArgs) > 0 {
		target = posArgs[0]
	}

	rep, err := hooks.LintSettings(target)
	if err != nil {
		fmt.Fprintf(stderr, "hookknit lint: %v\n", err)
		return 2
	}

	switch strings.ToLower(*format) {
	case "json":
		b, err := hooks.FormatJSON(rep)
		if err != nil {
			fmt.Fprintf(stderr, "hookknit lint: marshal json: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(b))
	case "table":
		fmt.Fprint(stdout, hooks.FormatLintTable(rep))
	default:
		fmt.Fprintf(stderr, "hookknit lint: unsupported format %q (use table or json)\n", *format)
		return 2
	}

	switch strings.ToLower(*failOn) {
	case "none":
		return 0
	case "high":
		if rep.HighCount > 0 {
			return 1
		}
	case "medium":
		if rep.HighCount > 0 || rep.MediumCount > 0 {
			return 1
		}
	case "low":
		if len(rep.Findings) > 0 {
			return 1
		}
	default:
		fmt.Fprintf(stderr, "hookknit lint: unsupported --fail-on %q (use high, medium, low, or none)\n", *failOn)
		return 2
	}
	return 0
}

func runTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table or json")
	casesPath := fs.String("cases", "", "optional JSON test suite path (defaults to built-in security suite)")

	flagArgs, posArgs := splitFlagsAndPositional(args, map[string]bool{
		"--format": true, "-format": true,
		"--cases": true, "-cases": true,
	})
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}

	target := ".claude/settings.json"
	if len(posArgs) > 0 {
		target = posArgs[0]
	}

	var cases []hooks.TestCase
	if *casesPath != "" {
		loaded, err := hooks.LoadCases(*casesPath)
		if err != nil {
			fmt.Fprintf(stderr, "hookknit test: %v\n", err)
			return 2
		}
		cases = loaded
	}

	rep, err := hooks.RunTests(context.Background(), target, cases)
	if err != nil {
		fmt.Fprintf(stderr, "hookknit test: %v\n", err)
		return 2
	}

	switch strings.ToLower(*format) {
	case "json":
		b, err := hooks.FormatJSON(rep)
		if err != nil {
			fmt.Fprintf(stderr, "hookknit test: marshal json: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(b))
	case "table":
		fmt.Fprint(stdout, hooks.FormatTestTable(rep))
	default:
		fmt.Fprintf(stderr, "hookknit test: unsupported format %q (use table or json)\n", *format)
		return 2
	}

	if rep.Failed > 0 {
		return 1
	}
	return 0
}

func runInit(args []string, stdout, stderr io.Writer) int {
	dir := "."
	if len(args) > 0 {
		dir = args[0]
	}
	settingsPath, guardPath, err := hooks.ScaffoldHardened(dir)
	if err != nil {
		fmt.Fprintf(stderr, "hookknit init: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Scaffolded hardened Claude Code hooks:\n  - %s\n  - %s (chmod +x)\n", settingsPath, guardPath)
	return 0
}

func runDemo(stdout, stderr io.Writer) int {
	tmp, err := os.MkdirTemp("", "hookknit-demo-*")
	if err != nil {
		fmt.Fprintf(stderr, "hookknit demo: %v\n", err)
		return 2
	}
	defer os.RemoveAll(tmp)

	// Step 1: Audit a broken/insecure settings.json
	brokenDir := filepath.Join(tmp, "before", ".claude")
	if err := os.MkdirAll(brokenDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "hookknit demo: %v\n", err)
		return 2
	}
	brokenSettings := filepath.Join(brokenDir, "settings.json")
	brokenJSON := `{
  "permissions": {
    "allow": ["Bash(*)"]
  },
  "hooks": {
    "PreToolCall": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "./.claude/hooks/guard.sh"}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "echo $TOOL_INPUT"}
        ]
      }
    ]
  }
}`
	if err := os.WriteFile(brokenSettings, []byte(brokenJSON), 0o644); err != nil {
		fmt.Fprintf(stderr, "hookknit demo: %v\n", err)
		return 2
	}

	fmt.Fprintln(stdout, "=== 1) Auditing Broken .claude/settings.json ===")
	repBad, err := hooks.LintSettings(brokenSettings)
	if err != nil {
		fmt.Fprintf(stderr, "hookknit demo: %v\n", err)
		return 2
	}
	repBad.Path = "before/.claude/settings.json"
	fmt.Fprintln(stdout, hooks.FormatLintTable(repBad))

	// Step 2: Scaffold hardened hooks and verify both lint (100/100) and live dry-run test (4/4 PASS)
	afterDir := filepath.Join(tmp, "after")
	settingsPath, _, err := hooks.ScaffoldHardened(afterDir)
	if err != nil {
		fmt.Fprintf(stderr, "hookknit demo: %v\n", err)
		return 2
	}

	fmt.Fprintln(stdout, "=== 2) Auditing Hardened .claude/settings.json (after `hookknit init`) ===")
	repGood, err := hooks.LintSettings(settingsPath)
	if err != nil {
		fmt.Fprintf(stderr, "hookknit demo: %v\n", err)
		return 2
	}
	repGood.Path = "after/.claude/settings.json"
	fmt.Fprintln(stdout, hooks.FormatLintTable(repGood))

	fmt.Fprintln(stdout, "=== 3) Live PreToolUse Dry-Run Test Harness (`hookknit test`) ===")
	testRep, err := hooks.RunTests(context.Background(), settingsPath, nil)
	if err != nil {
		fmt.Fprintf(stderr, "hookknit demo: %v\n", err)
		return 2
	}
	testRep.SettingsPath = "after/.claude/settings.json"
	fmt.Fprint(stdout, hooks.FormatTestTable(testRep))
	return 0
}
