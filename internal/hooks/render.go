package hooks

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FormatLintTable renders a crisp terminal settings lint report.
func FormatLintTable(r *LintReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "hookknit — Claude Code Hooks Static Linter & Security Audit\n")
	fmt.Fprintf(&b, "============================================================\n")
	fmt.Fprintf(&b, "Settings File : %s (%d events, %d handlers)\n", r.Path, r.HookEvents, r.HookHandlers)
	fmt.Fprintf(&b, "Health Score  : %d/100 (Grade %s) | HIGH=%d MEDIUM=%d LOW=%d\n",
		r.Score, r.Grade, r.HighCount, r.MediumCount, r.LowCount)

	if len(r.Findings) == 0 {
		b.WriteString("\n0 issues found — hook configuration is clean and hardened.\n")
		return b.String()
	}

	b.WriteString("\nFindings\n------------------------------------------------------------\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  [%-6s] %-5s %s\n", f.Severity, f.RuleID, f.Location)
		fmt.Fprintf(&b, "          %s\n", f.Detail)
		fmt.Fprintf(&b, "          Fix: %s\n", f.Suggestion)
	}
	return b.String()
}

// FormatTestTable renders live dry-run test harness results.
func FormatTestTable(r *TestReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "hookknit — Live PreToolUse Hook Dry-Run Test Harness\n")
	fmt.Fprintf(&b, "============================================================\n")
	fmt.Fprintf(&b, "Settings File : %s (%d/%d passed, %d failed)\n\n", r.SettingsPath, r.Passed, r.Total, r.Failed)
	for _, c := range r.Results {
		st := "PASS"
		if !c.Passed {
			st = "FAIL"
		}
		exp := "ALLOW"
		if c.ExpectBlocked {
			exp = "BLOCK"
		}
		act := "ALLOW"
		if c.ActualBlocked {
			act = "BLOCK"
		}
		fmt.Fprintf(&b, "  [%-4s] %-22s tool=%-6s expect=%-5s actual=%-5s (%.1fms)\n",
			st, c.Name, c.ToolName, exp, act, c.DurationMS)
		if c.Reason != "" {
			fmt.Fprintf(&b, "         reason: %s\n", c.Reason)
		}
	}
	return b.String()
}

// FormatJSON marshals any report to pretty JSON.
func FormatJSON(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}
