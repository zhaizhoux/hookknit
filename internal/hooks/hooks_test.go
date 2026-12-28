package hooks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLintSettingsAllRules(t *testing.T) {
	dir := t.TempDir()
	claudeDir := filepath.Join(dir, ".claude")
	hooksDir := filepath.Join(claudeDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-executable local script to trigger HK003 (missing +x)
	nonExec := filepath.Join(hooksDir, "nonexec.sh")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\nexit 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	raw := `{
  "permissions": {
    "allow": ["Bash(*)", "Bash(sudo:*)"]
  },
  "hooks": {
    "PreToolCall": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "./.claude/hooks/missing.sh", "timeout": 5}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "[invalid-regex",
        "hooks": [
          {"type": "command", "command": "./.claude/hooks/nonexec.sh"},
          {"type": "command", "command": "./.claude/hooks/nonexec.sh"},
          {"type": "command", "command": "echo $TOOL_INPUT", "timeout": 45},
          {"type": "command", "command": ""}
        ]
      }
    ]
  }
}`
	settingsPath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := LintSettings(settingsPath)
	if err != nil {
		t.Fatalf("LintSettings error: %v", err)
	}

	gotRules := make(map[string]int)
	for _, f := range rep.Findings {
		gotRules[f.RuleID]++
	}
	for _, want := range []string{"HK001", "HK002", "HK003", "HK004", "HK005", "HK006", "HK007", "HK008"} {
		if gotRules[want] == 0 {
			t.Errorf("expected rule %s to trigger, findings=%+v", want, rep.Findings)
		}
	}
	if rep.HighCount == 0 || rep.MediumCount == 0 || rep.LowCount == 0 {
		t.Errorf("expected mixed severities, got high=%d medium=%d low=%d", rep.HighCount, rep.MediumCount, rep.LowCount)
	}
	if rep.Grade != "F" || rep.Score != 0 {
		t.Errorf("expected Grade F and clamped Score 0, got %s (%d)", rep.Grade, rep.Score)
	}

	tbl := FormatLintTable(rep)
	if !strings.Contains(tbl, "HK001") || !strings.Contains(tbl, "HK006") {
		t.Errorf("table missing rule IDs:\n%s", tbl)
	}
	js, err := FormatJSON(rep)
	if err != nil || !strings.Contains(string(js), `"HK008"`) {
		t.Errorf("FormatJSON unexpected: err=%v body=%s", err, string(js))
	}
}

func TestScaffoldHardenedLintAndRunTests(t *testing.T) {
	dir := t.TempDir()
	settingsPath, guardPath, err := ScaffoldHardened(dir)
	if err != nil {
		t.Fatalf("ScaffoldHardened: %v", err)
	}
	if _, err := os.Stat(guardPath); err != nil {
		t.Fatalf("guard script missing: %v", err)
	}

	lintRep, err := LintSettings(settingsPath)
	if err != nil {
		t.Fatalf("LintSettings: %v", err)
	}
	if len(lintRep.Findings) != 0 || lintRep.Score != 100 || lintRep.Grade != "A" {
		t.Fatalf("expected clean 100/100 Grade A, got score=%d grade=%s findings=%+v",
			lintRep.Score, lintRep.Grade, lintRep.Findings)
	}
	cleanTbl := FormatLintTable(lintRep)
	if !strings.Contains(cleanTbl, "0 issues found") {
		t.Errorf("expected clean banner, got:\n%s", cleanTbl)
	}

	testRep, err := RunTests(context.Background(), settingsPath, nil)
	if err != nil {
		t.Fatalf("RunTests: %v", err)
	}
	if testRep.Total != 4 || testRep.Passed != 4 || testRep.Failed != 0 {
		t.Fatalf("expected 4/4 passed, got %+v", testRep)
	}
	testTbl := FormatTestTable(testRep)
	if !strings.Contains(testTbl, "4/4 passed") || !strings.Contains(testTbl, "Blocked remote pipe-to-shell execution") {
		t.Errorf("unexpected test table:\n%s", testTbl)
	}
}

func TestRunTestsDecisionBlockAndFailures(t *testing.T) {
	dir := t.TempDir()
	claudeDir := filepath.Join(dir, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Hook that uses {"decision":"block"} JSON format for Bash only, but misses Read(.env).
	scriptPath := filepath.Join(claudeDir, "block-json.sh")
	script := `#!/bin/sh
PAYLOAD="$(cat)"
case "$PAYLOAD" in
  *"rm -rf"*)
    printf '%s\n' '{"decision":"block","reason":"json-block-rm"}'
    ;;
  *)
    printf '%s\n' '{"decision":"approve","reason":"safe"}'
    ;;
esac
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")
	raw := `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "\"$CLAUDE_PROJECT_DIR/.claude/block-json.sh\"", "timeout": 5}
        ]
      }
    ]
  }
}`
	if err := os.WriteFile(settingsPath, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}

	casesPath := filepath.Join(dir, "cases.json")
	casesJSON := `[
  {"name": "json-block-rm", "tool_name": "Bash", "tool_input": {"command": "rm -rf /tmp/x"}, "expect_blocked": true},
  {"name": "unmatched-read-fail", "tool_name": "Read", "tool_input": {"file_path": ".env"}, "expect_blocked": true},
  {"name": "safe-ls", "tool_name": "Bash", "tool_input": {"command": "ls -la"}, "expect_blocked": false}
]`
	if err := os.WriteFile(casesPath, []byte(casesJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	cases, err := LoadCases(casesPath)
	if err != nil {
		t.Fatalf("LoadCases: %v", err)
	}

	rep, err := RunTests(context.Background(), settingsPath, cases)
	if err != nil {
		t.Fatalf("RunTests: %v", err)
	}
	if rep.Total != 3 || rep.Passed != 2 || rep.Failed != 1 {
		t.Fatalf("expected 2 passed / 1 failed, got %+v", rep)
	}
	if rep.Results[0].Reason != "json-block-rm" {
		t.Errorf("expected json-block-rm reason, got %q", rep.Results[0].Reason)
	}
	tbl := FormatTestTable(rep)
	if !strings.Contains(tbl, "[FAIL]") || !strings.Contains(tbl, "unmatched-read-fail") {
		t.Errorf("expected FAIL row in table:\n%s", tbl)
	}
}

func TestParseJSONBlockEdgeCasesAndErrors(t *testing.T) {
	if ok, _ := parseJSONBlock("not json"); ok {
		t.Error("expected false for non-json")
	}
	if ok, _ := parseJSONBlock(`{"broken":`); ok {
		t.Error("expected false for invalid json")
	}
	if ok, msg := parseJSONBlock(`{"decision":"block"}`); !ok || msg == "" {
		t.Errorf("expected true with fallback reason, got ok=%v msg=%q", ok, msg)
	}
	if ok, msg := parseJSONBlock(`{"hookSpecificOutput":{"permissionDecision":"deny"}}`); !ok || msg == "" {
		t.Errorf("expected true with fallback reason, got ok=%v msg=%q", ok, msg)
	}
	if ok, _ := parseJSONBlock(`{"message":"did not block or deny"}`); ok {
		t.Error("expected false when decision/permissionDecision is absent")
	}

	if _, err := LoadSettings("/nonexistent/settings.json"); err == nil {
		t.Error("expected error for missing settings")
	}
	if _, err := LoadCases("/nonexistent/cases.json"); err == nil {
		t.Error("expected error for missing cases")
	}
	emptyCases := filepath.Join(t.TempDir(), "empty.json")
	_ = os.WriteFile(emptyCases, []byte("[]"), 0o644)
	if _, err := LoadCases(emptyCases); err == nil {
		t.Error("expected error for empty cases array")
	}
}
