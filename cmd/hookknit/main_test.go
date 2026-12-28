package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIVersionHelpDemo(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "hookknit v") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "hookknit lint") {
		t.Fatalf("help failed: code=%d out=%q", code, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"demo"}, &out, &errBuf); code != 0 {
		t.Fatalf("demo failed: code=%d err=%q", code, errBuf.String())
	}
	demoOut := out.String()
	for _, want := range []string{"HK001", "HK006", "100/100 (Grade A)", "4/4 passed"} {
		if !strings.Contains(demoOut, want) {
			t.Errorf("demo output missing %q:\n%s", want, demoOut)
		}
	}
}

func TestCLIInitLintAndTestFlow(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	if code := run([]string{"init", dir}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: code=%d err=%q", code, errBuf.String())
	}
	settingsPath := filepath.Join(dir, ".claude", "settings.json")

	// Positional arg BEFORE flags must work via splitFlagsAndPositional
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"lint", settingsPath, "--format", "json", "--fail-on", "low"}, &out, &errBuf); code != 0 {
		t.Fatalf("lint json failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"score": 100`) {
		t.Errorf("expected score 100 json, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"test", settingsPath, "--format", "table"}, &out, &errBuf); code != 0 {
		t.Fatalf("test table failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "4/4 passed") {
		t.Errorf("expected 4/4 passed, got:\n%s", out.String())
	}

	// Custom JSON suite
	casesFile := filepath.Join(dir, "suite.json")
	_ = os.WriteFile(casesFile, []byte(`[{"name":"allow-git","tool_name":"Bash","tool_input":{"command":"git status"},"expect_blocked":false}]`), 0o644)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"test", settingsPath, "--cases", casesFile, "--format", "json"}, &out, &errBuf); code != 0 {
		t.Fatalf("test custom cases failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"passed": 1`) {
		t.Errorf("expected passed 1, got:\n%s", out.String())
	}
}

func TestCLILintFailOnAndErrors(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "settings.json")
	_ = os.WriteFile(badPath, []byte(`{"permissions":{"allow":["Bash(*)"]},"hooks":{}}`), 0o644)

	var out, errBuf bytes.Buffer
	if code := run([]string{"lint", badPath, "--fail-on", "high"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on HIGH finding, got %d", code)
	}
	out.Reset()
	if code := run([]string{"lint", badPath, "--fail-on", "none"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 with --fail-on none, got %d", code)
	}
	if code := run([]string{"test", badPath}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 when security suite fails on unguarded settings, got %d", code)
	}
	if code := run([]string{"unknown-cmd"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for unknown command, got %d", code)
	}
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for no args, got %d", code)
	}
}
