package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreflightPrivacyAndDecisions(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "check.py")
	if err := os.WriteFile(script, []byte(preflightTemplate), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"pass", "block", "unwritable", "setup"} {
		log := filepath.Join(dir, mode)
		cmd := exec.Command("/usr/bin/python3", "-I", "-c", `
import runpy,sys
m=runpy.run_path(sys.argv[1])["main"].__globals__
m["LOG"]=m["Path"](sys.argv[2])
if sys.argv[3]=="unwritable":
    m["LOG"].touch()
if sys.argv[3]!="setup":
    m["TARGET"]="test"
    m["ZONE"]="test"
    m["ADDRESS"]="test"
    for key in ["local","system","zone","git","npm","routes"]:
        exec("def "+key+"(): pass",m)
    def trace(family):
        if family=="guard" and sys.argv[3] in ("block","unwritable"):
            m["block"]("sensitive-value")
    m["trace"]=trace
m["main"]()
`, script, log, mode)
		cmd.Stdin = strings.NewReader("sensitive-prompt")
		err := cmd.Run()
		if (mode == "pass" && err != nil) || (mode != "pass" && cmd.ProcessState.ExitCode() != 2) {
			t.Fatalf("%s: %v", mode, err)
		}
		if mode == "unwritable" {
			continue
		}
		var view guardView
		view.readHistory(log)
		if len(view.History) != 1 || (view.History[0].Status == "passed") != (mode == "pass") {
			t.Fatal(mode, view)
		}
		files, _ := os.ReadDir(log)
		raw, _ := os.ReadFile(filepath.Join(log, files[0].Name()))
		if strings.Contains(string(raw), "sensitive") {
			t.Fatal("unexpected log content")
		}
	}
}

func TestPreflightConnections(t *testing.T) {
	var data guardConnections
	err := json.Unmarshal([]byte(`{"connections":[{"metadata":{"host":"api.anthropic.com","inboundName":"claude-code-guard","specialProxy":"exit"},"chains":["exit","relay"]},{"metadata":{"host":"ip-check-origin.leeguoo.com"}},{"metadata":{"host":"notanthropic.com"}}]}`), &data)
	lines := data.lines()
	if err != nil || len(lines) != 2 || !strings.Contains(lines[0], "专用入口") || !strings.Contains(lines[0], "relay → exit") || !strings.Contains(lines[1], "出口探测") {
		t.Fatal(err, lines)
	}
	if _, err := new(Service).Preflight(); err != stale {
		t.Fatal("missing authorization check")
	}
}
