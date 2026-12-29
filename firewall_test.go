package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirewallBoundary(t *testing.T) {
	for _, d := range []string{"", "en0", "utun", "utun1\nexit", "utun3;echo", "utun0 x"} {
		if _, err := firewallCommand("enable", d); err == nil {
			t.Fatal(d)
		}
	}
	if _, err := firewallCommand("status;echo", "utun1"); err == nil {
		t.Fatal("invalid action")
	}
	if _, err := new(Service).Firewall("enable"); err != stale {
		t.Fatal("requires an authorized source")
	}
	for _, op := range []string{"status", "disable"} {
		script, err := firewallCommand(op, "untrusted")
		if err != nil || strings.Contains(script, "untrusted") {
			t.Fatal("unexpected device")
		}
	}
}

// The real parser runs only with -n. All lifecycle calls use a stub, never sudo.
func TestFirewallLifecycle(t *testing.T) {
	dir := t.TempDir()
	script, err := firewallCommand("enable", "utun1024")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "pf=/sbin/pfctl") || !strings.Contains(script, "state=/var/run/routecheck-claude-pf") {
		t.Fatal("fixture out of sync")
	}
	stub := `
id() { echo 0; }
stat() { echo 0:700; }
ifconfig() { test ! -e offline; }
route() { echo 'interface: utun1024'; }
mockpf() {
 case "$*" in
  "-sr") echo 'anchor "com.apple/*" all';;
  "-s info") echo 'Status: Enabled';;
  "-a com.apple/000.RouteCheck -sr") cat active;;
  "-n -a com.apple/000.RouteCheck -f -") cat >/dev/null;;
  "-a com.apple/000.RouteCheck -f -") test ! -e fail || return 1; cat >active;;
  "-a com.apple/000.RouteCheck -F rules") : >active;;
  "-E") echo 'Token : 987' >&2; echo enabled >>refs;;
  "-X 987") echo released >>refs;;
  *) exit 99;;
 esac
}
`
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	run := func(action, want string) {
		t.Helper()
		s, err := firewallCommand(action, "utun1024")
		if err != nil {
			t.Fatal(err)
		}
		s = strings.Replace(s, "pf=/sbin/pfctl", "pf=mockpf", 1)
		s = strings.Replace(s, "state=/var/run/routecheck-claude-pf", "state=state", 1)
		cmd := exec.Command("/bin/sh", "-c", stub+s)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), want) {
			t.Fatalf("%s %v %s", action, err, out)
		}
	}
	write("active", "")
	run("enable", "已核实两条")
	rules := read("active")
	if rules != "block drop out quick on ! utun1024 inet from any to 160.79.104.0/23\nblock drop out quick on ! utun1024 inet6 from any to 2607:6bc0::/32\n" {
		t.Fatal(rules)
	}
	cmd := exec.Command("/sbin/pfctl", "-n", "-v", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	out, err := cmd.Output()
	if err != nil || string(out) != rules {
		t.Fatalf("PF parse: %v %q", err, out)
	}
	run("enable", "已存在防护")
	write("offline", "")
	run("status", "原 TUN 已离线")
	write("active", "foreign\n")
	run("disable", "拒绝删除")
	if read("active") != "foreign\n" {
		t.Fatal("overwrote external change")
	}
	write("active", rules)
	run("disable", "已移除")
	run("disable", "没有可撤销")
	if err := os.Remove(filepath.Join(dir, "offline")); err != nil {
		t.Fatal(err)
	}
	write("fail", "")
	run("enable", "规则加载失败")
	if read("active") != "" || read("refs") != "enabled\nreleased\nenabled\nreleased\n" {
		t.Fatal("PF reference imbalance")
	}
}
