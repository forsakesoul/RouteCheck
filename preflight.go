package main

import (
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

//go:embed preflight.py
var preflightTemplate string

type submission struct {
	Version int
	At, Ms  int64
	Status  string
	Steps   map[string][2]string
}

type guardView struct {
	History                       []submission
	Connections                   []string
	HistoryIssue, ConnectionIssue string
}

var submissionName = regexp.MustCompile(`^[0-9]{19}-[0-9]+\.json$`)

func (v *guardView) readHistory(dir string) {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		v.HistoryIssue = "记录目录不可用或权限过宽"
		return
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		v.HistoryIssue = "无法读取本机记录"
		return
	}
	for i := len(files) - 1; i >= 0 && len(v.History) < 50; i-- {
		name := files[i].Name()
		if !submissionName.MatchString(name) {
			continue
		}
		raw, err := readRegularFile(filepath.Join(dir, name), 4096)
		var r submission
		if err != nil || json.Unmarshal(raw, &r) != nil || !r.valid() {
			v.HistoryIssue = "已跳过损坏或不兼容的记录"
			continue
		}
		if r.Status == "running" && time.Since(time.UnixMilli(r.At)) > 18*time.Second {
			r.Status = "unknown"
		}
		v.History = append(v.History, r)
	}
}

func (r submission) valid() bool {
	if r.Version != 1 || r.At <= 0 || r.Ms < 0 || len(r.Steps) == 0 || !slices.Contains([]string{"passed", "blocked", "running"}, r.Status) {
		return false
	}
	stages := []string{"local", "system", "zone", "git", "npm", "routes", "-4", "-6", "guard", "recheck", "decision"}
	blocked := false
	for stage, pair := range r.Steps {
		if !slices.Contains(stages, stage) || !slices.Contains([]string{"passed", "blocked", "running"}, pair[0]) ||
			!slices.Contains([]string{"", "mismatch", "command", "controller", "tun", "node", "asn", "domain", "setup", "error"}, pair[1]) {
			return false
		}
		blocked = blocked || pair[0] == "blocked"
		if r.Status == "passed" && pair[0] != "passed" {
			return false
		}
	}
	return blocked == (r.Status == "blocked") && (r.Status != "passed" || len(r.Steps) == len(stages))
}

type guardConnections struct {
	Connections []struct {
		Metadata struct{ Host, InboundName, SpecialProxy string }
		Chains   []string
	}
}

func (data guardConnections) lines() []string {
	var lines []string
	for _, c := range data.Connections {
		m := c.Metadata
		host := strings.TrimSuffix(strings.ToLower(m.Host), ".")
		label := ""
		if host == "ip-check-origin.leeguoo.com" {
			label = "出口探测"
		}
		for _, base := range []string{"anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "clau.de"} {
			if host == base || strings.HasSuffix(host, "."+base) {
				label = "Claude 域名"
				break
			}
		}
		if label == "" {
			continue
		}
		if m.InboundName == "claude-code-guard" {
			label += " · 专用入口"
			if m.SpecialProxy != "" && !slices.Contains(c.Chains, m.SpecialProxy) {
				label += "（链路未确认）"
			}
		} else {
			label += " · 其他入口"
		}
		chain := slices.Clone(c.Chains)
		slices.Reverse(chain)
		if len(chain) == 0 {
			chain = []string{"未知线路"}
		}
		lines = append(lines, label+" · "+host+" → "+strings.Join(chain, " → "))
		if len(lines) == 20 {
			break
		}
	}
	return lines
}

func (v *Service) PreflightTemplate() string { return preflightTemplate }

func (v *Service) Preflight() (guardView, error) {
	v.mu.Lock()
	s, ctx := v.source, v.ctx
	v.mu.Unlock()
	if s == nil {
		return guardView{}, stale
	}
	var view guardView
	view.readHistory(filepath.Join(v.dir, "preflight"))
	var data guardConnections
	_, _, socket, err := clientPaths(ctx)
	if err != nil || localGet(ctx, socket, "connections", &data) != nil {
		view.ConnectionIssue = "无法读取当前连接，稍后自动重试"
	} else {
		view.Connections = data.lines()
	}
	if ctx.Err() != nil {
		return guardView{}, stale
	}
	return view, nil
}
