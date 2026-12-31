package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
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
	Version       int
	At, Ms, AgeMs int64
	Probe         string
	Status        string
	Cause, Note   string `json:",omitempty"`
	Overlap       bool   `json:",omitempty"`
	Steps         map[string][2]string
	Timings       map[string]int64
}

type guardView struct {
	History                       []submission
	Summary                       preflightSummary
	Connections                   []string
	HistoryIssue, ConnectionIssue string
	HookStatus, HookDetail        string
}

type preflightSummary struct {
	FirstHour, Total, Blocked, Warnings, Live, Cache, Shared, TotalMs int64
}

func (v *guardView) readSummary(dir string) {
	raw, err := readRegularFile(filepath.Join(dir, ".hours-v1"), 8192)
	if os.IsNotExist(err) {
		return
	}
	var rows map[int64][]int64
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) > 24 {
		v.HistoryIssue = "小时统计不可用"
		return
	}
	now := time.Now().Unix() / 3600
	var s preflightSummary
	for hour, row := range rows {
		if hour > now || hour <= now-24 {
			continue
		}
		if len(row) != 7 || slices.Min(row) < 0 || slices.Max(row) > 1e12 || row[1]+row[2] > row[0] || row[3]+row[4]+row[5] > row[0] {
			v.HistoryIssue = "小时统计格式异常"
			return
		}
		if s.FirstHour == 0 || hour < s.FirstHour {
			s.FirstHour = hour
		}
		s.Total += row[0]
		s.Blocked += row[1]
		s.Warnings += row[2]
		s.Live += row[3]
		s.Cache += row[4]
		s.Shared += row[5]
		s.TotalMs += row[6]
	}
	v.Summary = s
}

// Fixed vocabularies written by preflight.py. Older records omit them.
var (
	preflightCauses = []string{"dns", "connect", "tls", "cert", "http", "timeout", "curl", "format", "ip", "region", "warp",
		"no_route_unverified", "identity_changed", "expired", "budget", "lock_timeout", "round_failed",
		"interrupted", "cache_corrupt", "cache_io", "cache_unsafe", "error"}
	preflightNotes = []string{"near_expiry", "expired_retry", "no_identity", "cache_unavailable"}
)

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
	v.readSummary(dir)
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
	if !slices.Contains([]string{"", "live", "cache", "shared"}, r.Probe) || r.AgeMs < 0 || r.AgeMs >= 30000 {
		return false
	}
	if (r.Cause != "" && !slices.Contains(preflightCauses, r.Cause)) || (r.Note != "" && !slices.Contains(preflightNotes, r.Note)) {
		return false
	}
	if r.Version != 1 || r.At <= 0 || r.Ms < 0 || len(r.Steps) == 0 || !slices.Contains([]string{"passed", "blocked", "running"}, r.Status) {
		return false
	}
	stages := []string{"local", "system", "zone", "git", "npm", "routes", "-4", "-6", "guard", "recheck", "decision"}
	for k, ms := range r.Timings {
		if (k != "wait" && !slices.Contains(stages, k)) || ms < 0 || ms > r.Ms {
			return false
		}
	}
	blocked := false
	for stage, pair := range r.Steps {
		if stage == "-6" && pair == [2]string{"warning", "no_route"} && r.Probe == "live" {
			continue
		}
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

func checkClaudeHook(homeDir string) (string, string) {
	if strings.TrimSpace(homeDir) == "" {
		return "unreadable", "本机配置文件不可读或格式异常"
	}
	claudeDir := filepath.Join(homeDir, ".claude")
	dirfd, err := unix.Open(claudeDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "missing", "未检测到提交预检 Hook 配置"
		}
		return "unreadable", "本机配置文件不可读或格式异常"
	}
	defer unix.Close(dirfd)

	fd, err := unix.Openat(dirfd, "settings.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "missing", "未检测到提交预检 Hook 配置"
		}
		return "unreadable", "本机配置文件不可读或格式异常"
	}
	f := os.NewFile(uintptr(fd), "settings.json")
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || (st.Mode&unix.S_IFMT) != unix.S_IFREG || st.Size > 256<<10 {
		return "unreadable", "本机配置文件不可读或格式异常"
	}
	raw, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err != nil || len(raw) > 256<<10 {
		return "unreadable", "本机配置文件不可读或格式异常"
	}

	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return "unreadable", "本机配置文件不可读或格式异常"
	}
	if rawDisable, ok := top["disableAllHooks"]; ok {
		var disabled bool
		if json.Unmarshal(rawDisable, &disabled) != nil {
			return "unreadable", "本机配置文件不可读或格式异常"
		}
		if disabled {
			return "missing", "Hook 已被全局禁用，未启用提交预检"
		}
	}
	rawHooks, ok := top["hooks"]
	if !ok {
		return "missing", "未检测到提交预检 Hook 配置"
	}
	var hooksMap map[string]json.RawMessage
	if json.Unmarshal(rawHooks, &hooksMap) != nil || hooksMap == nil {
		return "unreadable", "本机配置文件不可读或格式异常"
	}
	rawUPS, ok := hooksMap["UserPromptSubmit"]
	if !ok {
		return "missing", "未检测到提交预检 Hook 配置"
	}
	var rawGroups []json.RawMessage
	if json.Unmarshal(rawUPS, &rawGroups) != nil || rawGroups == nil {
		return "unreadable", "本机配置文件不可读或格式异常"
	}
	type hookEntry struct {
		Type     string `json:"type"`
		Command  string `json:"command"`
		Async    bool   `json:"async"`
		Enabled  *bool  `json:"enabled"`
		Disabled bool   `json:"disabled"`
		Timeout  int    `json:"timeout"`
	}
	var groups []struct {
		Hooks []hookEntry `json:"hooks"`
	}
	if json.Unmarshal(rawUPS, &groups) != nil {
		return "unreadable", "本机配置文件不可读或格式异常"
	}
	for _, group := range groups {
		for _, h := range group.Hooks {
			if h.Async || h.Disabled || (h.Enabled != nil && !*h.Enabled) || h.Type != "command" {
				continue
			}
			if isPreflightHookCommand(h.Command) {
				if h.Timeout > 0 && h.Timeout != 18 {
					return "installed", "已检测到提交预检 Hook 配置（建议超时设为 18 秒；仅检测配置存在，不保证实际触发）"
				}
				return "installed", "已检测到提交预检 Hook 配置（仅检测配置存在，不保证实际触发）"
			}
		}
	}
	return "missing", "未检测到提交预检 Hook 配置"
}

func isPreflightHookCommand(cmd string) bool {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return false
	}
	if idx := strings.Index(s, "||"); idx >= 0 {
		tail := strings.Fields(strings.TrimSpace(s[idx+2:]))
		if strings.TrimSpace(s[idx+2:]) != `{ echo "Claude 网络预检失败或不可用，本次提交已取消。" >&2; exit 2; }` &&
			(len(tail) != 2 || tail[0] != "exit" || tail[1] != "2") {
			return false
		}
		s = strings.TrimSpace(s[:idx])
	}
	if strings.ContainsAny(s, ";|\n\r&`") {
		return false
	}
	args, ok := splitShellWords(s)
	if !ok || len(args) == 0 {
		return false
	}
	i := 0
	if filepath.Base(args[0]) == "env" {
		i++
		if i >= len(args) {
			return false
		}
	}
	exe := filepath.Base(args[i])
	if exe == "python3" || exe == "python" {
		i++
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			switch args[i] {
			case "-I", "-u", "-B", "-E", "-s", "-S":
				i++
			default:
				return false
			}
		}
		if i >= len(args) {
			return false
		}
		base := filepath.Base(args[i])
		return base == "preflight.py" || base == "network-check.py"
	}
	base := filepath.Base(args[i])
	return base == "preflight.py" || base == "network-check.py"
}

func splitShellWords(s string) ([]string, bool) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case ' ', '\t':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		case '"', '\'':
			quote = c
			inToken = true
		case '\\':
			if i+1 >= len(s) {
				return nil, false
			}
			i++
			cur.WriteByte(s[i])
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, true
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
	home, _ := os.UserHomeDir()
	view.HookStatus, view.HookDetail = checkClaudeHook(home)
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
