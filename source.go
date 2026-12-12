package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Node struct {
	Name    string
	Hops    []string
	Regions []string
	Problem string
}
type Snapshot struct {
	Nodes    []Node
	Current  map[string]string
	Mode     string
	Tun      bool
	At       string
	Revision string
}
type source struct {
	original *source
	Snapshot
	proxies map[string]map[string]any
	choices map[string]string
	rules   []string
	dns     map[string]any
}

var apps = []string{"Claude", "Codex CLI", "Codex 桌面", "AGY CLI", "AGY 桌面", "YouTube / X", "GitHub", "Gemini 网页", "百度 / QQ"}
var hosts = []string{"api.anthropic.com", "chatgpt.com", "chatgpt.com", "daily-cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "youtube.com", "github.com", "gemini.google.com", "baidu.com"}

func appIndex(app string) int {
	for i, n := range apps {
		if n == app {
			return i
		}
	}
	return -1
}

// Resolve the app, generated profile and socket from the same installation.
// Never pass a profile to an arbitrary binary discovered by filename alone.
var clientName = regexp.MustCompile("^[A-Za-z]+ Verge[.]app$")

func clientPaths(ctx context.Context) (core, profile, socket string, err error) {
	apps, _ := filepath.Glob("/Applications/* Verge.app")
	if len(apps) != 1 || !clientName.MatchString(filepath.Base(apps[0])) {
		return "", "", "", errors.New("请在应用程序目录安装一个受支持的代理客户端")
	}
	app := apps[0]
	core = filepath.Join(app, "Contents/MacOS/verge-mihomo")
	const requirement = `-R=anchor apple generic and certificate leaf[subject.OU] = "JPH3Z7PPBB"`
	if exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", requirement, core).Run() != nil {
		return "", "", "", errors.New("无法验证本机代理内核签名")
	}
	name := strings.ToLower(strings.ReplaceAll(strings.TrimSuffix(filepath.Base(app), ".app"), " ", "-"))
	id := name + "-rev"
	profile = filepath.Join("io.github."+id+"."+id, name+".yaml")
	socket = fmt.Sprintf("/var/run/%s-service/users/%d/verge-mihomo.sock", name, os.Getuid())
	return core, profile, socket, nil
}

func localGet(ctx context.Context, sock, path string, out any) error {
	client := http.Client{Timeout: 3 * time.Second, CheckRedirect: denyRedirect, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://localhost/"+path, nil)
	resp, e := client.Do(req)
	if e != nil {
		return errors.New("无法连接本机代理客户端，请检查内核是否运行")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 24<<20)).Decode(out) != nil {
		return errors.New("代理客户端接口不可用或需要认证")
	}
	return nil
}
func denyRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func loadSource(ctx context.Context) (*source, error) {
	home, e := os.UserConfigDir()
	if e != nil {
		return nil, e
	}
	_, profile, socket, e := clientPaths(ctx)
	if e != nil {
		return nil, e
	}
	raw, e := readRegularFile(filepath.Join(home, profile), 24<<20)
	if e != nil {
		return nil, errors.New("无法读取代理客户端生成配置")
	}
	var live struct {
		Proxies map[string]struct {
			Now  string
			Type string
		}
	}
	var cfg struct {
		Mode string
		Tun  struct{ Enable bool }
	}
	var active struct {
		Rules []struct{ Proxy, Type, Payload string }
	}
	for _, item := range []struct {
		p string
		v any
	}{{"proxies", &live}, {"configs", &cfg}, {"rules", &active}} {
		if err := localGet(ctx, socket, item.p, item.v); err != nil {
			return nil, err
		}
	}
	choices := map[string]string{}
	for name, p := range live.Proxies {
		choices[name] = p.Now
	}
	s, e := parseSource(raw, choices)
	if e != nil {
		return nil, e
	}
	s.Mode = cfg.Mode
	s.Tun = cfg.Tun.Enable
	if len(s.Nodes) == 0 {
		return nil, errors.New("当前配置没有可导入的代理节点")
	}
	if len(active.Rules) != len(s.rules) {
		return nil, errors.New("运行规则与生成配置数量不一致，请同步后再试")
	}
	for i, r := range active.Rules {
		if r.Proxy != "" && ruleTarget(s.rules[i]) != r.Proxy {
			return nil, fmt.Errorf("第 %d 条运行规则与配置不同，请刷新代理客户端", i+1)
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var networks []string
	for _, a := range addrs {
		networks = append(networks, a.String())
	}
	sort.Strings(networks)
	state, _ := json.Marshal([]any{choices, cfg, networks, active})
	s.Revision = fmt.Sprintf("%x", sha256.Sum256(append(raw, state...)))
	s.At = time.Now().Format("15:04:05")
	return s, nil
}

func parseSource(raw []byte, choices map[string]string) (*source, error) {
	var config struct {
		Proxies []map[string]any
		Rules   []string
		DNS     struct {
			Policy  map[string]any `yaml:"nameserver-policy"`
			Default any            `yaml:"nameserver"`
		}
	}
	if yaml.Unmarshal(raw, &config) != nil || len(config.Rules) == 0 {
		return nil, errors.New("无法安全解析本地配置")
	}
	s := &source{proxies: map[string]map[string]any{}, rules: config.Rules, choices: choices, dns: config.DNS.Policy}
	if s.dns == nil {
		s.dns = map[string]any{}
	}
	s.dns[""] = config.DNS.Default
	for _, p := range config.Proxies {
		name, _ := p["name"].(string)
		if name == "" || s.proxies[name] != nil {
			return nil, errors.New("节点缺少名称或重名")
		}
		s.proxies[name] = p
	}
	for name, now := range choices {
		if s.proxies[name] == nil && now == "" || name == "GLOBAL" {
			continue
		}
		s.Nodes = append(s.Nodes, s.resolve(name))
	}
	sort.Slice(s.Nodes, func(i, j int) bool { return s.Nodes[i].Name < s.Nodes[j].Name })
	s.Current = map[string]string{}
	for i, app := range apps {
		_, s.Current[app] = s.match(app, hosts[i])
	}
	return s, nil
}

func region(name string) string {
	n := strings.ToUpper(name)
	for _, v := range []struct {
		code string
		keys []string
	}{
		{"US", []string{"美国", "USVPS", "🇺🇸", "UNITED STATES"}}, {"KR", []string{"SEOUL", "首尔", "韩国", "🇰🇷"}}, {"SG", []string{"新加坡", "SINGAPORE", "🇸🇬"}}, {"DE", []string{"德国", "GERMANY", "🇩🇪"}}, {"TH", []string{"泰国", "THAILAND", "🇹🇭"}}, {"JP", []string{"日本", "东京", "JAPAN", "🇯🇵"}}, {"HK", []string{"香港", "HONG KONG", "🇭🇰"}}, {"TW", []string{"台湾", "🇹🇼"}}, {"GB", []string{"英国", "伦敦", "🇬🇧"}}, {"CA", []string{"加拿大", "🇨🇦"}}, {"FR", []string{"法国", "🇫🇷"}}, {"AU", []string{"澳大利亚", "澳洲", "🇦🇺"}}} {
		for _, k := range v.keys {
			if strings.Contains(n, k) {
				return v.code
			}
		}
	}
	return ""
}
func (s *source) resolve(name string) Node {
	node := Node{Name: name}
	seen := map[string]bool{}
	for name != "" {
		if seen[name] || len(seen) > 32 {
			node.Problem = "路径存在循环或层级过深"
			break
		}
		seen[name] = true
		if next := s.choices[name]; next != "" {
			name = next
			continue
		}
		p := s.proxies[name]
		if p == nil {
			node.Problem = "缺少节点信息或为直连策略"
			break
		}
		node.Hops = append([]string{name}, node.Hops...)
		node.Regions = append([]string{region(name)}, node.Regions...)
		name, _ = p["dialer-proxy"].(string)
	}
	return node
}

func splitTarget(rule string) (key, target, flags string) {
	parts := strings.Split(rule, ",")
	last := len(parts) - 1
	if last > 1 && strings.EqualFold(strings.TrimSpace(parts[last]), "no-resolve") {
		flags = "," + parts[last]
		last--
	}
	return strings.Join(parts[:last], ","), strings.TrimSpace(parts[last]), flags
}
func ruleTarget(rule string) string { _, target, _ := splitTarget(rule); return target }

func ruleFields(rule string) []string {
	f := strings.SplitN(rule, ",", 3)
	if len(f) >= 2 {
		f[0] = strings.TrimSpace(f[0])
		f[1] = strings.TrimSpace(f[1])
		if strings.HasPrefix(f[0], "DOMAIN") {
			f[1] = strings.ToLower(f[1])
		}
	}
	return f
}
func suffix(host, domain string) bool { return host == domain || strings.HasSuffix(host, "."+domain) }

// A process match alone cannot prove the domain clause of an AND rule.
func combinedDomain(app, rule string) (kind, name string) {
	body, ok := strings.CutPrefix(rule, "AND,((")
	if !ok {
		return "", ""
	}
	clauses, _, ok := strings.Cut(body, ")),")
	left, right, pair := strings.Cut(clauses, "),(")
	if !ok || !pair || strings.Contains(right, "),(") {
		return "", ""
	}
	if strings.HasPrefix(left, "DOMAIN") {
		left, right = right, left
	}
	processKind, process, _ := strings.Cut(left, ",")
	kind, name, _ = strings.Cut(right, ",")
	name = strings.ToLower(name)
	if (kind != "DOMAIN" && kind != "DOMAIN-SUFFIX") || !validDomain(name) {
		return "", ""
	}
	switch processKind {
	case "PROCESS-NAME":
	case "PROCESS-PATH", "PROCESS-PATH-REGEX":
		process = process[strings.LastIndex(process, "/")+1:]
		if processKind == "PROCESS-PATH-REGEX" {
			process = strings.TrimSuffix(process, "$")
		}
	default:
		return "", ""
	}
	switch app {
	case "Codex 桌面":
		if process == "SkyComputerUseService" && suffix(name, "openai.com") {
			return kind, name
		}
	case "Gemini 网页":
		if process == "Google Chrome" && kind == "DOMAIN" && (name == "gemini.google.com" || name == "gemini.gstatic.com") {
			return kind, name
		}
	}
	return "", ""
}

func (s *source) match(app, host string) (int, string) {
	for i, r := range s.rules {
		f := ruleFields(r)
		if len(f) >= 2 && strings.EqualFold(strings.TrimSpace(f[0]), "MATCH") {
			return i, ruleTarget(r)
		}
		if len(f) < 3 {
			continue
		}
		v := f[1]
		hit := false
		switch f[0] {
		case "DOMAIN":
			hit = host == v
		case "DOMAIN-SUFFIX":
			hit = suffix(host, v)
		case "DOMAIN-KEYWORD":
			hit = strings.Contains(host, v)
		case "PROCESS-NAME", "PROCESS-PATH-REGEX":
			hit = owns(app, r)
		case "AND":
			if key, _, _ := splitTarget(r); app == "Claude" && host != "" && browserSTUN[key] == host {
				return i, ruleTarget(r)
			}
			kind, name := combinedDomain(app, r)
			hit = kind == "DOMAIN" && host == name || kind == "DOMAIN-SUFFIX" && suffix(host, name)
		}
		if hit {
			return i, ruleTarget(r)
		}
	}
	return -1, ""
}

// Keep a candidate name separate from Mihomo's #proxy&option syntax.
type plannedDNS string

func dnsRank(key, host string) int {
	if key == host {
		return 1000
	}
	if base, ok := strings.CutPrefix(key, "+."); ok && suffix(host, base) {
		return 2 * len(base)
	}
	if base, ok := strings.CutPrefix(key, "*."); ok {
		_, rest, found := strings.Cut(host, ".")
		if found && rest == base {
			return 2*len(base) + 1
		}
	}
	return 0
}

func (s *source) dnsTarget(host string) string {
	best := 0
	value := s.dns[""]
	for group, v := range s.dns {
		for key := range strings.SplitSeq(group, ",") {
			rank := dnsRank(strings.ToLower(strings.TrimSpace(key)), host)
			if rank > best {
				best, value = rank, v
			} else if rank > 0 && rank == best {
				value = nil
			}
		}
	}
	return s.dnsValue(value)
}

func (s *source) dnsValue(value any) string {
	if target, ok := value.(plannedDNS); ok {
		return string(target)
	}
	var items []any
	switch v := value.(type) {
	case string:
		items = []any{v}
	case []any:
		items = v
	case []string:
		for _, item := range v {
			items = append(items, item)
		}
	default:
		return ""
	}
	var target string
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return ""
		}
		server, t, found := strings.Cut(strings.TrimSpace(text), "#")
		if server == "" || strings.ContainsAny(server, " \t\r\n") {
			return ""
		}
		if !found {
			t = "默认解析"
		}
		_, known := s.choices[t]
		if t == "" || strings.ContainsAny(t, "\t\r\n") || (!known && strings.ContainsAny(t, "&=")) || target != "" && target != t {
			return ""
		}
		target = t
	}
	return target
}
