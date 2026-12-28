package main

import (
	"bytes"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"io"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Condition struct {
	Field string
	Value string
}
type Plan struct {
	App        string
	Target     string
	Conditions []Condition
}
type Bundle struct {
	Version int
	Plans   []Plan
}
type Finding struct {
	Title, Want, Got, Reason string
	Pass                     bool
}
type Report struct {
	Measure Measure
	Items   []Finding
	Pass    bool
	Receipt string
	Changes []string
}

var countryCode = regexp.MustCompile("^[A-Z]{2}$")
var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func validDomain(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for part := range strings.SplitSeq(host, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

var claudeDomains = []string{"claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com", "clau.de"}

// IsGlobalUnicast also includes private, shared, documentation and reserved IPv4 blocks.
var specialIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicIPv4(value string) bool {
	a, err := netip.ParseAddr(value)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !slices.ContainsFunc(specialIPv4, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (c Condition) validate() error {
	switch c.Field {
	case "出口地区":
		if c.Value == "自动" || countryCode.MatchString(c.Value) {
			return nil
		}
	case "出口 IP":
		if publicIPv4(c.Value) {
			return nil
		}
		return errors.New("请输入公网 IPv4 地址，每段数字不能有前导零")
	case "Check 耗时":
		ms, err := strconv.Atoi(c.Value)
		if err == nil && ms > 0 && ms <= 999999 && strconv.Itoa(ms) == c.Value {
			return nil
		}
	case "本地分流匹配", "本地 DNS 策略":
		if validDomain(c.Value) {
			return nil
		}
	}
	return errors.New("检查条件格式无效")
}

func (p Plan) validate() error {
	if appIndex(p.App) < 0 || p.Target == "" || len(p.Target) > 300 || strings.ContainsAny(p.Target, "\t\r\n,") || strings.TrimSpace(p.Target) != p.Target || len(p.Conditions) == 0 || len(p.Conditions) > 32 {
		return errors.New("应用、候选线路或条件数量无效")
	}
	for j, c := range p.Conditions {
		if err := c.validate(); err != nil {
			return err
		}
		if slices.Contains(p.Conditions[:j], c) {
			return errors.New("条件重复或内容无效")
		}
	}
	return nil
}
func decodeBundle(raw []byte) (Bundle, error) {
	var b Bundle
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if len(raw) > 65536 || dec.Decode(&b) != nil || dec.Decode(new(any)) != io.EOF || b.Version != 1 || len(b.Plans) == 0 || len(b.Plans) > len(apps) {
		return Bundle{}, errors.New("需要版本 1 的单份 RouteCheck YAML，最大 64 KiB")
	}
	seen := map[string]bool{}
	for _, p := range b.Plans {
		if err := p.validate(); err != nil {
			return Bundle{}, err
		}
		if seen[p.App] {
			return Bundle{}, errors.New("同一应用出现多次")
		}
		seen[p.App] = true
	}
	return b, nil
}

// Keep these exact: other applications and non-UDP traffic share the same DNS names.
var stunHosts = []string{"stun.l.google.com", "stun1.l.google.com", "stun2.l.google.com", "stun3.l.google.com", "stun4.l.google.com", "stun.cloudflare.com"}
var stunClients = []string{"PROCESS-PATH-REGEX,^/Applications/Google Chrome[.]app/Contents/", "PROCESS-NAME,com.apple.WebKit.Networking"}

func stunKey(client, host string) string {
	return "AND,((" + client + "),(NETWORK,udp),(DOMAIN," + host + "))"
}

var browserSTUN = func() map[string]string {
	keys := make(map[string]string)
	for _, client := range stunClients {
		for _, host := range stunHosts {
			keys[stunKey(client, host)] = host
		}
	}
	return keys
}()

// Restrict rewrites to the selected application's known matchers, retaining rule order.
func owns(app, r string) bool {
	f := ruleFields(r)
	if len(f) != 3 {
		return false
	}
	kind, v := f[0], f[1]
	if kind == "AND" {
		if key, _, _ := splitTarget(r); app == "Claude" && browserSTUN[key] != "" {
			return true
		}
		_, name := combinedDomain(app, r)
		return name != ""
	}
	switch app {
	case "Codex CLI":
		return kind == "PROCESS-NAME" && v == "codex"
	case "AGY CLI":
		return kind == "PROCESS-NAME" && v == "agy" || kind == "PROCESS-PATH-REGEX" && strings.Contains(v, "/)agy[.]")
	case "Codex 桌面":
		return kind == "PROCESS-PATH-REGEX" && (strings.Contains(v, "/Codex[.]app/Contents/") || strings.Contains(v, "/Codex Framework[.]framework/"))
	case "AGY 桌面":
		return kind == "PROCESS-PATH-REGEX" && strings.Contains(v, "/Antigravity[.]app/Contents/")
	case "Claude":
		if kind == "IP-ASN" && v == "399358" || kind == "DOMAIN-KEYWORD" && (v == "claude" || v == "anthropic") {
			return true
		}
	}
	if kind != "DOMAIN-SUFFIX" && kind != "DOMAIN" {
		return false
	}
	domains := map[string][]string{
		"Claude":      claudeDomains,
		"YouTube / X": {"youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com", "youtube.googleapis.com", "youtubekids.com", "x.com", "twitter.com", "twimg.com", "t.co"},
		"GitHub":      {"github.com", "githubusercontent.com", "githubassets.com"},
		"百度 / QQ":     {"baidu.com", "qq.com"}}
	for _, d := range domains[app] {
		if suffix(v, d) {
			return true
		}
	}
	return false
}

// Shared API rules can confirm an existing path but must never be rewritten
// when editing only one client. The draft also requires an app-specific rule.
func verifiesRoute(app, host, rule string) bool {
	if owns(app, rule) {
		return true
	}
	if app != "AGY 桌面" && app != "AGY CLI" {
		return false
	}
	f := ruleFields(rule)
	return len(f) == 3 && f[0] == "DOMAIN" && f[1] == host && (host == "daily-cloudcode-pa.googleapis.com" || host == "cloudcode-pa.googleapis.com")
}

func (s *source) draft(p Plan) (*source, []string, error) {
	if e := p.validate(); e != nil {
		return nil, nil, e
	}
	if s.Mode != "rule" {
		return nil, nil, errors.New("仅支持规则模式")
	}
	if _, ok := s.choices[p.Target]; !ok {
		return nil, nil, errors.New("节点缺失，请重新绑定")
	}
	node := s.resolve(p.Target)
	if node.Problem != "" {
		return nil, nil, errors.New(node.Problem)
	}
	d := *s
	if d.original == nil {
		d.original = s
	}
	d.rules = slices.Clone(s.rules)
	d.dns = maps.Clone(s.dns)
	var changes []string
	seen := map[string]bool{}
	matched := false
	for i, r := range s.rules {
		if !owns(p.App, r) {
			continue
		}
		key, old, tail := splitTarget(r)
		if seen[key] {
			continue
		}
		seen[key] = true
		matched = true
		if old == p.Target {
			continue
		}
		d.rules[i] = key + "," + p.Target + tail
		changes = append(changes, fmt.Sprintf("#%d %s　%s → %s", i+1, key, old, p.Target))
	}
	if p.App == "Claude" {
		// Cover both browsers before any generic domain fallback can shadow one of them.
		var missing []string
		for _, key := range slices.Sorted(maps.Keys(browserSTUN)) {
			if !seen[key] {
				missing = append(missing, key+","+p.Target)
				changes = append(changes, "新增 "+key+" → "+p.Target)
			}
		}
		if len(missing) > 0 {
			at := len(d.rules)
			for _, host := range stunHosts {
				if i, _ := d.match("Claude", host); i >= 0 && i < at {
					at = i
				}
			}
			d.rules = slices.Insert(d.rules, at, missing...)
		}
		// Split mixed keys so unrelated domains keep their original policy.
		d.dns = make(map[string]any, len(s.dns))
		for _, group := range slices.Sorted(maps.Keys(s.dns)) {
			for key := range strings.SplitSeq(group, ",") {
				key = strings.ToLower(strings.TrimSpace(key))
				if key == "" && group != "" {
					continue
				}
				if _, exists := d.dns[key]; exists {
					return nil, nil, errors.New("DNS 策略键重复，无法安全预览")
				}
				d.dns[key] = s.dns[group]
			}
		}
		for _, h := range claudeDomains {
			k := "+." + h
			if _, ok := d.dns[k]; !ok {
				d.dns[k] = nil
			}
		}
		for _, key := range slices.Sorted(maps.Keys(d.dns)) {
			host := strings.TrimPrefix(strings.TrimPrefix(key, "+."), "*.")
			if !validDomain(host) || !owns("Claude", "DOMAIN,"+host+",target") {
				continue
			}
			if s.dnsValue(d.dns[key]) != p.Target {
				changes = append(changes, "DNS "+key+" → "+p.Target)
			}
			d.dns[key] = plannedDNS(p.Target)
		}
	}
	i, t := d.match(p.App, hosts[appIndex(p.App)])
	if !matched || i < 0 || t != p.Target || !verifiesRoute(p.App, hosts[appIndex(p.App)], d.rules[i]) {
		return nil, nil, errors.New("缺少对应规则或优先级冲突，不能安全覆盖")
	}
	return &d, changes, nil
}
func evaluate(d *source, p Plan, m Measure) Report {
	node := d.resolve(p.Target)
	cc := node.Regions[len(node.Regions)-1]
	pass := m.Failure == "" && m.IP != "" && m.Country != "" && !m.Timeout
	reason := m.Failure
	if cc != "" && m.Country != cc && pass {
		reason = "出口与目标地区不一致"
		pass = false
	}
	if pass && cc == "" && !slices.ContainsFunc(p.Conditions, func(c Condition) bool {
		return c.Field == "出口 IP" || c.Field == "出口地区" && c.Value != "自动"
	}) {
		reason = "地区未知，请指定预期地区或 IP"
		pass = false
	}
	if reason == "" && !pass {
		reason = "隔离 Check 失败或超时"
	}
	if reason == "" {
		reason = "隔离 Check 成功，中转按配置解析"
	}
	r := Report{Measure: m, Pass: pass, Items: []Finding{{"基础检查", strings.Join(node.Hops, " → "), m.Country + " " + m.IP, reason, pass}}}
	for _, c := range p.Conditions {
		f := Finding{Title: c.Field, Want: c.Value}
		switch c.Field {
		case "出口地区":
			if c.Value == "自动" {
				f.Want = cc
			}
			f.Got = m.Country
			f.Pass = f.Want != "" && m.Country == f.Want
		case "出口 IP":
			f.Got = m.IP
			f.Pass = f.Got == f.Want
		case "Check 耗时":
			ms, _ := strconv.Atoi(c.Value)
			f.Want = "≤ " + c.Value + " ms"
			f.Got = fmt.Sprintf("%d ms", m.Total)
			f.Pass = !m.Timeout && m.Total > 0 && m.Total <= int64(ms)
		case "本地分流匹配":
			i, t := d.match(p.App, c.Value)
			f.Pass = i >= 0 && t == p.Target && verifiesRoute(p.App, c.Value, d.rules[i])
			if i >= 0 {
				f.Got = fmt.Sprintf("#%d %s", i+1, d.rules[i])
			} else {
				f.Got = "无法确认"
			}
		case "本地 DNS 策略":
			f.Got = d.dnsTarget(c.Value)
			expected := d.original.dnsTarget(c.Value)
			if p.App == "Claude" {
				expected = p.Target
				if !owns(p.App, "DOMAIN,"+c.Value+",target") {
					f.Reason = "该域名不属于 Claude 的 DNS 规则"
				}
			}
			f.Pass = f.Reason == "" && f.Got != "" && f.Got == expected
			if expected == "" || f.Got == "" {
				f.Reason = "DNS 配置缺失、无法解析或包含多个目标"
			}
			if expected == "" {
				expected = "无法确认"
			}
			if f.Got == "" {
				f.Got = "无法确认"
			}
			f.Want += " → " + expected
		}
		if m.Failure != "" && !strings.HasPrefix(c.Field, "本地") {
			f.Pass = false
			f.Got = "未完成"
			f.Reason = m.Failure
		}
		if f.Reason == "" {
			if f.Pass {
				f.Reason = "符合条件"
			} else {
				f.Reason = "条件未满足或无法确认"
			}
		}
		r.Items = append(r.Items, f)
		r.Pass = r.Pass && f.Pass
	}
	return r
}
