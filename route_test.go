package main

import (
	"context"
	"fmt"
	"gopkg.in/yaml.v3"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const sample = `
proxies:
 - {name: 示例-首尔, type: trojan, server: 127.0.0.1, port: 1, password: fake}
 - {name: 示例-美国出口, type: trojan, server: 127.0.0.1, port: 1, password: fake, dialer-proxy: 示例-首尔}
 - {name: unrelated, type: ss, password: never-export}
proxy-providers: {remote: {url: "https://invalid.invalid/"}}
rules:
 - DOMAIN-SUFFIX,youtube.com,示例-首尔
 - PROCESS-NAME,codex,示例-美国出口
 - PROCESS-PATH-REGEX,^/Applications/Codex[.]app/Contents/,示例-美国出口
 - DOMAIN-SUFFIX,github.com,group
 - DOMAIN-KEYWORD,anthropic,示例-美国出口
 - MATCH,DIRECT
dns:
 nameserver: ["https://1.1.1.1/dns-query#group"]
`

func fixture(t *testing.T) *source {
	t.Helper()
	s, e := parseSource([]byte(sample), map[string]string{"示例-首尔": "", "示例-美国出口": "", "group": "示例-首尔"})
	if e != nil {
		t.Fatal(e)
	}
	s.Mode = "rule"
	return s
}
func TestDraftAndGate(t *testing.T) {
	s := fixture(t)
	for _, tc := range []struct{ app, host, want string }{{"Codex CLI", "github.com", "示例-美国出口"}, {"GitHub", "github.com", "group"}, {"Codex CLI", "youtube.com", "示例-首尔"}} {
		if _, got := s.match(tc.app, tc.host); got != tc.want {
			t.Fatal(tc, got)
		}
	}
	p := Plan{"Codex CLI", "示例-首尔", []Condition{{"出口地区", "自动"}, {"Check 耗时", "500"}, {"本地分流匹配", "chatgpt.com"}}}
	d, diff, e := s.draft(p)
	if e != nil || len(diff) != 1 {
		t.Fatal(diff, e)
	}
	if d.rules[2] != s.rules[2] || d.rules[1] == s.rules[1] {
		t.Fatal("scope")
	}
	m := Measure{Country: "KR", IP: "203.0.113.5", Total: 160}
	if !evaluate(d, p, m).Pass {
		t.Fatal("valid check blocked")
	}
	m.Country = "US"
	if evaluate(d, p, m).Pass {
		t.Fatal("wrong exit")
	}
	m.Country = "KR"
	m.Timeout = true
	if evaluate(d, p, m).Pass {
		t.Fatal("timeout")
	}
	p.Conditions = nil
	if _, _, e := s.draft(p); e == nil {
		t.Fatal("empty")
	}
	if _, _, e := s.draft(Plan{"Claude", "示例-首尔", []Condition{{"本地 DNS 策略", "anthropic.com"}}}); e != nil {
		t.Fatal(e)
	}
}
func TestMatchStopsAtFallback(t *testing.T) {
	s := fixture(t)
	s.rules = append([]string{"MATCH,DIRECT"}, s.rules...)
	if i, target := s.match("Claude", "api.anthropic.com"); i != 0 || target != "DIRECT" {
		t.Fatal(i, target)
	}
	p := Plan{"Claude", "示例-首尔", []Condition{{"出口地区", "自动"}}}
	if _, _, err := s.draft(p); err == nil {
		t.Fatal("accepted a rule after MATCH")
	}
}

func TestIsolation(t *testing.T) {
	s := fixture(t)
	node := s.resolve("示例-美国出口")
	if fmt.Sprint(node.Regions) != "[KR US]" {
		t.Fatal(node)
	}
	cfg, e := s.isolated(node, 3333, "test", "en7")
	if e != nil {
		t.Fatal(e)
	}
	for _, forbidden := range []string{"invalid.invalid", "never-export", "github.com", "anthropic", "chatgpt", "proxy-providers"} {
		if strings.Contains(string(cfg), forbidden) {
			t.Fatal(forbidden)
		}
	}
	var c struct {
		Rules   []string
		Proxies []map[string]any
		Tun     struct{ Enable bool }
	}
	if yaml.Unmarshal(cfg, &c) != nil || c.Tun.Enable || len(c.Rules) != 3 || c.Rules[2] != "MATCH,REJECT" || len(c.Proxies) != 2 || c.Proxies[1]["dialer-proxy"] != "hop0" {
		t.Fatal("isolation")
	}
	if c.Proxies[0]["interface-name"] != "en7" || c.Proxies[1]["interface-name"] != nil || s.proxies[node.Hops[0]]["interface-name"] != nil {
		t.Fatal("interface must be scoped to the isolated first hop")
	}
	s.choices["group"] = "group"
	if s.resolve("group").Problem == "" {
		t.Fatal("cycle")
	}
	if _, _, e = parseTrace("ip=127.0.0.1\nloc=US"); e == nil {
		t.Fatal("loopback")
	}
	if _, cc, e := parseTrace("ip=8.8.8.8\nloc=KR\n"); e != nil || cc != "KR" {
		t.Fatal(e)
	}
}
func TestOverlay(t *testing.T) {
	v := &Service{dir: t.TempDir(), source: fixture(t)}
	p := Plan{"Claude", "示例-首尔", []Condition{{"出口地区", "自动"}}}
	if e := v.save([]Plan{p}); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(v.dir, "personal.yaml"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = decodeBundle(append(raw, []byte("secret: bad\n")...)); e == nil {
		t.Fatal("unknown field")
	}
	old, e := v.saved()
	if e != nil || len(old) != 1 {
		t.Fatal(old, e)
	}
	v.undo = []Plan{}
	v.baseline = old
	external := p
	external.Target = "another"
	if e = v.save([]Plan{external}); e != nil {
		t.Fatal(e)
	}
	if _, e = v.Undo(); e != stale {
		t.Fatal("overwrote external edit")
	}
	if e = v.save(old); e != nil {
		t.Fatal(e)
	}
	if _, e = v.Undo(); e != nil {
		t.Fatal(e)
	}
	v.approvals[p.App] = approval{p, time.Now(), "test"}
	batch := []Request{{p, "test"}}
	if !v.approved(batch) {
		t.Fatal("receipt")
	}
	batch[0].Plan.Target = "other"
	if v.approved(batch) {
		t.Fatal("drift")
	}
	v.Revoke()
	if _, e = v.Preview(p); e == nil {
		t.Fatal("revoked")
	}
}
func TestCoreLoopback(t *testing.T) {
	if apps, _ := filepath.Glob("/Applications/* Verge.app"); len(apps) == 0 {
		t.Skip("local routing client not installed")
	}
	s := fixture(t)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	config, e := s.isolated(s.resolve("示例-美国出口"), l.Addr().(*net.TCPAddr).Port, randomID(), "")
	l.Close()
	if e != nil {
		t.Fatal(e)
	}
	stop, e := startCore(context.Background(), config, addr)
	if e != nil {
		t.Fatal(e)
	}
	stop()
}

func TestMapLocation(t *testing.T) {
	dir := t.TempDir()
	v := &Service{dir: dir}
	p := Location{"悉尼", 151.21, -33.87}
	if err := v.SetMapLocation(p); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Location{{" ", 0, 0}, {"x", -181, 0}, {"y", 0, 91}} {
		if v.SetMapLocation(bad) == nil {
			t.Fatal("accepted", bad)
		}
	}
	reloaded := &Service{dir: dir}
	if got, err := reloaded.MapLocation(); err != nil || got == nil || *got != p {
		t.Fatal(got, err)
	}
	if err := reloaded.ResetMapLocation(); err != nil {
		t.Fatal(err)
	}
	if got, err := v.MapLocation(); err != nil || got != nil {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "personal.yaml")); !os.IsNotExist(err) {
		t.Fatal("map setting touched route plans")
	}
}

func TestThemePreference(t *testing.T) {
	dir := t.TempDir()
	v := &Service{dir: dir}
	if got, err := v.Theme(); err != nil || got != "ocean" {
		t.Fatalf("missing theme: got=%q err=%v", got, err)
	}
	for _, want := range []string{"violet", "amber"} {
		if err := v.SetTheme(want); err != nil {
			t.Fatal(err)
		}
		reloaded := &Service{dir: dir}
		if got, err := reloaded.Theme(); err != nil || got != want {
			t.Fatalf("reloaded theme: got=%q want=%q err=%v", got, want, err)
		}
	}
	for _, bad := range []string{"neon", ""} {
		if v.SetTheme(bad) == nil {
			t.Fatalf("accepted invalid theme %q", bad)
		}
	}
	reloaded := &Service{dir: dir}
	if got, err := reloaded.Theme(); err != nil || got != "amber" {
		t.Fatalf("invalid write corrupted theme: got=%q err=%v", got, err)
	}
	for _, corrupt := range [][]byte{[]byte("{bad"), []byte(`"neon"`)} {
		if err := os.WriteFile(filepath.Join(dir, "theme.json"), corrupt, 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := reloaded.Theme(); err != nil || got != "ocean" {
			t.Fatalf("corrupt theme fallback: got=%q err=%v", got, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "personal.yaml")); !os.IsNotExist(err) {
		t.Fatal("theme setting touched route plans")
	}
}

func TestDNSPolicyGate(t *testing.T) {
	const server = "https://dns.example/dns-query"
	for _, tc := range []struct {
		value any
		want  string
	}{
		{nil, ""}, {[]any{}, ""}, {[]any{server, nil}, ""}, {42, ""}, {"", ""}, {server + "#", ""},
		{server, "默认解析"}, {[]any{server + "#KR Seoul", server + "#KR Seoul"}, "KR Seoul"},
		{[]string{server + "#KR Seoul"}, "KR Seoul"}, {[]any{server, server + "#group"}, ""},
	} {
		s := fixture(t)
		s.dns[""] = tc.value
		if got := s.dnsTarget("chatgpt.com"); got != tc.want {
			t.Errorf("%v: got %q want %q", tc.value, got, tc.want)
		}
		for _, host := range []string{"chatgpt.com", "custom.example"} {
			p := Plan{"Codex CLI", "示例-首尔", []Condition{{"本地 DNS 策略", host}}}
			d, _, err := s.draft(p)
			if err != nil {
				t.Fatal(err)
			}
			m := Measure{Country: "KR", IP: "8.8.8.8"}
			if r := evaluate(d, p, m); r.Pass != (tc.want != "") {
				t.Errorf("%v %s: %+v", tc.value, host, r.Items[1])
			}
			d.dns[host] = server + "#other"
			if evaluate(d, p, m).Pass {
				t.Error("changed DNS passed")
			}
		}
	}
}

func TestProcessRuleScope(t *testing.T) {
	for _, tc := range []struct{ app, rule string }{
		{"AGY CLI", "PROCESS-PATH-REGEX,(^|/)agy[.]bin,group"},
		{"Codex 桌面", "PROCESS-PATH-REGEX,/Codex Framework[.]framework/,group"},
	} {
		s := fixture(t)
		s.rules = []string{tc.rule, "MATCH,DIRECT"}
		p := Plan{tc.app, "示例-首尔", []Condition{{"本地分流匹配", hosts[appIndex(tc.app)]}}}
		d, _, err := s.draft(p)
		if err != nil || !evaluate(d, p, Measure{Country: "KR", IP: "8.8.8.8"}).Pass {
			t.Errorf("%s: %v", tc.app, err)
		}
	}
	s := fixture(t)
	s.rules = []string{"AND,((PROCESS-NAME,SkyComputerUseService),(DOMAIN-SUFFIX,openai.com)),group", "MATCH,DIRECT"}
	for host, want := range map[string]string{"api.openai.com": "group", "chatgpt.com": "DIRECT", "notopenai.com": "DIRECT"} {
		if _, got := s.match("Codex 桌面", host); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
	if _, got := s.match("Codex CLI", "api.openai.com"); got != "DIRECT" {
		t.Fatal("wrong app")
	}
	if _, _, err := s.draft(Plan{"Codex 桌面", "示例-首尔", []Condition{{"出口地区", "KR"}}}); err == nil {
		t.Fatal("openai.com does not cover chatgpt.com")
	}
}

func TestExitCondition(t *testing.T) {
	for _, ip := range []string{"8.8.8.8", "01.02.03.04", "127.0.0.1", "192.168.0.1", "100.64.0.1", "169.254.0.1", "2001:db8::1", "::ffff:8.8.8.8", "203.0.113.5", "0.1.2.3", "240.0.0.1"} {
		p := Plan{"Codex CLI", "group", []Condition{{"出口 IP", ip}}}
		raw, _ := yaml.Marshal(Bundle{1, []Plan{p}})
		_, err := decodeBundle(raw)
		_, _, traceErr := parseTrace("ip=" + ip + "\nloc=US")
		if (err == nil) != (ip == "8.8.8.8") || (traceErr == nil) != (ip == "8.8.8.8") {
			t.Errorf("%s: %v %v", ip, err, traceErr)
		}
	}
}

func TestConditionEditorBounds(t *testing.T) {
	v := &Service{}
	name := strings.Repeat("a", 63)
	host := strings.Repeat(name+".", 3) + strings.Repeat("b", 61)
	for _, tc := range []struct {
		field, value string
		valid        bool
	}{
		{"本地 DNS 策略", host, true}, {"本地分流匹配", host + "x", false},
		{"出口 IP", "01.02.03.04", false}, {"出口 IP", "8.8.8.8", true},
		{"Check 耗时", "+1", false}, {"Check 耗时", "999999", true}, {"Check 耗时", "1000000", false},
	} {
		c := Condition{tc.field, tc.value}
		p := Plan{"Codex CLI", "group", []Condition{c}}
		if (v.ValidateCondition(c) == nil) != tc.valid || (p.validate() == nil) != tc.valid {
			t.Errorf("%+v", tc)
		}
	}
}

func TestCombinedRuleBoundaries(t *testing.T) {
	s := fixture(t)
	s.rules = []string{"AND,((DOMAIN,gemini.google.com),(PROCESS-NAME,Google Chrome)),group", "MATCH,DIRECT"}
	if _, got := s.match("Gemini 网页", "gemini.google.com"); got != "group" {
		t.Fatal(got)
	}
	if _, got := s.match("Gemini 网页", "other.gemini.google.com"); got != "DIRECT" {
		t.Fatal(got)
	}
	for _, rule := range []string{
		"AND,((PROCESS-NAME,SkyComputerUseService),(DOMAIN-SUFFIX,notopenai.com)),group",
		"AND,((PROCESS-NAME,SkyComputerUseService),(DOMAIN-SUFFIX,openai.com),(NETWORK,tcp)),group",
	} {
		if owns("Codex 桌面", rule) {
			t.Fatal(rule)
		}
	}
}

func TestClaudeDNSOverlay(t *testing.T) {
	for _, name := range []string{"美国 #01", "美国/IEPL", "美国 & 流媒体", "美国?1", "美国=1"} {
		s := fixture(t)
		s.choices[name] = "示例-美国出口"
		s.dns["api.anthropic.com,other.example"] = "https://dns.example/#other"
		s.dns["*.anthropic.com"] = "https://dns.example/#single"
		s.dns["+.anthropic.com"] = "https://dns.example/#multi"
		s.dns["test.example"] = "https://dns.example/#" + name
		if s.dnsTarget("test.example") != name || s.dnsTarget("api.anthropic.com") != "other" || s.dnsTarget("x.anthropic.com") != "single" || s.dnsTarget("a.b.anthropic.com") != "multi" {
			t.Fatal(name)
		}
		s.dns["test.example"] = "https://dns.example/#group&h3=true"
		if s.dnsTarget("test.example") != "" {
			t.Fatal("ambiguous fragment")
		}
		p := Plan{"Claude", name, []Condition{{"本地 DNS 策略", "api.anthropic.com"}}}
		d, diff, err := s.draft(p)
		if err != nil {
			t.Fatal(err)
		}
		if !evaluate(d, p, Measure{IP: "8.8.8.8", Country: "US"}).Pass || d.dnsTarget("other.example") != "other" || s.dnsTarget("api.anthropic.com") != "other" || !strings.Contains(strings.Join(diff, " "), "DNS api.anthropic.com") {
			t.Fatal(name, diff)
		}
	}
}
func TestRuleSpacingAndLabels(t *testing.T) {
	s := fixture(t)
	s.rules = []string{"DOMAIN-SUFFIX, Anthropic.COM, Proxy", "IP-ASN,399358, Proxy, no-resolve", "MATCH,DIRECT"}
	p := Plan{"Claude", "示例-首尔", []Condition{{"出口地区", "自动"}}}
	d, _, err := s.draft(p)
	if err != nil || d.rules[0] != "DOMAIN-SUFFIX, Anthropic.COM,示例-首尔" || d.rules[1] != "IP-ASN,399358,示例-首尔, no-resolve" || ruleTarget(d.rules[1]) != p.Target {
		t.Fatal(err, d)
	}
	for _, host := range []string{"-bad.com", "bad-.com", strings.Repeat("a", 64) + ".com", "a..com"} {
		if validDomain(host) {
			t.Fatal(host)
		}
	}
	if !validDomain(strings.Repeat("a", 63) + ".com") {
		t.Fatal("valid label")
	}
	s.proxies["unknown"] = s.proxies["示例-首尔"]
	p.Target = "unknown"
	if r := evaluate(s, p, Measure{Failure: "超时", Timeout: true}); r.Pass || r.Items[0].Reason != "超时" {
		t.Fatal(r)
	}
}
func TestLocalFileGuards(t *testing.T) {
	base := t.TempDir()
	v := &Service{dir: filepath.Join(base, "RouteCheck")}
	for _, dir := range []string{v.dir, filepath.Join(base, "io.github.sample-verge-rev.sample-verge-rev")} {
		sub := filepath.Join(dir, "sub")
		if err := os.MkdirAll(sub, 0700); err != nil {
			t.Fatal(err)
		}
		alias := filepath.Join(base, "alias-"+filepath.Base(dir))
		if err := os.Symlink(sub, alias); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{dir, sub, alias, strings.ToUpper(dir)} {
			if _, err := v.exportPath(filepath.Join(p, "draft.yaml")); err == nil {
				t.Fatal(p)
			}
		}
	}
	dst, err := v.exportPath(filepath.Join(base, "draft.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(dst, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	link := dst + ".link"
	if err = os.Symlink(dst, link); err != nil {
		t.Fatal(err)
	}
	if _, err = v.exportPath(link); err == nil {
		t.Fatal("linked file")
	}
	if _, err = readRegularFile(dst, 4); err != nil {
		t.Fatal(err)
	}
	if _, err = readRegularFile(dst, 3); err == nil {
		t.Fatal("oversized")
	}
	for _, p := range []string{link, base} {
		if _, err = readRegularFile(p, 64); err == nil {
			t.Fatal(p)
		}
	}
}
func TestShutdownWaitsForCleanup(t *testing.T) {
	v := &Service{source: fixture(t)}
	v.ctx, v.cancel = context.WithCancel(t.Context())
	cleaned := make(chan struct{})
	v.active.Go(func() { <-v.ctx.Done(); close(cleaned) })
	v.shutdown()
	select {
	case <-cleaned:
	default:
		t.Fatal("quit before cleanup")
	}
	if _, err := v.Check(Plan{}); err != stale {
		t.Fatal(err)
	}
}

func TestClaudeBrowserSTUN(t *testing.T) {
	s := fixture(t)
	old := "AND,((PROCESS-NAME,com.apple.WebKit.Networking),(NETWORK,udp),(DOMAIN,stun.l.google.com)),group"
	s.rules = append([]string{old, "DOMAIN-KEYWORD,google,group"}, s.rules...)
	p := Plan{"Claude", "示例-美国出口", []Condition{{"本地分流匹配", "stun1.l.google.com"}}}
	d, _, err := s.draft(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.rules[0] != old || len(d.rules) != len(s.rules)+11 {
		t.Fatal("unexpected scope")
	}
	for _, client := range stunClients {
		for _, host := range stunHosts {
			key := stunKey(client, host)
			if !slices.Contains(d.rules, key+","+p.Target) {
				t.Fatal(key)
			}
		}
	}
	if _, got := d.match("Claude", "stun1.l.google.com"); got != p.Target {
		t.Fatal(got)
	}
	if _, got := d.match("Gemini 网页", "stun1.l.google.com"); got != "group" {
		t.Fatal(got)
	}
	for _, other := range []string{strings.Replace(old, "udp", "tcp", 1), strings.Replace(old, "com.apple.WebKit.Networking", "other", 1), strings.Replace(old, "stun.l", "stun5.l", 1)} {
		if owns("Claude", other) {
			t.Fatal(other)
		}
	}
}

func TestAGYSharedDomainBeforeDesktop(t *testing.T) {
	s := fixture(t)
	const target = "示例-首尔"
	const shared = "DOMAIN,daily-cloudcode-pa.googleapis.com,"
	const desktop = "PROCESS-PATH-REGEX,^/Applications/Antigravity[.]app/Contents/,"
	p := Plan{"AGY 桌面", target, []Condition{{"本地分流匹配", "daily-cloudcode-pa.googleapis.com"}}}
	s.rules = []string{shared + target, desktop + target, "MATCH,DIRECT"}
	d, changes, err := s.draft(p)
	if err != nil || len(changes) != 0 || !evaluate(d, p, Measure{Country: "KR", IP: "203.0.113.5", Total: 100}).Pass {
		t.Fatal("same exit should be verifiable", err)
	}
	for _, rule := range []string{shared + "group", "DOMAIN-SUFFIX,googleapis.com," + target, "MATCH," + target} {
		s.rules[0] = rule
		if _, _, err = s.draft(p); err == nil {
			t.Fatal("unsafe override", rule)
		}
	}
	s.rules = []string{shared + target}
	if _, _, err = s.draft(p); err == nil {
		t.Fatal("missing application rule")
	}
}

func TestRefreshForPreviewRequiresAuthorization(t *testing.T) {
	v := new(Service)
	if snapshot, err := v.RefreshForPreview(); snapshot != nil || err != stale {
		t.Fatal("refresh must not grant read access")
	}
}

func TestCheckBatch(t *testing.T) {
	origProbe, origLoad := probeFn, loadSourceFn
	t.Cleanup(func() {
		probeFn, loadSourceFn = origProbe, origLoad
	})

	const batchSample = `
proxies:
 - {name: relay, type: trojan, server: 198.51.100.1, port: 443, password: fake}
 - {name: us-exit, type: trojan, server: 198.51.100.2, port: 443, password: fake, dialer-proxy: relay}
 - {name: jp-exit, type: trojan, server: 203.0.113.2, port: 443, password: fake, dialer-proxy: relay}
rules:
 - DOMAIN-KEYWORD,anthropic,us-exit
 - PROCESS-NAME,codex,us-exit
 - DOMAIN-SUFFIX,github.com,us-exit
 - MATCH,DIRECT
`
	s, err := parseSource([]byte(batchSample), map[string]string{
		"别名组-A":   "us-exit",
		"别名组-B":   "us-exit",
		"同首跳不同出口": "jp-exit",
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Mode = "rule"

	loadSourceFn = func(context.Context) (*source, error) { return s, nil }
	var probes int
	probeFn = func(_ context.Context, _ *source, node Node) Measure {
		probes++
		if len(node.Hops) > 1 && node.Hops[1] == "jp-exit" {
			return Measure{Country: "JP", IP: "203.0.113.2", Total: 120}
		}
		return Measure{Country: "US", IP: "198.51.100.2", Total: 150}
	}

	v := &Service{dir: t.TempDir(), source: s, approvals: map[string]approval{}}
	v.ctx, v.cancel = context.WithCancel(t.Context())

	// 1. Two alias groups with identical Hops -> 1 probe
	probes = 0
	reports, err := v.CheckBatch([]Plan{
		{"Claude", "别名组-A", []Condition{{"出口地区", "US"}}},
		{"Codex CLI", "别名组-B", []Condition{{"出口地区", "US"}}},
	})
	if err != nil || len(reports) != 2 || !reports[0].Pass || !reports[1].Pass || probes != 1 {
		t.Fatalf("alias dedup failed: probes=%d err=%v reports=%+v", probes, err, reports)
	}
	if reports[0].Receipt == "" || reports[1].Receipt == "" || reports[0].Receipt == reports[1].Receipt {
		t.Fatal("expected distinct receipts for passing batch items")
	}

	// 2. Same first hop, different exit Hops -> 2 probes
	probes = 0
	reports, err = v.CheckBatch([]Plan{
		{"Claude", "别名组-A", []Condition{{"出口地区", "US"}}},
		{"Codex CLI", "同首跳不同出口", []Condition{{"出口地区", "JP"}}},
	})
	if err != nil || len(reports) != 2 || !reports[0].Pass || !reports[1].Pass || probes != 2 {
		t.Fatalf("distinct hops failed: probes=%d err=%v", probes, err)
	}

	// 3. Shared probe, different conditions -> one pass, one fail
	probes = 0
	reports, err = v.CheckBatch([]Plan{
		{"Claude", "别名组-A", []Condition{{"出口地区", "US"}}},
		{"Codex CLI", "别名组-B", []Condition{{"出口地区", "JP"}}},
	})
	if err != nil || probes != 1 || !reports[0].Pass || reports[1].Pass {
		t.Fatalf("partial pass failed: probes=%d err=%v reports=%+v", probes, err, reports)
	}
	if reports[0].Receipt == "" || reports[1].Receipt != "" {
		t.Fatal("receipts mismatch on partial pass")
	}

	// 4. Invalid last plan -> 0 probes
	probes = 0
	if _, err := v.CheckBatch([]Plan{
		{"Claude", "别名组-A", []Condition{{"出口地区", "US"}}},
		{"Codex CLI", "不存在节点", []Condition{{"出口地区", "US"}}},
	}); err == nil || probes != 0 {
		t.Fatalf("invalid plan should not probe: probes=%d err=%v", probes, err)
	}

	// 5. Concurrent Invalidate / new Check / Revoke during blocked probe
	// First seed an unrelated approval for GitHub
	ghPlan := Plan{"GitHub", "别名组-A", []Condition{{"出口地区", "US"}}}
	ghRep, err := v.Check(ghPlan)
	if err != nil || !ghRep.Pass {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	probeFn = func(_ context.Context, _ *source, _ Node) Measure {
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		return Measure{Country: "US", IP: "198.51.100.2", Total: 100}
	}

	errCh := make(chan error, 1)
	go func() {
		_, e := v.CheckBatch([]Plan{{"Claude", "别名组-A", []Condition{{"出口地区", "US"}}}})
		errCh <- e
	}()
	<-entered
	v.Invalidate("Claude")
	close(release)
	if e := <-errCh; e != stale {
		t.Fatalf("expected stale after Invalidate, got %v", e)
	}
	// GitHub approval must still be intact
	v.mu.Lock()
	_, hasGH := v.approvals["GitHub"]
	v.mu.Unlock()
	if !hasGH {
		t.Fatal("unrelated GitHub approval was cleared")
	}

	// Old receipt rejected by Apply after Revoke
	v.Revoke()
	if _, err := v.Apply([]Request{{Plan: ghPlan, Receipt: ghRep.Receipt}}); err != stale {
		t.Fatalf("expected stale on Apply after Revoke, got %v", err)
	}

	// 6. Re-authorize: blocked probe -> Revoke() -> stale; blocked sameSource -> cancel -> stale;
	// blocked old Check superseded by newer Check on same app -> oldReceipt rejected by Apply, newReceipt succeeds.
	v = &Service{dir: t.TempDir(), source: s, approvals: map[string]approval{}, baseline: []Plan{}}
	v.ctx, v.cancel = context.WithCancel(t.Context())
	claudePlan := Plan{"Claude", "别名组-A", []Condition{{"出口地区", "US"}}}
	oldRep, err := v.Check(claudePlan)
	if err != nil || !oldRep.Pass || oldRep.Receipt == "" {
		t.Fatalf("old Check failed: %v %+v", err, oldRep)
	}
	oldReceipt := oldRep.Receipt

	entered1 := make(chan struct{})
	release1 := make(chan struct{})
	probeFn = func(_ context.Context, _ *source, _ Node) Measure {
		close(entered1)
		<-release1
		return Measure{Country: "US", IP: "198.51.100.2", Total: 100}
	}
	errCh1 := make(chan error, 1)
	go func() {
		_, e := v.CheckBatch([]Plan{claudePlan})
		errCh1 <- e
	}()
	<-entered1
	// New Check on same app completes first
	probeFn = func(_ context.Context, _ *source, _ Node) Measure {
		return Measure{Country: "US", IP: "198.51.100.2", Total: 100}
	}
	newRep, err := v.Check(claudePlan)
	if err != nil || !newRep.Pass || newRep.Receipt == "" || newRep.Receipt == oldReceipt {
		t.Fatalf("new Check failed: %v %+v", err, newRep)
	}
	close(release1)
	if e := <-errCh1; e != stale {
		t.Fatalf("superseded batch expected stale, got %v", e)
	}
	// Old receipt must be rejected by Apply
	if _, err := v.Apply([]Request{{Plan: claudePlan, Receipt: oldReceipt}}); err != stale {
		t.Fatalf("old receipt Apply expected stale, got %v", err)
	}
	// New receipt must still be valid and accepted by Apply
	if _, err := v.Apply([]Request{{Plan: claudePlan, Receipt: newRep.Receipt}}); err != nil {
		t.Fatalf("new receipt Apply failed: %v", err)
	}

	// Blocked probe + Revoke() -> stale
	entered2 := make(chan struct{})
	release2 := make(chan struct{})
	probeFn = func(_ context.Context, _ *source, _ Node) Measure {
		close(entered2)
		<-release2
		return Measure{Country: "US", IP: "198.51.100.2", Total: 100}
	}
	errCh2 := make(chan error, 1)
	go func() {
		_, e := v.CheckBatch([]Plan{claudePlan})
		errCh2 <- e
	}()
	<-entered2
	v.Revoke()
	close(release2)
	if e := <-errCh2; e != stale {
		t.Fatalf("revoked batch expected stale, got %v", e)
	}

	// Blocked sameSource + cancel -> stale (not "cannot connect")
	v.source = s
	v.approvals = map[string]approval{}
	v.ctx, v.cancel = context.WithCancel(t.Context())
	enteredSrc := make(chan struct{})
	releaseSrc := make(chan struct{})
	loadSourceFn = func(ctx context.Context) (*source, error) {
		close(enteredSrc)
		<-releaseSrc
		return nil, context.Canceled
	}
	errCh3 := make(chan error, 1)
	go func() {
		_, e := v.CheckBatch([]Plan{claudePlan})
		errCh3 <- e
	}()
	<-enteredSrc
	v.Revoke()
	close(releaseSrc)
	if e := <-errCh3; e != stale {
		t.Fatalf("cancelled sameSource expected stale, got %v", e)
	}
}

func TestRenderPage(t *testing.T) {
	if strings.Contains(strings.ToLower(pageStyle), "</style>") {
		t.Fatal("ui/style.css must not contain </style>")
	}
	if strings.Contains(strings.ToLower(pageScript), "</script>") {
		t.Fatal("ui/app.js must not contain </script>")
	}
	if strings.TrimSpace(pageStyle) == "" || strings.TrimSpace(pageScript) == "" {
		t.Fatal("style or script is empty")
	}
	out := renderPage("TEST_ICON_B64")
	if !strings.Contains(out, "Content-Security-Policy") || !strings.Contains(out, "default-src 'none'") {
		t.Fatal("missing CSP in rendered page")
	}
	if strings.Contains(out, "/*STYLE*/") || strings.Contains(out, "/*SCRIPT*/") || strings.Contains(out, "ICON_DATA") {
		t.Fatal("unreplaced placeholder in rendered page")
	}
	if !strings.Contains(out, "TEST_ICON_B64") {
		t.Fatal("icon placeholder not replaced")
	}
}
