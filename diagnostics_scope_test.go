package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func rule(kind, payload, proxy string) string {
	return `{"type":"` + kind + `","payload":"` + payload + `","proxy":"` + proxy + `"}`
}

func rulesReply(rules ...string) string { return `{"rules":[` + strings.Join(rules, ",") + `]}` }

const (
	detectRule = `{"type":"Domain","payload":"IP-Check-Origin.leeguoo.com","proxy":"secret-exit"}`
	otherMatch = `{"type":"Match","payload":"","proxy":"secret-default"}`
)

func scopeRound(t *testing.T, edit func(*fakeKernel, *DiagRequest), rules ...string) (DiagItem, *DiagReport) {
	t.Helper()
	k, req := newFakeKernel(), consent()
	k.reply["rules"] = rulesReply(rules...)
	if edit != nil {
		edit(k, &req)
	}
	r := run(t, fakeDiagnostics(k), req).Report
	if r == nil {
		t.Fatal("no report")
	}
	return item(t, r, "scope-routecheck"), r
}

func TestDiagScope(t *testing.T) {
	type c struct {
		name    string
		rules   []string
		status  string
		verdict string
		reason  string
	}
	claude := func(proxy string) string { return rule("DomainSuffix", "claude.ai", proxy) }
	for _, c := range []c{
		{"different targets", []string{detectRule, otherMatch}, diagPartial, verdictHint, "不同目标"},
		{"dedicated business target differs", []string{detectRule, claude("b"), otherMatch}, diagPartial, verdictHint, "不同目标"},
		{"same target", []string{detectRule, claude("secret-exit"), otherMatch}, diagPartial, verdictUnknown, "同一目标"},
		{"match first", []string{otherMatch, detectRule}, diagNA, verdictUnknown, "未发现"},
		{"shared suffix only", []string{rule("DomainKeyword", "c", "x"), otherMatch}, diagNA, verdictUnknown, "未发现"},
		{"disabled rule", []string{`{"type":"Domain","payload":"ip-check-origin.leeguoo.com","proxy":"x","extra":{"disabled":true}}`, otherMatch}, diagNA, verdictUnknown, "未发现"},
		{"suffix boundary", []string{rule("DomainSuffix", "guoo.com", "x"), rule("Domain", "leeguoo.com", "x"), otherMatch}, diagNA, verdictUnknown, "未发现"},
		{"suffix", []string{rule("domain-suffix", "LeeGuoo.com", "x"), otherMatch}, diagPartial, verdictHint, "不同目标"},
		{"keyword", []string{rule("DomainKeyword", "ORIGIN", "x"), otherMatch}, diagPartial, verdictHint, "不同目标"},
		{"rule set to the same target", []string{rule("RuleSet", "s", "secret-default"), detectRule, otherMatch}, diagPartial, verdictUnknown, "无法确认"},
		{"rule set elsewhere on both", []string{rule("RuleSet", "s", "third"), detectRule, otherMatch}, diagPartial, verdictUnknown, "无法确认"},
		{"common process rule", []string{rule("ProcessName", "x", "third"), detectRule, otherMatch}, diagPartial, verdictUnknown, "无法确认"},
		{"logic to business target", []string{detectRule, rule("AND", "x", "secret-exit"), otherMatch}, diagPartial, verdictUnknown, "无法确认"},
		{"later unknown to third", []string{detectRule, rule("Future", "x", "third"), otherMatch}, diagPartial, verdictHint, "不同目标"},
		{"pass", []string{rule("Network", "udp", "PASS"), detectRule, otherMatch}, diagPartial, verdictUnknown, "无法确认"},
		{"sub rules", []string{detectRule, rule("SubRules", "x", "sub"), otherMatch}, diagPartial, verdictUnknown, "无法确认"},
		{"no fallback", []string{detectRule}, diagPartial, verdictUnknown, "无法确认"},
		{"only uncertain", []string{rule("GeoSite", "x", "x"), otherMatch}, diagPartial, verdictUnknown, "有 1 条规则无法展开"},
		{"empty keyword is not guessed", []string{rule("DomainKeyword", "", "x"), otherMatch}, diagPartial, verdictUnknown, "无法展开"},
		{"malformed suffix is not guessed", []string{rule("DomainSuffix", ".leeguoo.com", "x"), otherMatch}, diagPartial, verdictUnknown, "无法展开"},
		{"nothing matches", []string{rule("Domain", "a.example", "x")}, diagPartial, verdictUnknown, "兜底"},
		{"hyphenated keyword", []string{rule("Domain-Keyword", "origin", "x"), rule("MATCH", "", "y")}, diagPartial, verdictHint, "不同目标"},
		{"malformed domain type", []string{rule("D-omain", "ip-check-origin.leeguoo.com", "x"), otherMatch}, diagPartial, verdictUnknown, "无法展开"},
		{"malformed fallback type", []string{rule("M-atch", "", "x")}, diagPartial, verdictUnknown, "无法展开"},
		{"hyphenated sub rules", []string{detectRule, rule("Sub-Rules", "x", "sub"), otherMatch}, diagPartial, verdictUnknown, "无法确认"},
		{"misspelled sub rules", []string{detectRule, rule("S-ubRules", "x", "sub"), otherMatch}, diagPartial, verdictUnknown, "无法确认"},
	} {
		it, r := scopeRound(t, nil, c.rules...)
		if it.Status != c.status || it.Verdict != c.verdict || !strings.Contains(it.Reason, c.reason) {
			t.Errorf("%s: %s %s %q", c.name, it.Status, it.Verdict, it.Reason)
		}
		if !strings.Contains(it.Reason, "按同一主体推算") || !strings.Contains(it.Reason, "claude.ai") {
			t.Errorf("%s states too much: %q", c.name, it.Reason)
		}
		// An inapplicable item leaves the denominator of a local round as it was.
		want := 5
		if c.status == diagNA {
			want = 4
		}
		if r.Summary.Completeness.Applicable != want || r.Summary.Conformance.Warn+r.Summary.Conformance.Severe != 0 {
			t.Errorf("%s: %+v", c.name, r.Summary)
		}
		raw, _ := json.Marshal(r)
		for _, secret := range []string{"secret-", "IP-Check-Origin", `"third"`} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s leaked %s", c.name, secret)
			}
		}
	}
	// The client selects the business domain.
	it, _ := scopeRound(t, func(_ *fakeKernel, q *DiagRequest) { q.Client = "codex" },
		detectRule, rule("Domain", "chatgpt.com", "secret-exit"), otherMatch)
	if it.Verdict != verdictUnknown || !strings.Contains(it.Reason, "chatgpt.com") {
		t.Fatalf("%+v", it)
	}
}

func TestDiagScopeUnproven(t *testing.T) {
	reply := func(path, body string) func(*fakeKernel, *DiagRequest) {
		return func(k *fakeKernel, _ *DiagRequest) { k.reply[path] = body }
	}
	for _, c := range []struct {
		name   string
		edit   func(*fakeKernel, *DiagRequest)
		status string
		reason string
	}{
		{"global", reply("configs", `{"mode":"global","tun":{"enable":true}}`), diagNA, "未使用规则模式"},
		{"direct", reply("configs", `{"mode":"Direct","tun":{"enable":true}}`), diagNA, "未使用规则模式"},
		{"unknown mode", reply("configs", `{"mode":"script","tun":{"enable":true}}`), diagUnverified, "无法识别"},
		{"no mode", reply("configs", `{"tun":{"enable":true}}`), diagUnverified, "运行配置缺失"},
		{"field missing", reply("rules", `{"rules":[{"type":"Match","proxy":"x"}]}`), diagUnverified, "运行配置缺失"},
		{"disabled of wrong type", reply("rules", `{"rules":[{"type":"Match","payload":"","proxy":"x","extra":{"disabled":"no"}}]}`), diagUnverified, "运行配置缺失"},
		{"null extra", reply("rules", `{"rules":[{"type":"Match","payload":"","proxy":"x","extra":null}]}`), diagUnverified, "运行配置缺失"},
		{"null disabled", reply("rules", `{"rules":[{"type":"Match","payload":"","proxy":"x","extra":{"disabled":null}}]}`), diagUnverified, "运行配置缺失"},
		{"extra of wrong type", reply("rules", `{"rules":[{"type":"Match","payload":"","proxy":"x","extra":1}]}`), diagUnverified, "运行配置缺失"},
		{"not selected", func(_ *fakeKernel, q *DiagRequest) { q.Sites = []string{"claude"} }, diagUnselected, "未选"},
	} {
		it, r := scopeRound(t, c.edit, detectRule, otherMatch)
		if c.status == diagUnverified && c.name != "unknown mode" && r.Context.Comparable {
			t.Errorf("%s stayed comparable: %+v", c.name, r.Context)
		}
		if it.Status != c.status || it.Verdict != verdictUnknown || it.Notice != "" || !strings.Contains(it.Reason, c.reason) {
			t.Errorf("%s: %s %s %q", c.name, it.Status, it.Verdict, it.Reason)
		}
	}
}

// Between the two snapshots only the named reply changes.
func scopeAcross(t *testing.T, path, body string, rules ...string) (DiagItem, *DiagReport) {
	t.Helper()
	k := newFakeKernel()
	k.reply["rules"] = rulesReply(rules...)
	d := fakeDiagnostics(k)
	d.wait = func(context.Context, time.Duration) error {
		k.set(func() { k.reply[path] = body })
		return nil
	}
	r := run(t, d, consent()).Report
	return item(t, r, "scope-routecheck"), r
}

// An empty extra and plain booleans keep their meaning.
func TestDiagScopeDisabledField(t *testing.T) {
	for extra, status := range map[string]string{`{}`: diagPartial, `{"disabled":false}`: diagPartial, `{"disabled":true}`: diagNA} {
		it, r := scopeRound(t, nil, `{"type":"Domain","payload":"ip-check-origin.leeguoo.com","proxy":"x","extra":`+extra+`}`, otherMatch)
		if it.Status != status || !r.Context.Comparable {
			t.Errorf("%s: %s %+v", extra, it.Status, r.Context)
		}
	}
}

func TestDiagScopeDrift(t *testing.T) {
	counted := func(disabled, hits string) string {
		return `{"type":"Domain","payload":"ip-check-origin.leeguoo.com","proxy":"x","extra":{"disabled":` + disabled + `,"hitCount":` + hits + `}}`
	}
	before := []string{counted("false", "1"), otherMatch}
	it, r := scopeAcross(t, "rules", rulesReply(counted("false", "9"), otherMatch), before...)
	if !r.Context.Comparable || it.Verdict != verdictHint {
		t.Fatalf("a hit counter changed the context: %+v %+v", r.Context, it)
	}
	it, r = scopeAcross(t, "rules", rulesReply(counted("true", "1"), otherMatch), before...)
	if r.Context.Comparable || it.Status != diagUnverified || it.Notice != "" || !strings.Contains(it.Reason, "运行配置跨快照变化") {
		t.Fatalf("disabling a rule went unnoticed: %+v %+v", r.Context, it)
	}
	for path, body := range map[string]string{"proxies": `{}`, "configs": `{"mode":"global","tun":{"enable":true}}`} {
		if it, _ := scopeAcross(t, path, body, before...); it.Status != diagUnverified || it.Notice != "" {
			t.Fatalf("%s drift: %+v", path, it)
		}
	}
	// The second snapshot cannot be read at all.
	k := newFakeKernel()
	k.reply["rules"] = rulesReply(before...)
	k.failAfter = 7
	if it := item(t, run(t, fakeDiagnostics(k), consent()).Report, "scope-routecheck"); it.Status != diagUnverified || it.Notice != "" || !strings.Contains(it.Reason, "第二次快照") {
		t.Fatalf("%+v", it)
	}
}

// Three sites leaving through three addresses says nothing about how rules are written.
func TestDiagScopeIgnoresExits(t *testing.T) {
	f := &fakeSites{address: map[string]string{"routecheck": addrA, "claude": addrB, "chatgpt": addrC}}
	r := run(t, probing(newFakeKernel(), f), external()).Report
	if it := item(t, r, "scope-routecheck"); it.Status != diagNA || it.Notice != "" || r.Summary.Completeness.Applicable != 7 {
		t.Fatalf("%+v %+v", it, r.Summary)
	}
}

func TestDiagScopeHits(t *testing.T) {
	conn := func(id, extra, meta string) string {
		return strings.Replace(record(id, "2030-01-01T00:00:00Z", meta), `"rule":"Match","rulePayload":"secret-payload",`, extra, 1)
	}
	list := func(records ...string) string { return `{"connections":[` + strings.Join(records, ",") + `]}` }
	hit := `"rule":"Domain","rulePayload":"ip-check-origin.leeguoo.com",`
	host := `"network":"tcp","host":"ip-check-origin.leeguoo.com"`
	round := func(first, second string) (DiagItem, *DiagReport) {
		k := newFakeKernel()
		k.reply["rules"] = rulesReply(rule("Domain", "ip-check-origin.leeguoo.com", "secret-exit"), otherMatch)
		k.reply["connections"] = first
		d := fakeDiagnostics(k)
		d.wait = func(context.Context, time.Duration) error {
			k.set(func() { k.reply["connections"] = second })
			return nil
		}
		r := run(t, d, consent()).Report
		return item(t, r, "scope-routecheck"), r
	}
	it, r := round(list(
		conn("1", hit, host),
		conn("2", hit, `"network":"tcp","sniffHost":"IP-CHECK-ORIGIN.leeguoo.com"`),
		conn("3", hit, host+`,"sniffHost":"secret-other.example"`),
		conn("4", `"rule":"Domain","rulePayload":"secret-payload",`, host),
		conn("5", `"rule":"DomainSuffix","rulePayload":"ip-check-origin.leeguoo.com",`, host),
		conn("6", hit, `"network":"tcp","host":"claude.ai"`),
		conn("7", `"rule":"D-omain","rulePayload":"ip-check-origin.leeguoo.com",`, host),
	), list(conn("1", hit, host)))
	if !strings.Contains(it.Runtime.Text, "快照 1：2 条 · 快照 2：1 条") || !strings.Contains(it.Runtime.Text, "不代表本轮探测") {
		t.Fatalf("%q", it.Runtime.Text)
	}
	raw, _ := json.Marshal(r)
	for _, secret := range []string{"secret-", "rulePayload", "RulePayload"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("leaked %s", secret)
		}
	}
	it, _ = round(list(), `{}`)
	if !strings.Contains(it.Runtime.Text, "快照 1：0 条 · 快照 2：未提供") || !strings.Contains(it.Runtime.Text, "未观察到不等于未命中") {
		t.Fatalf("%q", it.Runtime.Text)
	}
	it, _ = round(list(conn("1", "", host)), list(conn("1", hit, host), conn("2", `"rule":"Domain",`, host)))
	if !strings.Contains(it.Runtime.Text, "快照 1：未提供（另有 1 条缺少规则字段） · 快照 2：1 条（另有 1 条缺少规则字段）") {
		t.Fatalf("%q", it.Runtime.Text)
	}
}
