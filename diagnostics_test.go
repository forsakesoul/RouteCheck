package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Documentation ranges count as public only here, so violations can be written
// with synthetic addresses.
func syntheticEvaluator() diagEvaluator {
	docs := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	return diagEvaluator{func(a netip.Addr) bool {
		return publicAddr(a) || slices.ContainsFunc(docs, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
	}}
}

func TestDiagPublicAddr(t *testing.T) {
	for address, want := range map[string]bool{
		"1.1.1.1": true, "::ffff:1.1.1.1": true, "2606:4700::1111": true,
		"10.0.0.1": false, "100.64.0.1": false, "198.18.0.1": false, "192.0.2.1": false, "198.51.100.1": false,
		"203.0.113.1": false, "127.0.0.1": false, "169.254.0.1": false, "224.0.0.1": false, "0.0.0.0": false,
		"::ffff:10.0.0.1": false, "fc00::1": false, "fd12::1": false, "fe80::1": false, "fe80::1%en0": false, "::1": false,
		"ff02::1": false, "2001:db8::1": false, "2001::1": false, "2002::1": false, "3fff::1": false, "64:ff9b::1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s public=%v", address, got)
		}
	}
	// The real classifier must not call documentation addresses a leak.
	_, _, s := diagEvaluator{publicAddr}.evaluate([]DiagObservation{web("claude", "203.0.113.9", "198.51.100.1")}, diagSites)
	if s.Conformance.Severe != 0 || s.Conformance.Unknown != 1 {
		t.Fatalf("%+v", s.Conformance)
	}
}

const (
	addrA = "198.51.100.24"
	addrB = "192.0.2.86"
	addrC = "203.0.113.18"
)

func web(site, address string, allow ...string) DiagObservation {
	return DiagObservation{ID: "http-" + site, Site: site, Channel: "http", Source: "system", Status: diagComplete,
		Evidence: evidenceRemote, Attribution: attributionConfirmed, Address: address, Expect: DiagExpectation{Allow: allow},
		Binding: sameContext(), Fields: map[string]string{"公网 IP": address}}
}

func sameContext() DiagBinding {
	return DiagBinding{Round: 1, Subject: "RouteCheck", Instance: "实例 1", Line: "线路 A", NetworkFP: "n", ConfigFP: "c", SelectionFP: "s"}
}

func obs(id, channel, status string, edit ...func(*DiagObservation)) DiagObservation {
	o := DiagObservation{ID: id, Channel: channel, Source: "system", Status: status, Attribution: attributionNone}
	for _, f := range edit {
		f(&o)
	}
	return o
}

func remote(address string, allow ...string) func(*DiagObservation) {
	return func(o *DiagObservation) {
		o.Address, o.Evidence, o.Attribution, o.Expect.Allow = address, evidenceRemote, attributionConfirmed, allow
	}
}
func deviation(s string) func(*DiagObservation) { return func(o *DiagObservation) { o.Deviation = s } }
func notice(s string) func(*DiagObservation)    { return func(o *DiagObservation) { o.Notice = s } }
func browser(o *DiagObservation)                { o.Source = "browser" }
func resolverIn(got string, want ...string) func(*DiagObservation) {
	return func(o *DiagObservation) { o.Region, o.Expect.Regions = got, want }
}

func hop(id string, chain ...string) DiagObservation {
	return obs(id, "conn", diagComplete, func(o *DiagObservation) {
		o.Attribution, o.Chain, o.Expect.Node = attributionCandidate, chain, "出口组"
	})
}

// Scenarios 01–12, before and after the fix, and counter-examples A–F.
func TestDiagScenarios(t *testing.T) {
	one := []string{"routecheck"}
	v6 := func(status string, exclusive, unavailable bool, address string) DiagObservation {
		o := obs("v6", "http", status, remote(address, addrA))
		o.Expect.IPv4Only, o.Expect.Exclusive, o.Unavailable, o.Family = true, exclusive, unavailable, "IPv6"
		return o
	}
	type counts = DiagCounts
	type done = DiagCompleteness
	for _, c := range []struct {
		name        string
		sites       []string
		in          []DiagObservation
		counts      counts
		done        done
		consistency string
		verdicts    map[string]string
	}{
		{"01 TUN on, system DNS bypass", one, []DiagObservation{
			obs("tun", "config", diagComplete), obs("dns", "dns", diagComplete, deviation("系统解析出现在物理接口"))},
			counts{Warn: 1, Unknown: 1}, done{Applicable: 2, Complete: 2}, "不足以对照", map[string]string{"tun": "unknown", "dns": "warn"}},
		{"02 unexpected resolver region", one, []DiagObservation{obs("dns", "dns", diagComplete, resolverIn("CN", "US"))},
			counts{Warn: 1}, done{Applicable: 1, Complete: 1}, "不足以对照", map[string]string{"dns": "warn"}},
		{"03 extra Chrome candidate, known set", one, []DiagObservation{obs("ice", "ice", diagComplete, browser, remote(addrB, addrA))},
			counts{Severe: 1}, done{Applicable: 1, Complete: 1}, "不足以对照", map[string]string{"ice": "severe"}},
		{"03 extra Chrome candidate, unknown set", one, []DiagObservation{obs("ice", "ice", diagComplete, browser, remote(addrB), notice("多个公网候选"))},
			counts{Hint: 1}, done{Applicable: 1, Complete: 1}, "不足以对照", map[string]string{"ice": "hint"}},
		{"04 hostless UDP 3478", one, []DiagObservation{
			obs("3478", "conn", diagComplete, func(o *DiagObservation) {
				o.Attribution, o.Chain, o.Expect.Node = attributionCandidate, []string{"默认组", "线路 B"}, "出口组"
			}),
			hop("19302", "出口组", "线路 A")},
			counts{Warn: 1, OK: 1}, done{Applicable: 2, Complete: 2}, "不足以对照", map[string]string{"3478": "warn", "19302": "ok"}},
		{"05 browser and terminal differ, both allowed", one, []DiagObservation{
			obs("term", "http", diagComplete, remote(addrA, addrA)),
			obs("chrome", "http", diagComplete, browser, remote(addrB, addrB), notice("两端出口不同"))},
			counts{OK: 1, Hint: 1}, done{Applicable: 2, Complete: 2}, "不足以对照", map[string]string{"term": "ok", "chrome": "hint"}},
		{"06 specified line fine, system path wrong", one, []DiagObservation{
			obs("line", "http", diagComplete, remote(addrA, addrA), func(o *DiagObservation) { o.Source = "specified" }),
			obs("system", "http", diagComplete, remote(addrB, addrA))},
			counts{OK: 1, Severe: 1}, done{Applicable: 2, Complete: 2}, "不足以对照", map[string]string{"line": "ok", "system": "severe"}},
		// The collector only infers this from rules and stops at a hint; see TestDiagScope.
		{"07 detection domain has special rules", one, []DiagObservation{
			obs("scope", "dns", diagComplete, deviation("仅代表检测域")), obs("business", "dns", diagUnverified)},
			counts{Warn: 1, Unknown: 1}, done{Applicable: 2, Complete: 1, Unverified: 1}, "不足以对照", map[string]string{"business": "unknown"}},
		{"08 split DNS across VPNs", one, []DiagObservation{obs("scopes", "dns", diagComplete, notice("按域解析，符合分域预期"))},
			counts{Hint: 1}, done{Applicable: 1, Complete: 1}, "不足以对照", map[string]string{"scopes": "hint"}},
		{"09 IPv4 only, IPv6 unavailable", one, []DiagObservation{web("routecheck", addrA, addrA), v6(diagComplete, false, true, "")},
			counts{OK: 1}, done{Applicable: 1, Complete: 1}, "不足以对照", map[string]string{"v6": "unknown"}},
		{"10 one observer times out", one, []DiagObservation{
			obs("a", "dns", diagComplete, resolverIn("CN", "US")), obs("b", "dns", diagFailed)},
			counts{Warn: 1, Unknown: 1}, done{Applicable: 2, Complete: 1, Failed: 1}, "不足以对照", map[string]string{"a": "warn", "b": "unknown"}},
		{"11 language differs from egress region", one, []DiagObservation{obs("lang", "env", diagComplete, notice("语言与出口地区不同"))},
			counts{Hint: 1}, done{Applicable: 1, Complete: 1}, "不足以对照", map[string]string{"lang": "hint"}},
		{"12 old connection after an update", one, []DiagObservation{
			obs("old", "conn", diagComplete, deviation("连接建立早于配置更新")), obs("new", "conn", diagUnverified)},
			counts{Warn: 1, Unknown: 1}, done{Applicable: 2, Complete: 1, Unverified: 1}, "不足以对照", map[string]string{"new": "unknown"}},
		{"before the fix", one, []DiagObservation{
			obs("ice", "ice", diagComplete, browser, remote(addrB, addrA)), obs("dns", "dns", diagComplete, resolverIn("CN", "US")),
			hop("3478", "默认组", "线路 B"), hop("19302", "出口组", "线路 A")},
			counts{Severe: 1, Warn: 2, OK: 1}, done{Applicable: 4, Complete: 4}, "不足以对照",
			map[string]string{"ice": "severe", "dns": "warn", "3478": "warn", "19302": "ok"}},
		{"after the fix", one, []DiagObservation{
			obs("chrome", "ice", diagComplete, browser, remote(addrA, addrA)), obs("safari", "ice", diagUnverified, browser),
			obs("business", "dns", diagUnverified), obs("lang", "env", diagComplete, notice("语言与出口地区不同"))},
			counts{OK: 1, Hint: 1, Unknown: 2}, done{Applicable: 4, Complete: 2, Unverified: 2}, "不足以对照",
			map[string]string{"safari": "unknown", "business": "unknown", "lang": "hint"}},
		{"A three sites agree and all violate", diagSites, []DiagObservation{
			web("routecheck", addrB, addrA), web("claude", addrB, addrA), web("chatgpt", addrB, addrA)},
			counts{Severe: 3}, done{Applicable: 3, Complete: 3}, "系统默认 · IPv4 · 3 站地址一致", nil},
		{"B exits differ and are all allowed", diagSites, []DiagObservation{
			web("routecheck", addrA, addrA), web("claude", addrB, addrB), web("chatgpt", addrC, addrC)},
			counts{OK: 3}, done{Applicable: 3, Complete: 3}, "系统默认 · IPv4 · 3 站地址存在差异", nil},
		{"C no allowed set", diagSites, []DiagObservation{web("routecheck", addrA), web("claude", addrB), web("chatgpt", addrC)},
			counts{Unknown: 3}, done{Applicable: 3, Complete: 3}, "系统默认 · IPv4 · 3 站地址存在差异", nil},
		{"D meeting and short connections", one, []DiagObservation{
			obs("c1", "conn", diagPartial, func(o *DiagObservation) { o.Attribution = attributionCandidate }),
			obs("c2", "conn", diagPartial, func(o *DiagObservation) { o.Attribution = attributionCandidate })},
			counts{Unknown: 2}, done{Applicable: 2, Partial: 2}, "不足以对照", nil},
		{"E exclusive set, extra IPv6", one, []DiagObservation{v6(diagComplete, true, false, "2001:db8::42")},
			counts{Severe: 1}, done{Applicable: 1, Complete: 1}, "不足以对照", map[string]string{"v6": "severe"}},
		{"E IPv4 requirement, extra IPv6", one, []DiagObservation{v6(diagComplete, false, false, "2001:db8::42")},
			counts{Hint: 1}, done{Applicable: 1, Complete: 1}, "不足以对照", map[string]string{"v6": "hint"}},
		{"F no browser channel", one, []DiagObservation{
			obs("native", "stun", diagComplete, remote(addrA, addrA)), obs("chrome", "ice", diagUnverified, browser)},
			counts{OK: 1, Unknown: 1}, done{Applicable: 2, Complete: 1, Unverified: 1}, "不足以对照", map[string]string{"chrome": "unknown"}},
		{"two answers and one timeout", diagSites, []DiagObservation{
			web("routecheck", addrA, addrA), web("claude", addrA, addrA), {ID: "http-chatgpt", Site: "chatgpt", Channel: "http", Status: diagFailed, Reason: "超时"}},
			counts{OK: 2, Unknown: 1}, done{Applicable: 3, Complete: 2, Failed: 1}, "系统默认 · IPv4 · 2 站地址一致，1 站无结果", nil},
	} {
		items, _, s := syntheticEvaluator().evaluate(c.in, c.sites)
		if s.Conformance != c.counts || s.Completeness != c.done || strings.Join(s.Consistency, ";") != c.consistency {
			t.Errorf("%s: %+v %+v %v", c.name, s.Conformance, s.Completeness, s.Consistency)
		}
		got := map[string]string{}
		for _, it := range items {
			if _, want := c.verdicts[it.ID]; want {
				got[it.ID] = it.Verdict
			}
		}
		if c.verdicts != nil && !maps.Equal(got, c.verdicts) {
			t.Errorf("%s verdicts: %v", c.name, got)
		}
		if s.Conformance.Unknown+s.Conformance.Severe+s.Conformance.Warn > 0 && s.Headline == "已测项未见违规" {
			t.Errorf("%s reads as all clear: %s", c.name, s.Headline)
		}
	}
}

func TestDiagSeverityNeedsRemoteConfirmedPublicViolation(t *testing.T) {
	for name, edit := range map[string]func(*DiagObservation){
		"local address": func(o *DiagObservation) { o.Evidence = evidenceLocal },
		"candidate":     func(o *DiagObservation) { o.Attribution = attributionCandidate },
		"private":       func(o *DiagObservation) { o.Address = "10.0.0.1" },
		"connection":    func(o *DiagObservation) { o.Channel = "conn" },
		"dns":           func(o *DiagObservation) { o.Channel = "dns" },
		"failed":        func(o *DiagObservation) { o.Status = diagFailed },
	} {
		o := web("claude", addrB, addrA)
		edit(&o)
		if items, _, _ := syntheticEvaluator().evaluate([]DiagObservation{o}, diagSites); items[0].Verdict == verdictSevere {
			t.Errorf("%s was severe", name)
		}
	}
}

func TestDiagMatrix(t *testing.T) {
	_, rows, _ := syntheticEvaluator().evaluate([]DiagObservation{web("routecheck", addrA), web("claude", addrB)}, []string{"routecheck", "claude"})
	if len(rows) != 14 {
		t.Fatalf("rows=%d", len(rows))
	}
	if rows[0].Differs != "differs" || rows[0].Cells[2].State != diagUnselected || rows[1].Differs != "insufficient" || rows[1].Cells[0].Text != "未提供" {
		t.Fatalf("%+v %+v", rows[0], rows[1])
	}
}

func record(id, start, extra string) string {
	if id != "" {
		id = "secret-id-" + id
	}
	return fmt.Sprintf(`{"id":%q,"start":%q,"chains":["secret-node","secret-group"],"rule":"Match","rulePayload":"secret-payload","metadata":{%s}}`, id, start, extra)
}

func sampleOf(t *testing.T, requested, responded time.Time, records ...string) diagSample {
	t.Helper()
	var data []json.RawMessage
	if err := json.Unmarshal([]byte("["+strings.Join(records, ",")+"]"), &data); err != nil {
		t.Fatal(err)
	}
	fp := diagFingerprint{"n", "c", "s", "rule", "开启"}
	s := diagSample{requested: requested, responded: responded, before: fp, after: fp, read: true, listed: true}
	s.conns, s.bad = parseConnections(data)
	return s
}

func TestDiagAssociation(t *testing.T) {
	t0 := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(s int) string { return t0.Add(time.Duration(s) * time.Second).Format(time.RFC3339Nano) }
	const chrome = `"processPath":"/Users/synthetic-user/Apps/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"`
	udp := `"network":"udp","host":"","destinationPort":"3478","destinationIP":"203.0.113.77","sourceIP":"10.9.8.7","sourcePort":50001,` + chrome
	base := sampleOf(t, t0.Add(10*time.Second), t0.Add(11*time.Second),
		record("old", at(1), udp),
		record("reused", at(2), udp),
		record("gone", at(3), `"network":"tcp","host":"claude.ai","destinationPort":"443"`),
	)
	current := sampleOf(t, t0.Add(20*time.Second), t0.Add(21*time.Second),
		record("old", at(1), udp),
		record("reused", at(15), udp),
		record("fresh", at(15), udp),
		record("inside", "2030-01-01T00:00:10.5Z", udp),
		record("early", at(4), udp),
		record("later", at(30), udp),
		record("nostart", "", `"network":"udp","destinationPort":19302,"process":"com.apple.WebKit.Networking"`),
		record("other", at(15), `"network":"udp","host":"meeting.example","destinationPort":"3478"`),
		record("unrelated", at(15), `"network":"tcp","host":"private.example","destinationPort":"443"`),
		record("noproc", at(15), `"network":"udp","sniffHost":"","destinationPort":"19302"`),
		`"not an object"`, `{"id":"x"}`,
	)
	a := associate(base, current, []string{"claude"}, "claude", "chrome")
	// Codes follow the order of first appearance: the second snapshot, then the first.
	const (
		old, reused, fresh, inside, early = "连接 01", "连接 02", "连接 03", "连接 04", "连接 05"
		later, nostart, other, noproc     = "连接 06", "连接 07", "连接 08", "连接 09"
		gone                              = "连接 10"
	)
	got := map[string][]string{}
	for _, c := range a.list {
		got[c.ID] = append(got[c.ID], c.Age)
	}
	want := map[string][]string{
		old: {ageExisting}, reused: {ageConflict, ageConflict}, fresh: {ageNew}, inside: {ageUnknown},
		early: {ageUnknown}, later: {ageUnknown}, nostart: {ageUnknown}, other: {ageNew}, noproc: {ageNew}, gone: {ageBaseline},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if a.others != [2]int{0, 1} || a.bad != 2 || a.udp[0]["3478"] != 2 || a.udp[1]["3478"] != 7 || a.udp[1]["19302"] != 2 {
		t.Fatalf("others=%v bad=%d udp=%v", a.others, a.bad, a.udp)
	}
	byID := map[string]DiagConnection{}
	for _, c := range a.list {
		byID[c.ID] = c
	}
	// Both same-process records stay candidates; neither is picked as the match.
	for _, id := range []string{old, fresh} {
		if c := byID[id]; c.Attribution != attributionCandidate || c.Host != "空" || c.Process != "Google Chrome.app › Google Chrome Helper" {
			t.Fatalf("%+v", c)
		}
	}
	if byID[nostart].Attribution != attributionNone || byID[noproc].Attribution != attributionNone || byID[nostart].Host != "未提供" ||
		byID[noproc].Process != "未提供" || byID[noproc].Host != "空" || byID[other].Host != "其他域名（已隐去）" ||
		byID[later].Start != "无法识别" || byID[nostart].Start != "空" ||
		!slices.Equal(byID[old].Chain, []string{"链路项 01", "链路项 02"}) || !slices.Equal(byID[gone].Chain, byID[old].Chain) {
		t.Fatalf("%+v %+v %+v", byID[nostart], byID[noproc], byID[old])
	}
	raw, _ := json.Marshal(a.list)
	for _, secret := range []string{"synthetic-user", "10.9.8.7", "203.0.113.77", "private.example", "meeting.example", "secret-", "Frameworks"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("leaked %s: %s", secret, raw)
		}
	}

	changed := current
	changed.before.Selection, changed.after.Selection = "t", "t"
	list := associate(base, changed, []string{"claude"}, "claude", "chrome").list
	first := 0
	for _, c := range list {
		if c.Age != ageChanged && c.Age != ageConflict {
			t.Fatalf("compared across contexts: %+v", c)
		}
		// Every record keeps the context of the snapshot that saw it.
		if want := map[int]string{1: "s", 2: "t"}[c.Snapshot]; c.Binding.SelectionFP != want {
			t.Fatalf("relabelled: %+v", c)
		}
		if c.Snapshot == 1 {
			first++
		}
	}
	if first != len(base.conns) {
		t.Fatalf("baseline records folded across contexts: %d", first)
	}
	changed.after.Selection = "u"
	for _, c := range associate(base, changed, nil, "claude", "chrome").list {
		if c.Snapshot == 2 && c.Binding.SelectionFP != duringSample {
			t.Fatalf("picked one end: %+v", c)
		}
	}

	var many []string
	for i := range diagConnectionLimit + 7 {
		many = append(many, record(fmt.Sprint(i), at(1), udp))
	}
	a = associate(diagSample{}, sampleOf(t, t0, t0, many...), nil, "claude", "none")
	if len(a.list) != diagConnectionLimit || a.truncated != 7 || a.udp[1]["3478"] != diagConnectionLimit+7 {
		t.Fatalf("len=%d truncated=%d udp=%v", len(a.list), a.truncated, a.udp)
	}
}

// Missing or invalid identifiers never become "new" or "only in the baseline",
// and a record that stops matching keeps its history.
func TestDiagDegradedRecords(t *testing.T) {
	t0 := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	at := t0.Add(time.Second).Format(time.RFC3339Nano)
	const udp = `"network":"udp","destinationPort":"3478"`
	two := func(base, current string) []DiagConnection {
		return associate(sampleOf(t, t0.Add(10*time.Second), t0.Add(11*time.Second), base),
			sampleOf(t, t0.Add(20*time.Second), t0.Add(21*time.Second), current), []string{"claude"}, "claude", "none").list
	}
	for name, c := range map[string]struct{ base, current string }{
		"no id":                  {record("", at, udp), record("", at, udp)},
		"baseline lacks a start": {record("a", "", udp), record("a", at, udp)},
		"unparsable start":       {record("a", "yesterday", udp), record("a", "yesterday", udp)},
		"start in the future":    {record("a", "2099-01-01T00:00:00Z", udp), record("a", "2099-01-01T00:00:00Z", udp)},
		"ancient start":          {record("a", "0001-01-01T00:00:00Z", udp), record("a", "0001-01-01T00:00:00Z", udp)},
		"start inside baseline":  {record("a", "2030-01-01T00:00:10.5Z", udp), record("b", "2030-01-01T00:00:10.5Z", udp)},
	} {
		for _, got := range two(c.base, c.current) {
			if got.Age != ageUnknown && got.Age != ageConflict {
				t.Errorf("%s: %+v", name, got)
			}
		}
	}
	claude := record("a", at, `"network":"tcp","host":"claude.ai","destinationPort":"443"`)
	list := two(claude, record("a", at, `"network":"tcp","host":"","destinationPort":"443"`))
	if len(list) != 1 || list[0].Snapshot != 1 || list[0].Age != ageAltered || list[0].Host != "claude.ai" {
		t.Fatalf("history dropped: %+v", list)
	}
	if list = two(claude, claude); len(list) != 1 || list[0].Age != ageExisting {
		t.Fatalf("%+v", list)
	}
}

func TestDiagUnknownAllowedSet(t *testing.T) {
	for name, allow := range map[string][]string{
		"empty": nil, "invalid": {"not-an-address"}, "partly invalid": {addrA, "x"}, "mapped prefix": {"::ffff:0.0.0.0/96"},
	} {
		for _, address := range []string{addrA, addrB} {
			o := web("claude", address, allow...)
			o.Expect.Exclusive = true
			if items, _, _ := syntheticEvaluator().evaluate([]DiagObservation{o}, diagSites); items[0].Verdict != verdictUnknown {
				t.Errorf("%s %s: %s", name, address, items[0].Verdict)
			}
		}
	}
	o := web("claude", addrB, "198.51.100.0/24")
	o.Expect.Exclusive = true
	if items, _, _ := syntheticEvaluator().evaluate([]DiagObservation{o}, diagSites); items[0].Verdict != verdictSevere {
		t.Fatal("a valid exclusive set must still judge")
	}
}

func TestDiagComparisonContext(t *testing.T) {
	for name, edit := range map[string]func(*DiagObservation){
		"other line":      func(o *DiagObservation) { o.Binding.Line = "线路 B" },
		"other instance":  func(o *DiagObservation) { o.Binding.Instance = "实例 2" },
		"unknown subject": func(o *DiagObservation) { o.Binding.Subject = unknownValue },
		"local evidence":  func(o *DiagObservation) { o.Evidence = evidenceLocal },
		"other selection": func(o *DiagObservation) { o.Binding.SelectionFP = "t" },
		"no network":      func(o *DiagObservation) { o.Binding.NetworkFP = unknownValue },
	} {
		other := web("claude", addrA)
		edit(&other)
		_, rows, s := syntheticEvaluator().evaluate([]DiagObservation{web("routecheck", addrA), other}, diagSites)
		if s.Consistency[0] != "不足以对照" || rows[0].Differs != "insufficient" {
			t.Errorf("%s compared: %v %s", name, s.Consistency, rows[0].Differs)
		}
	}
	// Two sites sharing one unusable value are not thereby consistent.
	for name, edit := range map[string]func(*DiagObservation){
		"not an address": func(o *DiagObservation) { o.Address = "same-text" },
		"private":        func(o *DiagObservation) { o.Address = "10.0.0.1" },
		"loopback":       func(o *DiagObservation) { o.Address = "127.0.0.1" },
		"zoned":          func(o *DiagObservation) { o.Address = "2001:db8::1%en0" },
		"no source":      func(o *DiagObservation) { o.Source = "" },
		"bad source":     func(o *DiagObservation) { o.Source = "guess" },
		"wrong family":   func(o *DiagObservation) { o.Family = "IPv6" },
		"no round":       func(o *DiagObservation) { o.Binding.Round = 0 },
		"not provided":   func(o *DiagObservation) { o.Binding.Line = notProvided },
		"changed":        func(o *DiagObservation) { o.Binding.ConfigFP = duringSample },
		"not http":       func(o *DiagObservation) { o.Channel = "ice" },
		"not a site":     func(o *DiagObservation) { o.Site = "other" },
		"partial":        func(o *DiagObservation) { o.Status = diagPartial },
	} {
		a, b := web("routecheck", addrA), web("claude", addrA)
		edit(&a)
		edit(&b)
		_, rows, s := syntheticEvaluator().evaluate([]DiagObservation{a, b}, []string{"routecheck", "claude", "other"})
		if len(s.Consistency) != 1 || s.Consistency[0] != "不足以对照" {
			t.Errorf("%s compared: %v", name, s.Consistency)
		}
		for _, row := range rows {
			if row.Differs != "insufficient" {
				t.Errorf("%s matrix %s: %s", name, row.Name, row.Differs)
			}
		}
	}
	// An unusable result is no result, not a result of another kind.
	bad := web("chatgpt", "10.0.0.1")
	if _, _, s := syntheticEvaluator().evaluate([]DiagObservation{web("routecheck", addrA), web("claude", addrA), bad}, diagSites); s.Consistency[0] != "系统默认 · IPv4 · 2 站地址一致，1 站无结果" {
		t.Fatalf("%v", s.Consistency)
	}
	// One address in two spellings, and a field that contradicts it.
	mapped, claimed := web("claude", "::ffff:"+addrA), web("routecheck", addrA)
	claimed.Fields = map[string]string{"公网 IP": addrB, "IP 协议": "IPv6"}
	mapped.Fields["IP 协议"] = "IPv4"
	_, same, s := syntheticEvaluator().evaluate([]DiagObservation{claimed, mapped}, []string{"routecheck", "claude"})
	if s.Consistency[0] != "系统默认 · IPv4 · 2 站地址一致" || same[0].Differs != "same" || same[1].Differs != "same" ||
		same[0].Cells[0].Text != addrA || same[0].Cells[1].Text != addrA || same[1].Cells[0].Text != "IPv4" {
		t.Fatalf("%v %+v %+v", s.Consistency, same[0], same[1])
	}
	// An unknown allowed set leaves valid addresses comparable.
	_, _, s = syntheticEvaluator().evaluate([]DiagObservation{web("routecheck", addrA), web("claude", addrB)}, []string{"routecheck", "claude"})
	if s.Consistency[0] != "系统默认 · IPv4 · 2 站地址存在差异" || s.Conformance.Unknown != 2 {
		t.Fatalf("%+v", s)
	}
	// Two answers from one site are both kept, in the summary and the matrix.
	_, rows, s := syntheticEvaluator().evaluate([]DiagObservation{web("claude", addrB), web("claude", addrA), web("routecheck", addrA)}, diagSites)
	if s.Consistency[0] != "系统默认 · IPv4 · 2 站地址存在差异（同站出现多个地址），1 站无结果" ||
		rows[0].Differs != "differs" || rows[0].Cells[1].Text != addrB+" / "+addrA {
		t.Fatalf("%v %+v", s.Consistency, rows[0])
	}
}

type fakeKernel struct {
	mu    sync.Mutex
	paths []string
	reply map[string]string
	fail  error
	// failAfter, when set, fails every read past that count.
	failAfter int
	// gate blocks every read until closed or the round is cancelled.
	gate    chan struct{}
	entered chan struct{}
	ignore  bool // keep blocking after cancellation, to produce a late result
}

func newFakeKernel() *fakeKernel {
	return &fakeKernel{entered: make(chan struct{}, 64), reply: map[string]string{
		"configs":     `{"mode":"rule","tun":{"enable":true}}`,
		"rules":       `{"rules":[{"type":"Match","payload":"secret-payload","proxy":"group"}]}`,
		"proxies":     `{"proxies":{"group":{"now":"node","type":"Selector","password":"secret-credential"}}}`,
		"connections": `{"connections":[` + record("one", "2030-01-01T00:00:00Z", `"network":"tcp","host":"claude.ai","destinationPort":"443","sourceIP":"10.9.8.7","processPath":"/Users/synthetic-user/x/Claude.app/Contents/MacOS/Claude"`) + `]}`,
	}}
}

func (k *fakeKernel) get(ctx context.Context, _, path string, out any) error {
	k.mu.Lock()
	k.paths = append(k.paths, path)
	gate, ignore, fail, reply := k.gate, k.ignore, k.fail, k.reply[path]
	if k.failAfter > 0 && len(k.paths) > k.failAfter {
		fail = errors.New("synthetic-error-detail")
	}
	k.mu.Unlock()
	if gate != nil {
		k.entered <- struct{}{}
		if ignore {
			<-gate
		} else {
			select {
			case <-gate:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	if fail != nil {
		return fail
	}
	return json.Unmarshal([]byte(reply), out)
}

func (k *fakeKernel) set(edit func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	edit()
}

func fakeDiagnostics(k *fakeKernel) *Diagnostics {
	return &Diagnostics{
		paths:   func(context.Context) (string, string, string, error) { return "core", "profile", "socket", nil },
		get:     k.get,
		network: func() ([]string, error) { return []string{"10.9.8.7/24"}, nil },
		wait:    func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
		now:     time.Now,
		timeout: time.Minute,
	}
}

func consent() DiagRequest {
	return DiagRequest{Consent: true, Client: "claude", Source: "system", Line: "current", Browser: "chrome", Sites: []string{"routecheck", "claude", "chatgpt"}}
}

func settle(t *testing.T, d *Diagnostics) DiagState {
	t.Helper()
	d.active.Wait()
	return d.State()
}

func TestDiagRound(t *testing.T) {
	k := newFakeKernel()
	d := fakeDiagnostics(k)
	if _, err := d.Start(consent()); err != nil {
		t.Fatal(err)
	}
	state := settle(t, d)
	r := state.Report
	if state.Status != "completed" || r == nil || r.Summary.Conformance.Severe != 0 || r.Summary.Conformance.OK != 0 {
		t.Fatalf("%+v %+v", state, r)
	}
	if r.Summary.Completeness.Unverified != 0 || r.Summary.Completeness.Applicable != 4 || !r.Context.Comparable || r.Summary.Consistency[0] != "不足以对照" || len(r.Matrix) != 14 {
		t.Fatalf("%+v %+v", r.Summary, r.Context)
	}
	for _, path := range k.paths {
		if !slices.Contains([]string{"configs", "rules", "proxies", "connections"}, path) {
			t.Fatalf("read %s", path)
		}
	}
	raw, _ := json.Marshal(state)
	for _, secret := range []string{"synthetic-user", "10.9.8.7", "secret-payload", "secret-credential", "socket", "profile"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("leaked %s", secret)
		}
	}

	// A selection change between the two snapshots stops age claims.
	var reads int
	d.wait = func(context.Context, time.Duration) error {
		k.set(func() { k.reply["proxies"] = `{"proxies":{"group":{"now":"other","type":"Selector"}}}`; reads++ })
		return nil
	}
	d.Start(consent())
	r = settle(t, d).Report
	if reads != 1 || r.Context.Comparable || r.Context.SelectionFP != acrossSamples || r.Connections[0].Age != ageChanged ||
		r.Connections[0].Binding.SelectionFP == r.Connections[1].Binding.SelectionFP {
		t.Fatalf("%+v %+v", r.Context, r.Connections)
	}
}

func TestDiagAdmission(t *testing.T) {
	// The zero value must never fall through to this machine.
	if _, err := new(Diagnostics).Start(consent()); err == nil {
		t.Fatal("unset dependencies were accepted")
	}
	k := newFakeKernel()
	d := fakeDiagnostics(k)
	for name, edit := range map[string]func(*DiagRequest){
		"consent": func(r *DiagRequest) { r.Consent = false },
		"client":  func(r *DiagRequest) { r.Client = "/bin/sh" },
		"source":  func(r *DiagRequest) { r.Source = "browser" },
		"line":    func(r *DiagRequest) { r.Line = "specified" },
		"browser": func(r *DiagRequest) { r.Browser = "" },
		"site":    func(r *DiagRequest) { r.Sites = []string{"https://example.com"} },
		"twice":   func(r *DiagRequest) { r.Sites = []string{"claude", "claude"} },
		"none":    func(r *DiagRequest) { r.Sites = nil },
	} {
		req := consent()
		edit(&req)
		if _, err := d.Start(req); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	d.State()
	if len(k.paths) != 0 {
		t.Fatalf("read before consent: %v", k.paths)
	}
	var exported []string
	for m := range reflect.TypeOf(d).Methods() {
		exported = append(exported, m.Name)
	}
	if !slices.Equal(exported, []string{"Cancel", "Revoke", "Start", "State"}) {
		t.Fatalf("page can call %v", exported)
	}
}

func TestDiagCancelLateAndShutdown(t *testing.T) {
	k := newFakeKernel()
	d := fakeDiagnostics(k)
	d.Start(consent())
	first := settle(t, d).Report

	gate := make(chan struct{})
	k.set(func() { k.gate, k.ignore = gate, true })
	running, _ := d.Start(consent())
	<-k.entered
	if _, err := d.Start(consent()); err == nil {
		t.Fatal("concurrent round admitted")
	}
	if s := d.Cancel(running.Round - 1); !s.Running {
		t.Fatal("stale cancel stopped the round")
	}
	if s := d.Cancel(running.Round); s.Running || s.Status != "cancelled" || s.Report != first {
		t.Fatalf("%+v", s)
	}
	k.set(func() { k.gate = nil })
	d.Start(consent())
	var newer *DiagReport
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if s := d.State(); !s.Running {
			newer = s.Report
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("third round stuck")
		}
	}
	close(gate)
	if s := settle(t, d); s.Report != newer || newer.Round != 3 || s.Status != "completed" {
		t.Fatalf("late round overwrote: %+v", s)
	}

	gate = make(chan struct{})
	k.set(func() { k.gate, k.ignore = gate, false })
	d.Start(consent())
	<-k.entered
	if s := d.Revoke(); s.Running || s.Report != nil {
		t.Fatalf("%+v", s)
	}
	if s := settle(t, d); s.Report != nil || s.Status != "idle" {
		t.Fatalf("revoked round returned: %+v", s)
	}
	d.Start(consent())
	<-k.entered
	d.shutdown()
	if s := d.State(); s.Running || s.Report != nil {
		t.Fatalf("%+v", s)
	}
	if _, err := d.Start(consent()); err == nil {
		t.Fatal("started after quit")
	}
}

// A round in any outcome leaves the basic check's authorization and receipts
// exactly as they were.
func TestDiagLeavesServiceAlone(t *testing.T) {
	origProbe, origLoad := probeFn, loadSourceFn
	t.Cleanup(func() { probeFn, loadSourceFn = origProbe, origLoad })
	s := fixture(t)
	loadSourceFn = func(context.Context) (*source, error) { return s, nil }
	probeFn = func(context.Context, *source, Node) Measure {
		return Measure{Country: "US", IP: "198.51.100.2", Total: 100}
	}
	v := &Service{dir: t.TempDir(), source: s, approvals: map[string]approval{}, baseline: []Plan{}}
	v.ctx, v.cancel = context.WithCancel(t.Context())
	t.Cleanup(v.cancel)
	plan := Plan{"Claude", "示例-美国出口", []Condition{{"出口地区", "US"}}}
	report, err := v.Check(plan)
	if err != nil || !report.Pass {
		t.Fatalf("%v %+v", err, report)
	}
	epoch, approvals := v.epoch, maps.Clone(v.approvals)

	k := newFakeKernel()
	d := fakeDiagnostics(k)
	d.Start(consent())
	if got := settle(t, d).Status; got != "completed" {
		t.Fatal(got)
	}
	k.set(func() { k.fail = errors.New("合成失败") })
	d.Start(consent())
	if state := settle(t, d); state.Status != "failed" || state.Report == nil {
		t.Fatalf("%+v", state)
	}
	k.set(func() { k.fail, k.gate = nil, make(chan struct{}) })
	d.timeout = time.Millisecond
	d.Start(consent())
	if state := settle(t, d); state.Status != "timeout" || state.Report == nil {
		t.Fatalf("%+v", state)
	}
	d.timeout = time.Minute
	// Drop the signal left by the timed out round before waiting on a new one.
	for len(k.entered) > 0 {
		<-k.entered
	}
	gate := make(chan struct{})
	k.set(func() { k.gate, k.ignore = gate, true })
	running, _ := d.Start(consent())
	<-k.entered
	if _, err := d.Start(consent()); err == nil {
		t.Fatal("concurrent round admitted")
	}
	d.Cancel(running.Round)
	close(gate) // the cancelled round answers late
	if state := settle(t, d); state.Status != "cancelled" {
		t.Fatalf("%+v", state)
	}
	k.set(func() { k.gate, k.ignore = nil, false })
	sent := probing(newFakeKernel(), &fakeSites{})
	if state := run(t, sent, external()); state.Status != "completed" {
		t.Fatal(state.Status)
	}
	sent.Revoke()
	sent.shutdown()
	d.Revoke()
	d.shutdown()

	if v.epoch != epoch || v.source != s || !maps.EqualFunc(v.approvals, approvals, func(a, b approval) bool { return a.token == b.token && a.when.Equal(b.when) }) || v.ctx.Err() != nil {
		t.Fatalf("service changed: epoch %d→%d", epoch, v.epoch)
	}
	if _, err := v.Apply([]Request{{Plan: plan, Receipt: report.Receipt}}); err != nil {
		t.Fatalf("receipt no longer applies: %v", err)
	}
}

func TestDiagPageEmbedded(t *testing.T) {
	out := renderPage("ICON")
	for _, want := range []string{`id="diagNav"`, `id="diagView"`, "function renderDiagnostics", ".diagCard"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s", want)
		}
	}
	if strings.Contains(strings.ToLower(diagnosticsScript), "</script>") || strings.Contains(strings.ToLower(diagnosticsStyle), "</style>") {
		t.Fatal("embedded asset closes its tag")
	}
}

func round(t *testing.T, d *Diagnostics) DiagState {
	t.Helper()
	if _, err := d.Start(consent()); err != nil {
		t.Fatal(err)
	}
	return settle(t, d)
}

func item(t *testing.T, r *DiagReport, id string) DiagItem {
	t.Helper()
	for _, it := range r.Items {
		if it.ID == id {
			return it
		}
	}
	t.Fatalf("no item %s", id)
	return DiagItem{}
}

// Absent, null or mistyped fields are unknown, never "off", "none" or "unchanged".
func TestDiagDegradedReplies(t *testing.T) {
	all := func(body string) map[string]string {
		return map[string]string{"configs": body, "rules": body, "proxies": body, "connections": body}
	}
	for name, edit := range map[string]map[string]string{
		"empty objects": all(`{}`),
		"null bodies":   all(`null`),
		"null fields": {"configs": `{"mode":null,"tun":{"enable":null}}`, "rules": `{"rules":null}`,
			"proxies": `{"proxies":null}`, "connections": `{"connections":null}`},
		"wrong types": {"configs": `{"mode":5,"tun":"on"}`, "rules": `{"rules":{}}`,
			"proxies": `{"proxies":[]}`, "connections": `{"connections":{}}`},
		"empty entries": {"configs": `{"mode":"","tun":{}}`, "rules": `{"rules":[{}]}`,
			"proxies": `{"proxies":{"group":null}}`, "connections": `{}`},
	} {
		k := newFakeKernel()
		maps.Copy(k.reply, edit)
		r := round(t, fakeDiagnostics(k)).Report
		if r == nil || r.Context.Comparable || r.Context.Tun != "未提供" || r.Context.Mode != "未提供" ||
			r.Context.ConfigFP != unknownValue || r.Context.SelectionFP != unknownValue {
			t.Fatalf("%s: %+v", name, r)
		}
		for _, id := range []string{"snapshot-1", "snapshot-2"} {
			if it := item(t, r, id); it.Status != diagPartial || !strings.Contains(it.Runtime.Text, "未提供") {
				t.Fatalf("%s %s: %+v", name, id, it)
			}
		}
		if it := item(t, r, "udp-3478"); it.Status != diagUnverified {
			t.Fatalf("%s: %+v", name, it)
		}
	}
	// A real empty list is a valid answer.
	k := newFakeKernel()
	k.reply["connections"] = `{"connections":[]}`
	r := round(t, fakeDiagnostics(k)).Report
	if !r.Context.Comparable || item(t, r, "snapshot-1").Status != diagComplete {
		t.Fatalf("%+v", r.Context)
	}
	// No usable interface list: the network is unknown, not unchanged.
	for _, network := range []func() ([]string, error){
		func() ([]string, error) { return nil, nil },
		func() ([]string, error) { return nil, errors.New("synthetic") },
	} {
		d := fakeDiagnostics(newFakeKernel())
		d.network = network
		if r := round(t, d).Report; r.Context.Comparable || r.Context.NetworkFP != unknownValue {
			t.Fatalf("%+v", r.Context)
		}
	}
	// Capabilities this build lacks are shown as unverified and not counted.
	r = round(t, fakeDiagnostics(newFakeKernel())).Report
	for _, id := range []string{"dns-system", "dns-clash", "dns-browser", "ice-chrome", "ice-safari", "stun-native", "environment"} {
		if it := item(t, r, id); it.Status != diagUnverified || !it.Unwired || it.Result.Text != "首期未接入" {
			t.Fatalf("%+v", it)
		}
	}
	// Two snapshots and two UDP ports; sites without a grant are not counted.
	if r.Summary.Completeness.Applicable != 4 {
		t.Fatalf("%+v", r.Summary.Completeness)
	}
}

// One baseline sample is seven reads; failures after it keep what was obtained.
func TestDiagSecondSnapshotFailure(t *testing.T) {
	for name, c := range map[string]struct{ after, second int }{
		"first read": {7, 0}, "connections": {10, 0}, "closing fingerprint": {11, 1},
	} {
		k := newFakeKernel()
		k.failAfter = c.after
		state := round(t, fakeDiagnostics(k))
		r := state.Report
		if state.Status != "failed" || r == nil || !r.Partial || r.Round != state.Round || r.Context.Comparable {
			t.Fatalf("%s: %+v", name, state)
		}
		if item(t, r, "snapshot-2").Status != diagFailed || r.Summary.Completeness.Failed != 1 || item(t, r, "snapshot-1").Status != diagComplete {
			t.Fatalf("%s: %+v", name, r.Summary)
		}
		second := 0
		for _, conn := range r.Connections {
			if conn.Age != ageChanged {
				t.Fatalf("%s: %+v", name, conn)
			}
			if conn.Snapshot == 2 {
				second++
			}
		}
		if len(r.Connections) != 1+c.second || second != c.second {
			t.Fatalf("%s: %+v", name, r.Connections)
		}
		raw, _ := json.Marshal(state)
		if strings.Contains(string(raw), "synthetic-error-detail") {
			t.Fatalf("%s leaked the transport error", name)
		}
	}
	// A deadline during the observation window.
	k := newFakeKernel()
	d := fakeDiagnostics(k)
	d.timeout = 50 * time.Millisecond
	d.wait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	state := round(t, d)
	if state.Status != "timeout" || state.Report == nil || !state.Report.Partial || item(t, state.Report, "snapshot-2").Reason != "第二次快照超时" {
		t.Fatalf("%+v", state)
	}
	// A failed baseline keeps the previous report untouched.
	previous := state.Report
	k.set(func() { k.fail = errors.New("x") })
	d.timeout = time.Minute
	if state = round(t, d); state.Status != "failed" || state.Report != previous {
		t.Fatalf("%+v", state)
	}
	// Cancelling after the baseline discards the round.
	k.set(func() { k.fail = nil })
	entered := make(chan struct{})
	d.wait = func(ctx context.Context, _ time.Duration) error { close(entered); <-ctx.Done(); return ctx.Err() }
	running, _ := d.Start(consent())
	<-entered
	d.Cancel(running.Round)
	if state = settle(t, d); state.Status != "cancelled" || state.Report != previous {
		t.Fatalf("%+v", state)
	}
}

// The message claims a previous report only while there is one to keep.
func TestDiagEndMessages(t *testing.T) {
	k := newFakeKernel()
	d := fakeDiagnostics(k)
	expect := func(step string, s DiagState, status, message string, report *DiagReport) {
		t.Helper()
		if s.Running || s.Status != status || s.Message != message || s.Report != report {
			t.Fatalf("%s: %q %q report=%p want %p", step, s.Status, s.Message, s.Report, report)
		}
	}
	// A cancelled, a failed and a timed out round, none of which yields a report.
	unreported := func(kept string, previous *DiagReport) {
		t.Helper()
		gate := make(chan struct{})
		k.set(func() { k.gate, k.ignore, k.entered = gate, true, make(chan struct{}, 64) })
		running, _ := d.Start(consent())
		<-k.entered
		if s := d.Cancel(running.Round - 1); !s.Running || s.Message != "" {
			t.Fatalf("stale cancel: %+v", s)
		}
		expect("cancel", d.Cancel(running.Round), "cancelled", "已取消，"+kept, previous)
		close(gate)
		expect("late result", settle(t, d), "cancelled", "已取消，"+kept, previous)

		k.set(func() { k.gate, k.fail = nil, errors.New("x") })
		expect("failure", round(t, d), "failed", "无法读取本机内核接口，"+kept, previous)

		k.set(func() { k.gate, k.ignore, k.fail = make(chan struct{}), false, nil })
		d.timeout = 20 * time.Millisecond
		expect("timeout", round(t, d), "timeout", "本机接口超时，"+kept, previous)
		d.timeout = time.Minute
		k.set(func() { k.gate = nil })
	}
	// A failing second snapshot yields a partial report that replaces any previous one.
	partial := func(step, status, message string, previous *DiagReport) *DiagReport {
		t.Helper()
		s := round(t, d)
		if s.Report == nil || s.Report == previous || !s.Report.Partial {
			t.Fatalf("%s: %+v", step, s)
		}
		expect(step, s, status, message, s.Report)
		return s.Report
	}
	unreported("本轮没有生成报告", nil)
	k.set(func() { k.failAfter = len(k.paths) + 7 })
	first := partial("first partial", "failed", "无法读取本机内核接口，本轮为部分报告", nil)
	k.set(func() { k.failAfter = 0 })
	unreported("保留上一份报告", first)
	d.timeout = 50 * time.Millisecond
	d.wait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	partial("partial over partial", "timeout", "本机接口超时，本轮为部分报告", first)
	d.timeout = time.Minute
	d.wait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	d.Revoke()
	unreported("本轮没有生成报告", nil)
}

// A value that one side did not obtain is unknown there, never a change.
func TestDiagAcrossSnapshots(t *testing.T) {
	for _, c := range []struct{ base, current, want string }{
		{"a", "a", "a"}, {"a", "b", acrossSamples},
		{"a", unknownValue, unknownValue}, {unknownValue, "a", unknownValue},
		{"a", notProvided, notProvided}, {notProvided, "a", notProvided},
		{duringSample, "a", duringSample}, {"a", duringSample, duringSample}, {unknownValue, duringSample, duringSample},
	} {
		if got := across(c.base, c.current, true); got != c.want {
			t.Errorf("%q %q: %q", c.base, c.current, got)
		}
	}
	check := func(name string, r *DiagReport, mode, tun, config, selection, network string) {
		t.Helper()
		got := r.Context
		if got.Comparable || got.Note == "" || got.Mode != mode || got.Tun != tun || got.ConfigFP != config && config != "" ||
			got.SelectionFP != selection && selection != "" || got.NetworkFP != network && network != "" {
			t.Fatalf("%s: %+v", name, got)
		}
		for _, id := range []string{"udp-3478", "udp-19302"} {
			b := item(t, r, id).Binding
			if b.ConfigFP != got.ConfigFP || b.SelectionFP != got.SelectionFP || b.NetworkFP != got.NetworkFP {
				t.Fatalf("%s %s disagrees with the summary: %+v %+v", name, id, b, got)
			}
		}
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), acrossSamples) {
			t.Fatalf("%s claims a change", name)
		}
	}
	// The closing fingerprint of the second snapshot fails.
	k := newFakeKernel()
	k.failAfter = 11
	check("closing fingerprint", round(t, fakeDiagnostics(k)).Report, notProvided, notProvided, unknownValue, unknownValue, unknownValue)
	// The interface list is unavailable for one snapshot only, on either side.
	for name, failing := range map[string][]int{"second network": {3, 4}, "first network": {1, 2}} {
		d := fakeDiagnostics(newFakeKernel())
		calls := 0
		d.network = func() ([]string, error) {
			calls++
			if slices.Contains(failing, calls) {
				return nil, errors.New("synthetic")
			}
			return []string{"10.9.8.7/24"}, nil
		}
		r := round(t, d).Report
		// Empty expectations accept the real fingerprints of the fields still read.
		check(name, r, "rule", "开启", "", "", unknownValue)
		if r.Context.ConfigFP == unknownValue || r.Context.SelectionFP == unknownValue {
			t.Fatalf("%s: %+v", name, r.Context)
		}
	}
}

// Every free-text field the kernel controls is coded, constrained or dropped.
func TestDiagRedaction(t *testing.T) {
	k := newFakeKernel()
	k.reply["configs"] = `{"mode":"secret-mode","tun":{"enable":true}}`
	k.reply["connections"] = `{"connections":[{"id":"secret-id","start":"secret-start","rule":"secret-rule","rulePayload":"secret-payload",
		"chains":["secret-node@203.0.113.9","secret-group",""],"metadata":{"network":"secret-net","type":"secret-type","inboundName":"secret-inbound",
		"host":"claude.ai","sniffHost":"secret-sniff.example","process":"secret-app","processPath":"/Users/secret-user/secret-dir/secret-app",
		"destinationIP":"secret-ip","destinationPort":"secret-port","sourcePort":"secret-source","sourceIP":"secret-src"}},
		{"id":"secret-id2","chains":[],"metadata":{"network":"udp","destinationPort":"3478","process":"secret-helper",
		"processPath":"/Applications/Claude.app/Contents/MacOS/secret-helper","rule":""}}]}`
	state := round(t, fakeDiagnostics(k))
	raw, _ := json.Marshal(state)
	if strings.Contains(string(raw), "secret") {
		t.Fatalf("leaked: %s", raw)
	}
	first, second := state.Report.Connections[0], state.Report.Connections[1]
	if first.Process != "其他应用" || first.Rule != "其他类型" || first.Network != "其他协议" || first.Start != "无法识别" ||
		first.Inbound != "其他类型 · 入口 01" || first.ID != "连接 01" || !slices.Equal(first.Chain, []string{"空", "链路项 01", "链路项 02"}) {
		t.Fatalf("%+v", first)
	}
	// Provided but empty stays apart from not provided.
	if second.Process != "Claude.app" || second.ChainNote != "链路为空" || second.Rule != "未提供" || second.Start != "未提供" {
		t.Fatalf("%+v", second)
	}
}

// Runs the page behaviour checks against a state produced by this backend, with
// hostile text in every field the kernel controls.
func TestDiagPageBehaviour(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	const hostile = `<img src=x onerror=alert(1)>`
	k := newFakeKernel()
	quoted, _ := json.Marshal(hostile)
	q := string(quoted)
	k.reply["connections"] = `{"connections":[{"id":` + q + `,"start":` + q + `,"rule":` + q + `,"chains":[` + q + `],"metadata":{"network":` + q +
		`,"host":"claude.ai","process":` + q + `,"inboundName":` + q + `,"sourcePort":` + q + `,"destinationPort":` + q + `}}]}`
	d := probing(k, &fakeSites{})
	d.Start(external())
	raw, err := json.Marshal(settle(t, d))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--test", "ui/diagnostics.test.js")
	cmd.Env = append(os.Environ(), "DIAG_STATE="+file)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
