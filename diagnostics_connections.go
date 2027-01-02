package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	clockMillis = "15:04:05.000"

	ageExisting = "基线已有"
	ageNew      = "基线后新建"
	ageUnknown  = "新旧未知"
	ageConflict = "同 ID 起始时间冲突"
	ageBaseline = "仅基线出现"
	ageChanged  = "上下文不可比较"
	ageAltered  = "信息变化（基线记录）"

	duringSample  = "采样期间变化"
	acrossSamples = "两次快照不一致"
	notProvided   = "未提供"
	unrecognised  = "无法识别"

	diagConnectionLimit = 50
)

// Only these hosts and UDP ports are relevant. Everything else is counted and
// dropped before it can cross into the page.
var diagSiteHosts = map[string][]string{
	"routecheck": {traceHost, checkHost},
	"claude":     {"claude.ai"},
	"chatgpt":    {"chatgpt.com"},
}
var diagUDPPorts = []string{"3478", "19302"}

var diagRelays = []string{"com.apple.WebKit.Networking"}

// ownLabel marks records this application made itself, so that a probe is never
// read as a client's connection.
const ownLabel = "RouteCheck（可能含本轮探测）"

func ownProcess(bundle, exe string) bool { return bundle == "RouteCheck.app" || exe == "RouteCheck" }

var diagClientBundles = map[string]string{"claude": "Claude.app", "codex": "Codex.app"}
var diagBrowserBundles = map[string]string{"chrome": "Google Chrome.app", "safari": "Safari.app"}

// Text from the kernel reaches the page only when it is one of these.
var diagModes = []string{"rule", "global", "direct"}
var diagNetworks = []string{"tcp", "udp"}
var diagInbounds = []string{"Tun", "HTTP", "HTTPS", "Socks4", "Socks5", "Mixed", "Redir", "TProxy", "Tunnel", "Inner"}
var diagRuleTypes = []string{"Domain", "DomainSuffix", "DomainKeyword", "DomainRegex", "DomainWildcard", "GeoSite", "GeoIP",
	"SrcGeoIP", "IPASN", "SrcIPASN", "IPCIDR", "SrcIPCIDR", "IPSuffix", "SrcIPSuffix", "SrcPort", "DstPort", "InPort", "InUser",
	"InName", "InType", "ProcessName", "ProcessPath", "ProcessNameRegex", "ProcessPathRegex", "RuleSet", "Network", "Uid",
	"DSCP", "SubRules", "AND", "OR", "NOT", "Match"}

// A nil field was absent, which is reported differently from an empty string.
type diagConn struct {
	ID, Start, Network, Inbound, InboundName *string
	Host, SniffHost, Process, ProcessPath    *string
	DestinationIP, DestinationPort           *string
	SourcePort, Rule, RulePayload            *string
	Chains                                   []string
}

// An empty field of a fingerprint was not provided and matches nothing.
type diagFingerprint struct {
	Network, Config, Selection, Mode, Tun string
}

type diagSample struct {
	requested, responded time.Time
	before, after        diagFingerprint
	// read means the connections call answered; listed means it held a list.
	read, listed bool
	conns        []diagConn
	bad          int
	// scope is derived from the rules of the read that gave after.
	scope diagScope
}

// merge never picks one end of a sample that changed underneath the read.
func merge(before, after, missing string) string {
	switch {
	case before == "" || after == "":
		return missing
	case before != after:
		return duringSample
	}
	return before
}

func (s diagSample) context() diagFingerprint {
	return diagFingerprint{
		Network:   merge(s.before.Network, s.after.Network, unknownValue),
		Config:    merge(s.before.Config, s.after.Config, unknownValue),
		Selection: merge(s.before.Selection, s.after.Selection, unknownValue),
		Mode:      merge(s.before.Mode, s.after.Mode, notProvided),
		Tun:       merge(s.before.Tun, s.after.Tun, notProvided),
	}
}

func (s diagSample) stable() bool {
	c := s.context()
	return known(c.Network, c.Config, c.Selection)
}

// window is the request and response time of one connections read.
func (s diagSample) window() string {
	if !s.read {
		return "未采样"
	}
	return s.requested.Format(clockMillis) + "–" + s.responded.Format(clockMillis)
}

func comparableSamples(base, current diagSample) bool {
	return base.listed && current.listed && base.stable() && current.stable() && base.after == current.after
}

type DiagConnection struct {
	Binding     DiagBinding
	ID          string
	Snapshot    int
	Age         string
	Start       string
	Network     string
	Host        string
	Site        string
	Source      string
	Destination string
	Inbound     string
	Process     string
	Rule        string
	Chain       []string
	ChainNote   string
	Attribution string
	Why         string
}

func jsonText(raw json.RawMessage) *string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return &s
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		s = n.String()
		return &s
	}
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// shown keeps "not provided" apart from "provided but empty", and lets format
// decide what of a provided value may leave the backend.
func shown(s *string, format func(string) string) string {
	switch {
	case s == nil:
		return notProvided
	case *s == "":
		return "空"
	}
	return format(*s)
}

func oneOf(list []string, other string) func(string) string {
	return func(s string) string {
		for _, v := range list {
			if strings.EqualFold(strings.ReplaceAll(s, "-", ""), v) {
				return v
			}
		}
		return other
	}
}

func portText(s string) string {
	if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= 65535 {
		return strconv.Itoa(n)
	}
	return unrecognised
}

// diagAliases gives user-chosen names a code that is stable within one round.
// A code says nothing about what kind of thing the name was.
type diagAliases map[string]map[string]string

func (a diagAliases) code(kind, raw string) string {
	if a[kind] == nil {
		a[kind] = map[string]string{}
	}
	if a[kind][raw] == "" {
		a[kind][raw] = fmt.Sprintf("%s %02d", kind, len(a[kind])+1)
	}
	return a[kind][raw]
}

// parseConnections decodes record by record so one bad entry cannot void a round.
func parseConnections(records []json.RawMessage) (out []diagConn, bad int) {
	for _, record := range records {
		var fields map[string]json.RawMessage
		if json.Unmarshal(record, &fields) != nil || fields == nil {
			bad++
			continue
		}
		var meta map[string]json.RawMessage
		if json.Unmarshal(fields["metadata"], &meta) != nil || meta == nil {
			bad++
			continue
		}
		c := diagConn{
			ID: jsonText(fields["id"]), Start: jsonText(fields["start"]),
			Rule: jsonText(fields["rule"]), RulePayload: jsonText(fields["rulePayload"]),
			Network: jsonText(meta["network"]), Inbound: jsonText(meta["type"]), InboundName: jsonText(meta["inboundName"]),
			Host: jsonText(meta["host"]), SniffHost: jsonText(meta["sniffHost"]),
			Process: jsonText(meta["process"]), ProcessPath: jsonText(meta["processPath"]),
			DestinationIP: jsonText(meta["destinationIP"]), DestinationPort: jsonText(meta["destinationPort"]),
			SourcePort: jsonText(meta["sourcePort"]),
		}
		// A broken chain leaves the record in place with its chain unknown.
		if json.Unmarshal(fields["chains"], &c.Chains) != nil {
			c.Chains = nil
		}
		slices.Reverse(c.Chains)
		out = append(out, c)
	}
	return out, bad
}

// relevantSite returns the selected site a record names, with our own constant
// spelling of the host.
func relevantSite(c diagConn, sites []string) (string, string) {
	for _, site := range sites {
		for _, host := range diagSiteHosts[site] {
			if strings.EqualFold(deref(c.Host), host) || strings.EqualFold(deref(c.SniffHost), host) {
				return site, host
			}
		}
	}
	return "", ""
}

func stunPort(c diagConn) bool {
	return strings.EqualFold(deref(c.Network), "udp") && slices.Contains(diagUDPPorts, deref(c.DestinationPort))
}

// appName keeps the outermost application bundle and the executable only, so no
// user directory leaves the backend.
func appName(c diagConn) (bundle, exe string) {
	path := deref(c.ProcessPath)
	for part := range strings.SplitSeq(path, "/") {
		if strings.HasSuffix(part, ".app") {
			bundle = part
			break
		}
	}
	if path != "" {
		exe = filepath.Base(path)
	}
	if p := deref(c.Process); p != "" {
		exe = filepath.Base(p)
	}
	return bundle, exe
}

// processLabel names only the applications this page asks about. Any other name
// would disclose what else is running.
func processLabel(c diagConn) string {
	bundle, exe := appName(c)
	switch {
	case ownProcess(bundle, exe):
		return ownLabel
	case slices.Contains(diagRelays, exe):
		return exe
	case bundle == "" && exe == "":
		if c.Process != nil || c.ProcessPath != nil {
			return "空"
		}
		return notProvided
	}
	for _, own := range []map[string]string{diagClientBundles, diagBrowserBundles} {
		for _, b := range own {
			if bundle != b {
				continue
			}
			name := strings.TrimSuffix(b, ".app")
			for _, suffix := range []string{"", " Helper", " Helper (Renderer)", " Helper (GPU)", " Helper (Plugin)"} {
				if exe == name+suffix {
					return bundle + " › " + exe
				}
			}
			return bundle
		}
	}
	return "其他应用"
}

// attribute never returns a confirmed owner: a snapshot has no controlled
// session identifier, and a PID is normally absent.
func attribute(c diagConn, client, browser string) (attribution, why string) {
	bundle, exe := appName(c)
	switch {
	case exe == "":
		return attributionNone, "缺少进程信息，端口或域名匹配不足以归属"
	case ownProcess(bundle, exe):
		return attributionNone, "本应用自身的连接，不计入客户端候选"
	case slices.Contains(diagRelays, exe):
		return attributionNone, "WebKit 网络进程由多个应用共享"
	case bundle != "" && bundle == diagClientBundles[client]:
		return attributionCandidate, "进程路径与所选客户端一致，仍可能含短连接或复用"
	case bundle != "" && bundle == diagBrowserBundles[browser]:
		return attributionCandidate, "进程路径与所选浏览器一致，可能来自会议或其他页面"
	}
	return attributionNone, "进程与所选对象不一致"
}

func destination(c diagConn) string {
	port := shown(c.DestinationPort, portText)
	a, err := netip.ParseAddr(deref(c.DestinationIP))
	if err != nil {
		return "地址未提供 · 端口 " + port
	}
	a = a.Unmap()
	bits, suffix := 48, "/48"
	if a.Is4() {
		bits, suffix = 16, "/16"
	}
	p, _ := a.Prefix(bits)
	return addrFamily(a) + " " + p.Addr().String() + suffix + " · 端口 " + port
}

// startTime rejects a start that cannot have happened before it was observed.
func startTime(c diagConn, observed diagSample) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, deref(c.Start))
	return t, err == nil && t.Year() >= 2000 && !t.After(observed.responded)
}

func byID(conns []diagConn) map[string][]diagConn {
	out := map[string][]diagConn{}
	for _, c := range conns {
		if id := deref(c.ID); id != "" {
			out[id] = append(out[id], c)
		}
	}
	return out
}

type diagRecords struct {
	base, current         diagSample
	baseByID, currentByID map[string][]diagConn
}

// age claims nothing without an ID and a plausible start. An unseen ID only
// proves creation after the baseline response, never that new settings applied.
func (r diagRecords) age(c diagConn, own diagSample) string {
	id := deref(c.ID)
	t, ok := startTime(c, own)
	if id == "" || !ok {
		return ageUnknown
	}
	before, after := r.baseByID[id], r.currentByID[id]
	switch {
	case len(before) > 0 && len(after) > 0:
		// Every record of this ID must carry a plausible start to count as the same.
		for _, other := range before {
			if _, ok := startTime(other, r.base); !ok {
				return ageUnknown
			}
		}
		for _, other := range after {
			if _, ok := startTime(other, r.current); !ok {
				return ageUnknown
			}
		}
		return ageExisting
	case len(after) > 0:
		if t.After(r.base.responded) {
			return ageNew
		}
	case t.Before(r.base.requested):
		return ageBaseline
	}
	return ageUnknown
}

type diagAssociation struct {
	list []DiagConnection
	// Counts are per snapshot and taken before the list limit.
	udp       [2]map[string]int
	relevant  [2]int
	others    [2]int
	truncated int
	bad       int
}

func sameRecord(a, b diagConn) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// associate filters, redacts and dates the two snapshots of one round.
func associate(base, current diagSample, sites []string, client, browser string) diagAssociation {
	out := diagAssociation{bad: base.bad + current.bad}
	r := diagRecords{base, current, byID(base.conns), byID(current.conns)}
	comparable := comparableSamples(base, current)
	starts := map[string]string{}
	conflicts := map[string]bool{}
	for _, c := range slices.Concat(base.conns, current.conns) {
		id, start := deref(c.ID), deref(c.Start)
		if id == "" || start == "" {
			continue
		}
		if prior, ok := starts[id]; ok && prior != start {
			conflicts[id] = true
		}
		starts[id] = start
	}
	for i, s := range []diagSample{base, current} {
		out.udp[i] = map[string]int{}
		for _, c := range s.conns {
			site, _ := relevantSite(c, sites)
			if site == "" && !stunPort(c) {
				out.others[i]++
				continue
			}
			out.relevant[i]++
			if stunPort(c) {
				out.udp[i][deref(c.DestinationPort)]++
			}
		}
	}
	aliases := diagAliases{}
	add := func(c diagConn, state string, snapshot int, own diagSample) {
		site, host := relevantSite(c, sites)
		if site == "" && !stunPort(c) {
			return
		}
		if len(out.list) >= diagConnectionLimit {
			out.truncated++
			return
		}
		switch {
		case conflicts[deref(c.ID)]:
			state = ageConflict
		case !comparable:
			state = ageChanged
		}
		if site == "" {
			switch {
			case deref(c.Host) != "" || deref(c.SniffHost) != "":
				host = "其他域名（已隐去）"
			case c.Host == nil && c.SniffHost == nil:
				host = notProvided
			default:
				host = "空"
			}
		}
		attribution, why := attribute(c, client, browser)
		inbound := shown(c.Inbound, oneOf(diagInbounds, "其他类型"))
		if name := deref(c.InboundName); name != "" {
			inbound += " · " + aliases.code("入口", name)
		}
		chain, note := []string{}, ""
		for _, hop := range c.Chains {
			chain = append(chain, shown(&hop, func(s string) string { return aliases.code("链路项", s) }))
		}
		if c.Chains == nil {
			note = "链路" + notProvided
		} else if len(c.Chains) == 0 {
			note = "链路为空"
		}
		process := processLabel(c)
		fp := own.context()
		out.list = append(out.list, DiagConnection{
			Binding: DiagBinding{
				Subject: process, Instance: unknownValue, Line: "当前运行线路", Expected: "未设置",
				NetworkFP: fp.Network, ConfigFP: fp.Config, SelectionFP: fp.Selection,
				SampledAt: own.window(), Provider: "内核连接快照",
			},
			ID:       shown(c.ID, func(s string) string { return aliases.code("连接", s) }),
			Snapshot: snapshot, Age: state, Network: shown(c.Network, oneOf(diagNetworks, "其他协议")),
			Start: shown(c.Start, func(string) string {
				if t, ok := startTime(c, own); ok {
					return t.Format("2006-01-02 15:04:05.000 -07:00")
				}
				return unrecognised
			}),
			Host: host, Site: site, Source: "本机端口 " + shown(c.SourcePort, portText), Destination: destination(c),
			Inbound: inbound, Process: process, Rule: shown(c.Rule, oneOf(diagRuleTypes, "其他类型")),
			Chain: chain, ChainNote: note, Attribution: attribution, Why: why,
		})
	}
	for _, c := range current.conns {
		add(c, r.age(c, current), 2, current)
	}
	for _, c := range base.conns {
		state := r.age(c, base)
		// A record is folded into its later copy only when nothing about it or
		// its context differs. Anything else stays with its own snapshot.
		matches := r.currentByID[deref(c.ID)]
		if comparable && slices.ContainsFunc(matches, func(m diagConn) bool { return sameRecord(m, c) }) {
			continue
		}
		if comparable && slices.ContainsFunc(matches, func(m diagConn) bool { return deref(m.Start) == deref(c.Start) }) {
			state = ageAltered
		}
		add(c, state, 1, base)
	}
	return out
}

func fingerprint(parts ...any) string {
	raw, _ := json.Marshal(parts)
	return fmt.Sprintf("%x", sha256.Sum256(raw))[:12]
}

// present decodes a field that must exist. A missing or null field is not an
// empty value, and a field of the wrong type is not provided either.
func present(raw json.RawMessage, out any) bool {
	return len(raw) > 0 && string(raw) != "null" && json.Unmarshal(raw, out) == nil
}

// readFingerprint keeps hashes and the rule scope only; the replies are dropped.
func (d *Diagnostics) readFingerprint(ctx context.Context, socket, business string) (diagFingerprint, diagScope, error) {
	var configs struct{ Mode, Tun json.RawMessage }
	var rules struct{ Rules json.RawMessage }
	var proxies struct{ Proxies json.RawMessage }
	for _, item := range []struct {
		path string
		out  any
	}{{"configs", &configs}, {"rules", &rules}, {"proxies", &proxies}} {
		if err := d.get(ctx, socket, item.path, item.out); err != nil {
			return diagFingerprint{}, diagScope{}, err
		}
	}
	var fp diagFingerprint
	var mode string
	var tun struct{ Enable *bool }
	var list []struct {
		Type, Payload, Proxy *string
		Extra                json.RawMessage
	}
	var nodes map[string]*struct{ Now, Type *string }
	modeOK := present(configs.Mode, &mode) && mode != ""
	if modeOK {
		fp.Mode = oneOf(diagModes, unrecognised)(mode)
	}
	tunOK := present(configs.Tun, &tun) && tun.Enable != nil
	if tunOK {
		fp.Tun = "关闭"
		if *tun.Enable {
			fp.Tun = "开启"
		}
	}
	rulesOK := present(rules.Rules, &list)
	parsed := make([]diagRule, 0, len(list))
	for _, r := range list {
		disabled, ok := ruleDisabled(r.Extra)
		if rulesOK = rulesOK && ok && r.Type != nil && r.Payload != nil && r.Proxy != nil; rulesOK {
			parsed = append(parsed, diagRule{*r.Type, *r.Payload, *r.Proxy, disabled})
		}
	}
	var scope diagScope
	if modeOK && tunOK && rulesOK {
		fp.Config = fingerprint(mode, *tun.Enable, parsed)
		scope = scopeOf(parsed, business)
	}
	nodesOK := present(proxies.Proxies, &nodes)
	for _, n := range nodes {
		nodesOK = nodesOK && n != nil && n.Type != nil
	}
	if nodesOK {
		fp.Selection = fingerprint(nodes)
	}
	// An unreadable interface list leaves the network unknown rather than equal.
	if addresses, err := d.network(); err == nil && len(addresses) > 0 {
		slices.Sort(addresses)
		fp.Network = fingerprint(addresses)
	}
	return fp, scope, nil
}

// sample reads fingerprint, connections, fingerprint. On error it returns what
// it had already obtained.
func (d *Diagnostics) sample(ctx context.Context, socket, business string) (diagSample, error) {
	var s diagSample
	var err error
	if s.before, _, err = d.readFingerprint(ctx, socket, business); err != nil {
		return s, err
	}
	var data struct{ Connections json.RawMessage }
	requested := d.now()
	if err = d.get(ctx, socket, "connections", &data); err != nil {
		return s, err
	}
	s.requested, s.responded, s.read = requested, d.now(), true
	var records []json.RawMessage
	if s.listed = present(data.Connections, &records); s.listed {
		s.conns, s.bad = parseConnections(records)
	}
	s.after, s.scope, err = d.readFingerprint(ctx, socket, business)
	return s, err
}
