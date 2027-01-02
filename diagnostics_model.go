package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Sampling state and risk verdict are independent, so one failed source never
// hides a violation reported by another.
const (
	diagComplete   = "complete"
	diagPartial    = "partial"
	diagFailed     = "failed"
	diagUnverified = "unverified"
	diagNA         = "na"
	diagUnselected = "unselected"

	verdictSevere  = "severe"
	verdictWarn    = "warn"
	verdictHint    = "hint"
	verdictOK      = "ok"
	verdictUnknown = "unknown"

	// Only an address reported by the far end can prove an egress.
	evidenceRemote = "remote"
	evidenceLocal  = "local"
	evidenceConfig = "config"

	attributionConfirmed = "confirmed"
	attributionCandidate = "candidate"
	attributionNone      = "none"

	unknownValue = "未知"
)

// diagSites is the fixed three-column order of the comparison.
var diagSites = []string{"routecheck", "claude", "chatgpt"}

var diagSiteNames = map[string]string{"routecheck": "RouteCheck", "claude": "Claude", "chatgpt": "ChatGPT"}

var diagMatrixRows = []struct {
	Group string
	Names []string
}{
	{"网络出口", []string{"公网 IP", "IP 协议", "出口地区", "边缘机房", "WARP", "Gateway"}},
	{"连接与加密", []string{"响应状态", "HTTP 版本", "TLS 版本", "密钥交换组", "证书校验"}},
	{"请求耗时 · 从发起探测算起", []string{"TLS 握手完成", "收到首字节", "响应完成"}},
}

type DiagBinding struct {
	Round       int
	Subject     string
	Instance    string
	Line        string
	Expected    string
	NetworkFP   string
	ConfigFP    string
	SelectionFP string
	SampledAt   string
	Provider    string
}

type DiagLayer struct {
	Text   string
	Source string
	At     string
}

type DiagExpectation struct {
	Allow []string
	// Exclusive means no other public egress is permitted in any family.
	Exclusive bool
	IPv4Only  bool
	Regions   []string
	Node      string
}

type DiagObservation struct {
	ID          string
	Name        string
	Site        string
	Channel     string // http, dns, ice, stun, conn, config, env
	Source      string // specified, system, browser
	Binding     DiagBinding
	Config      DiagLayer
	Runtime     DiagLayer
	Result      DiagLayer
	Status      string
	Reason      string
	Evidence    string
	Attribution string
	// Raw addresses and collector fields never cross to the page.
	Address string `json:"-"`
	// Unavailable records that the address family has no route at all.
	Unavailable bool
	Family      string
	Region      string
	Chain       []string
	// Deviation and Notice are facts the collector observed about this item.
	Deviation string
	Notice    string
	// Unwired marks a capability this build lacks. It stays unverified, but the
	// user could not select it, so it is outside the completeness denominator.
	Unwired bool
	// Unasked marks a site the user did not grant a request to. It is outside
	// the denominator for the same reason.
	Unasked bool
	Fields  map[string]string `json:"-"`
	Expect  DiagExpectation   `json:"-"`
}

type DiagItem struct {
	DiagObservation
	Verdict string
	Basis   string
}

type DiagCell struct {
	Text  string
	State string
}

type DiagRow struct {
	Group   string
	Name    string
	Cells   []DiagCell
	Differs string // same, differs, insufficient
}

type DiagCounts struct {
	Severe, Warn, Hint, OK, Unknown int
}

type DiagCompleteness struct {
	Applicable, Complete, Partial, Failed, Unverified int
}

type DiagSummary struct {
	Conformance  DiagCounts
	Headline     string
	Consistency  []string
	Completeness DiagCompleteness
}

// publicAddr reports whether an address could be an egress on the public
// internet, in either family. Mapped addresses are judged as their IPv4 form.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	if a.Is4() {
		return !slices.ContainsFunc(specialIPv4, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	return globalIPv6.Contains(a) && !slices.ContainsFunc(specialIPv6, func(p netip.Prefix) bool { return p.Contains(a) })
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")
var specialIPv6 = []netip.Prefix{
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

func addrFamily(a netip.Addr) string {
	if a.Unmap().Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// allowedSet accepts a set only as a whole: one unreadable entry means the
// intent is unknown, and nothing may be judged against the rest.
func allowedSet(list []string) (set []netip.Prefix, valid bool) {
	for _, entry := range list {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			ip, err := netip.ParseAddr(entry)
			if err != nil || ip.Zone() != "" {
				return nil, false
			}
			p = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, false
		}
		set = append(set, p.Masked())
	}
	return set, len(set) > 0
}

func allowed(set []netip.Prefix, a netip.Addr) (match, sameFamily bool) {
	a = a.Unmap()
	for _, p := range set {
		if p.Addr().Is4() == a.Is4() {
			sameFamily = true
			match = match || p.Contains(a)
		}
	}
	return match, sameFamily
}

// diagEvaluator is the single judgement entry point of the product. isPublic is
// a field only so tests can exercise violations with documentation addresses.
type diagEvaluator struct {
	isPublic func(netip.Addr) bool
}

func (e diagEvaluator) judge(o DiagObservation) (verdict, basis string) {
	switch o.Status {
	case diagNA:
		return verdictUnknown, "本项不适用"
	case diagFailed, diagUnverified, diagUnselected:
		if o.Deviation != "" {
			return verdictWarn, o.Deviation
		}
		return verdictUnknown, "没有可判定的结果"
	}
	switch o.Channel {
	case "http", "ice", "stun":
		verdict, basis = e.judgeAddress(o)
	case "dns":
		// A resolver location can never prove a leak on its own.
		switch {
		case len(o.Expect.Regions) == 0 || o.Region == "":
			verdict, basis = verdictUnknown, "未设置或未观察到解析地区"
		case slices.Contains(o.Expect.Regions, o.Region):
			verdict, basis = verdictOK, "递归出口地区符合预期"
		default:
			verdict, basis = verdictWarn, "递归出口地区与预期不一致，首跳未确认"
		}
	case "config":
		verdict, basis = verdictUnknown, "配置推算不能判定实际路径"
	default:
		switch {
		case o.Expect.Node != "" && len(o.Chain) > 0 && slices.Contains(o.Chain, o.Expect.Node):
			verdict, basis = verdictOK, "所报策略组或节点符合预期，不代表全链路"
		case o.Expect.Node != "" && len(o.Chain) > 0:
			verdict, basis = verdictWarn, "所报策略组或节点偏离预期"
		default:
			verdict, basis = verdictUnknown, "没有可对照的允许集合"
		}
	}
	if o.Deviation != "" && verdict != verdictSevere {
		return verdictWarn, o.Deviation
	}
	if o.Notice != "" && (verdict == verdictOK || verdict == verdictUnknown) {
		return verdictHint, o.Notice
	}
	return verdict, basis
}

func (e diagEvaluator) judgeAddress(o DiagObservation) (string, string) {
	a, err := netip.ParseAddr(o.Address)
	if err != nil {
		return verdictUnknown, "未取得可判定的地址"
	}
	if o.Evidence != evidenceRemote {
		return verdictUnknown, "本机侧地址不能当作出口地址"
	}
	if !e.isPublic(a) {
		return verdictUnknown, "非公网地址，不能作为出口证据"
	}
	set, valid := allowedSet(o.Expect.Allow)
	if !valid {
		if len(o.Expect.Allow) == 0 {
			return verdictUnknown, "未设置允许集合"
		}
		return verdictUnknown, "允许集合含无法识别的条目"
	}
	match, sameFamily := allowed(set, a)
	switch {
	case match:
		return verdictOK, "远端所见地址在明确允许集合内"
	case sameFamily || o.Expect.Exclusive:
		if o.Attribution != attributionConfirmed {
			return verdictWarn, "地址不在允许集合内，但归属未确认"
		}
		return verdictSevere, "远端所见公网地址违反明确允许集合"
	default:
		return verdictHint, "允许集合未覆盖 " + addrFamily(a) + "，单列提示"
	}
}

func (e diagEvaluator) evaluate(observations []DiagObservation, sites []string) ([]DiagItem, []DiagRow, DiagSummary) {
	items := make([]DiagItem, 0, len(observations))
	var s DiagSummary
	unwired := false
	for _, o := range observations {
		if o.Unavailable && o.Family == "IPv6" && o.Expect.IPv4Only && !o.Expect.Exclusive {
			o.Status = diagNA
		}
		if a, err := netip.ParseAddr(o.Address); err == nil && o.Family == "" {
			o.Family = addrFamily(a)
		}
		v, basis := e.judge(o)
		items = append(items, DiagItem{o, v, basis})
		unwired = unwired || o.Unwired || o.Unasked
		if o.Unwired || o.Unasked || o.Status == diagUnselected || o.Status == diagNA {
			continue
		}
		s.Completeness.Applicable++
		switch o.Status {
		case diagComplete:
			s.Completeness.Complete++
		case diagPartial:
			s.Completeness.Partial++
		case diagFailed:
			s.Completeness.Failed++
		default:
			s.Completeness.Unverified++
		}
		switch v {
		case verdictSevere:
			s.Conformance.Severe++
		case verdictWarn:
			s.Conformance.Warn++
		case verdictHint:
			s.Conformance.Hint++
		case verdictOK:
			s.Conformance.OK++
		default:
			s.Conformance.Unknown++
		}
	}
	s.Headline = headline(s.Conformance, unwired)
	if s.Conformance.Severe+s.Conformance.Warn+s.Conformance.OK == 0 {
		if text := unjudged(items); text != "" {
			s.Headline = text
		}
	}
	groups, compared := e.comparisonGroups(items, sites)
	s.Consistency = consistency(groups, compared, sites)
	return items, matrix(items, groups, sites), s
}

// headline never reports success while anything selected is still unproven.
func headline(c DiagCounts, unwired bool) string {
	var parts []string
	if c.Severe > 0 {
		parts = append(parts, fmt.Sprintf("%d 项严重", c.Severe))
	}
	if c.Warn > 0 {
		parts = append(parts, fmt.Sprintf("%d 项警告", c.Warn))
	}
	switch {
	case len(parts) > 0:
		return strings.Join(parts, "，")
	case c.OK > 0 && c.Unknown == 0 && !unwired:
		return "已测项未见违规"
	case c.OK > 0:
		return "已测项未见违规，另有项目无法判定"
	}
	return "证据不足"
}

// unjudged keeps results that merely lack an allowed set from reading as a lack
// of evidence.
func unjudged(items []DiagItem) string {
	got, missing := false, false
	for _, it := range items {
		if it.Channel != "http" || it.Status == diagUnselected || it.Status == diagNA {
			continue
		}
		if it.Status == diagComplete && it.Evidence == evidenceRemote && len(it.Expect.Allow) == 0 {
			got = true
		} else {
			missing = true
		}
	}
	switch {
	case got && missing:
		return "已取得部分站点结果，未设置允许集合"
	case got:
		return "已取得站点结果，未设置允许集合"
	}
	return ""
}

type diagComparison struct {
	source, family string
	sites          map[string][]DiagItem
}

// comparable admits only what could prove an egress of a selected site: a
// complete far-end HTTP result with a public address and a fully known context.
func (e diagEvaluator) comparable(it DiagItem, sites []string) (family string, ok bool) {
	a, err := netip.ParseAddr(it.Address)
	if err != nil || a.Zone() != "" || !e.isPublic(a) {
		return "", false
	}
	family = addrFamily(a)
	b := it.Binding
	return family, slices.Contains(diagSites, it.Site) && slices.Contains(sites, it.Site) &&
		it.Channel == "http" && it.Status == diagComplete && it.Evidence == evidenceRemote &&
		sourceName(it.Source) != unknownValue && (it.Family == "" || it.Family == family) &&
		b.Round > 0 && known(b.Subject, b.Instance, b.Line, b.NetworkFP, b.ConfigFP, b.SelectionFP)
}

// comparisonGroups collects admitted results that share round, subject,
// instance, line, source, address family and local context. The summary and the
// matrix both read these groups and so cannot disagree.
func (e diagEvaluator) comparisonGroups(items []DiagItem, sites []string) (out []diagComparison, compared map[string]bool) {
	type key struct {
		round                            int
		subject, instance, line          string
		source, family                   string
		networkFP, configFP, selectionFP string
	}
	index := map[key]int{}
	compared = map[string]bool{}
	for _, it := range items {
		family, ok := e.comparable(it, sites)
		if !ok {
			continue
		}
		b := it.Binding
		k := key{b.Round, b.Subject, b.Instance, b.Line, it.Source, family, b.NetworkFP, b.ConfigFP, b.SelectionFP}
		i, seen := index[k]
		if !seen {
			i, index[k] = len(out), len(out)
			out = append(out, diagComparison{it.Source, family, map[string][]DiagItem{}})
		}
		out[i].sites[it.Site] = append(out[i].sites[it.Site], it)
		compared[it.Site] = true
	}
	return out, compared
}

func known(values ...string) bool {
	return !slices.ContainsFunc(values, func(v string) bool {
		return v == "" || v == unknownValue || v == notProvided || v == unrecognised || v == duringSample || v == acrossSamples
	})
}

func canonicalAddress(address string) string {
	if a, err := netip.ParseAddr(address); err == nil {
		return a.Unmap().String()
	}
	return address
}

func consistency(groups []diagComparison, compared map[string]bool, sites []string) []string {
	var out []string
	for _, g := range groups {
		if len(g.sites) < 2 {
			continue
		}
		values := map[string]bool{}
		several := false
		for _, results := range g.sites {
			own := map[string]bool{}
			for _, it := range results {
				own[canonicalAddress(it.Address)] = true
				values[canonicalAddress(it.Address)] = true
			}
			several = several || len(own) > 1
		}
		text := fmt.Sprintf("%d 站地址一致", len(g.sites))
		if len(values) > 1 {
			text = fmt.Sprintf("%d 站地址存在差异", len(g.sites))
		}
		if several {
			text += "（同站出现多个地址）"
		}
		// A site that answered in another context is not a site without a result.
		none, other := 0, 0
		for _, site := range sites {
			if _, ok := g.sites[site]; ok {
				continue
			}
			if compared[site] {
				other++
			} else {
				none++
			}
		}
		if none > 0 {
			text += fmt.Sprintf("，%d 站无结果", none)
		}
		if other > 0 {
			text += fmt.Sprintf("，%d 站无同类结果", other)
		}
		out = append(out, fmt.Sprintf("%s · %s · %s", sourceName(g.source), g.family, text))
	}
	if len(out) == 0 {
		return []string{"不足以对照"}
	}
	return out
}

func sourceName(source string) string {
	switch source {
	case "specified":
		return "指定线路"
	case "system":
		return "系统默认"
	case "browser":
		return "真实浏览器"
	}
	return unknownValue
}

// matrix lays out the fourteen per-site values. A missing value stays missing;
// nothing is filled from other checks, and no result of a site is dropped.
func matrix(items []DiagItem, groups []diagComparison, sites []string) []DiagRow {
	var rows []DiagRow
	for _, group := range diagMatrixRows {
		for _, name := range group.Names {
			row := DiagRow{Group: group.Group, Name: name, Differs: "insufficient"}
			for _, site := range diagSites {
				cell := DiagCell{Text: "未选", State: diagUnselected}
				if slices.Contains(sites, site) {
					cell = matrixCell(items, site, name)
				}
				row.Cells = append(row.Cells, cell)
			}
			for _, g := range groups {
				values := map[string]bool{}
				answered := 0
				for _, results := range g.sites {
					got := false
					for _, it := range results {
						if v := fieldValue(it, name); v != "" {
							values[v], got = true, true
						}
					}
					if got {
						answered++
					}
				}
				switch {
				case answered < 2:
				case len(values) > 1:
					row.Differs = "differs"
				case row.Differs == "insufficient":
					row.Differs = "same"
				}
			}
			rows = append(rows, row)
		}
	}
	return rows
}

// fieldValue takes the address rows from the observed address itself, so that
// neither a conflicting field nor another spelling can contradict the summary.
func fieldValue(it DiagItem, name string) string {
	if it.Address == "" || name != "公网 IP" && (name != "IP 协议" || it.Fields[name] == "") {
		return it.Fields[name]
	}
	a, err := netip.ParseAddr(it.Address)
	switch {
	case err != nil:
		return unrecognised
	case name == "IP 协议":
		return addrFamily(a)
	}
	return a.Unmap().String()
}

func matrixCell(items []DiagItem, site, name string) DiagCell {
	var texts []string
	state := ""
	for _, it := range items {
		if it.Site != site || it.Channel != "http" {
			continue
		}
		var cell DiagCell
		switch {
		case it.Status == diagFailed:
			cell = DiagCell{"检测失败：" + it.Reason, diagFailed}
		case it.Status == diagNA:
			cell = DiagCell{"不适用", diagNA}
		case it.Status == diagUnverified:
			cell = DiagCell{"未验证：" + it.Reason, diagUnverified}
		case fieldValue(it, name) != "":
			cell = DiagCell{fieldValue(it, name), diagComplete}
		default:
			cell = DiagCell{"未提供", diagPartial}
		}
		if !slices.Contains(texts, cell.Text) {
			texts = append(texts, cell.Text)
		}
		if state == "" || cell.State == diagComplete {
			state = cell.State
		}
	}
	if len(texts) == 0 {
		return DiagCell{"未验证", diagUnverified}
	}
	return DiagCell{strings.Join(texts, " / "), state}
}
