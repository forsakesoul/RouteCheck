package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"
)

// The detection domain is compared with one domain of the selected client only.
var diagBusinessHosts = map[string]string{"claude": "claude.ai", "codex": "chatgpt.com"}

type diagRule struct {
	Type, Payload, Proxy string
	Disabled             bool
}

// ruleDisabled reads the one field of extra that changes routing. The rest
// holds hit counters, which must not make two reads of the same rules differ.
// Only an absent field means enabled: a null one is of the wrong type.
func ruleDisabled(extra json.RawMessage) (disabled, ok bool) {
	var fields map[string]json.RawMessage
	if len(extra) == 0 {
		return false, true
	}
	if !present(extra, &fields) {
		return false, false
	}
	raw, found := fields["disabled"]
	return disabled, !found || present(raw, &disabled)
}

// ruleKinds lists the spellings that decide a rule. Anything else is unknown.
var ruleKinds = map[string]string{
	"match": "match", "domain": "domain",
	"domainsuffix": "domainsuffix", "domain-suffix": "domainsuffix",
	"domainkeyword": "domainkeyword", "domain-keyword": "domainkeyword",
}

func ruleKind(s string) string { return ruleKinds[strings.ToLower(s)] }

func plainDomain(s string) bool {
	return s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == ""
}

// matches is decided only for the rule types that depend on the host alone.
func (r diagRule) matches(host string) (match, decided bool) {
	kind, value := ruleKind(r.Type), strings.ToLower(r.Payload)
	if kind == "match" {
		return true, true
	}
	whole := plainDomain(value) && !strings.HasPrefix(value, ".") && !strings.HasSuffix(value, ".")
	switch {
	case kind == "domain" && whole:
		return host == value, true
	case kind == "domainsuffix" && whole:
		return host == value || strings.HasSuffix(host, "."+value), true
	case kind == "domainkeyword" && plainDomain(value):
		return strings.Contains(host, value), true
	}
	return false, false
}

// unbounded marks a rule whose outcome its target name does not describe. Any
// hyphenation of sub-rules counts, since doubt here only withholds a verdict.
func (r diagRule) unbounded() bool {
	return r.Proxy == "" || strings.EqualFold(r.Proxy, "PASS") ||
		strings.EqualFold(strings.ReplaceAll(r.Type, "-", ""), "subrules")
}

type diagPath struct {
	targets   map[string]bool
	uncertain int
	hit       *diagRule
	unbounded bool
}

// pathOf collects every target a host could take: each rule that cannot be
// decided, then the first rule that certainly matches. A rule on the process or
// port is not discarded for applying to both hosts.
func pathOf(rules []diagRule, host string) diagPath {
	out := diagPath{targets: map[string]bool{}}
	for _, r := range rules {
		match, decided := r.matches(host)
		if r.Disabled || decided && !match {
			continue
		}
		out.targets[r.Proxy] = true
		out.unbounded = out.unbounded || r.unbounded()
		if decided && !r.unbounded() {
			out.hit = &r
			break
		}
		out.uncertain++
	}
	return out
}

const (
	scopeNone    = iota + 1 // no dedicated rule and nothing that could hide one
	scopeUnsure             // no dedicated rule seen, but one cannot be excluded
	scopeDiffers            // the two hosts cannot reach a common target
	scopeSame               // both can only reach the same target
	scopeOpen               // a dedicated rule whose effect cannot be bounded
)

// diagScope keeps no rule list. kind and payload of the dedicated rule are only
// compared with connection records and never leave the backend.
type diagScope struct {
	state, uncertain int
	kind, payload    string
}

func scopeOf(rules []diagRule, business string) diagScope {
	detect, other := pathOf(rules, traceHost), pathOf(rules, business)
	out := diagScope{uncertain: detect.uncertain}
	dedicated := detect.hit != nil && ruleKind(detect.hit.Type) != "match"
	if dedicated {
		shared, _ := detect.hit.matches(business)
		dedicated = !shared
	}
	if !dedicated {
		out.state = scopeNone
		if detect.uncertain > 0 || detect.hit == nil {
			out.state = scopeUnsure
		}
		return out
	}
	out.kind, out.payload = detect.hit.Type, detect.hit.Payload
	common := false
	for target := range detect.targets {
		common = common || other.targets[target]
	}
	switch {
	case detect.unbounded || other.unbounded || other.hit == nil:
		out.state = scopeOpen
	case !common:
		out.state = scopeDiffers
	case len(detect.targets) == 1 && maps.Equal(detect.targets, other.targets):
		out.state = scopeSame
	default:
		out.state = scopeOpen
	}
	return out
}

// hits counts the records of one snapshot that name the dedicated rule. Such a
// record was matched when the connection was opened, not by this round.
func (s diagScope) hits(sample diagSample) string {
	if !sample.listed {
		return notProvided
	}
	count, lacking := 0, 0
	for _, c := range sample.conns {
		host, sniffed := deref(c.Host), deref(c.SniffHost)
		if sniffed != "" {
			if host != "" && !strings.EqualFold(host, sniffed) {
				continue
			}
			host = sniffed
		}
		if !strings.EqualFold(host, traceHost) {
			continue
		}
		switch {
		case deref(c.Rule) == "" || c.RulePayload == nil:
			lacking++
		case ruleKind(*c.Rule) == ruleKind(s.kind) && strings.EqualFold(*c.RulePayload, s.payload):
			count++
		}
	}
	text := strconv.Itoa(count) + " 条"
	if lacking > 0 {
		if count == 0 {
			text = notProvided
		}
		text += "（另有 " + strconv.Itoa(lacking) + " 条缺少规则字段）"
	}
	return text
}

// scopeObservation infers from running rules whether the detection domain is
// routed apart from the client's own domain. It never claims either path.
func scopeObservation(req DiagRequest, samples [2]diagSample, failure string, binding DiagBinding) DiagObservation {
	none := DiagLayer{Text: "无", Source: unknownValue, At: unknownValue}
	o := DiagObservation{
		ID: "scope-routecheck", Name: "检测域分流（按规则推算）", Channel: "config", Source: req.Source,
		Binding: binding, Config: none, Runtime: none, Result: none,
		Status: diagUnverified, Evidence: evidenceConfig, Attribution: attributionNone,
	}
	selected := false
	for _, site := range req.Sites {
		selected = selected || site == "routecheck"
	}
	mode := samples[1].after.Mode
	switch {
	case !selected:
		o.Status, o.Reason = diagUnselected, "未选"
		return o
	case !wholeRound(samples, failure):
		why := failure
		if why == "" {
			why = incomparable(samples[0], samples[1])
		}
		o.Reason = "两端快照不完整或不一致，不按规则推算：" + why
		return o
	case mode == "global" || mode == "direct":
		o.Status, o.Reason = diagNA, "未使用规则模式"
		return o
	case mode != "rule":
		o.Reason = "运行模式无法识别"
		return o
	}
	scope, business, sampled := samples[1].scope, diagBusinessHosts[req.Client], binding.SampledAt
	layer := func(text, source string) DiagLayer { return DiagLayer{text, source, sampled} }
	o.Status = diagPartial
	o.Result = layer("业务域 "+business+" 未验证", "按规则推算")
	var finding string
	switch scope.state {
	case scopeNone:
		o.Status, finding = diagNA, "未发现检测域专用规则"
		o.Config = layer("未发现检测域专用规则", "内核运行规则")
	case scopeUnsure:
		finding = "没有可确定的兜底规则，不能排除检测域专用分流"
		if scope.uncertain > 0 {
			finding = fmt.Sprintf("有 %d 条规则无法展开，不能排除检测域专用分流", scope.uncertain)
		}
		o.Config = layer("无法确定是否有检测域专用规则", "内核运行规则")
	default:
		o.Config = layer("检测域有专用规则（类型 "+oneOf(diagRuleTypes, "其他类型")(scope.kind)+"）", "内核运行规则")
		o.Runtime = layer("记录为该规则的检测域连接：快照 1："+scope.hits(samples[0])+" · 快照 2："+scope.hits(samples[1])+
			"。记录的是建连时的命中，不代表本轮探测；未观察到不等于未命中", "连接快照")
		switch scope.state {
		case scopeDiffers:
			finding = "检测域与业务域按规则指向不同目标，检测结果不能代表业务域。目标不同不代表出口一定不同"
			o.Notice = "按同一主体推算，" + finding
		case scopeSame:
			finding = "检测域与业务域当前指向同一目标，同目标不保证同出口"
		default:
			finding = "无法确认规则先后或目标"
		}
	}
	o.Reason = "按同一主体推算，" + finding + "。仅对照 " + business + "，业务实际路径及其他域未验证"
	return o
}
