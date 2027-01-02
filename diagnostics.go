package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	diagWindow  = 10 * time.Second
	diagTimeout = 40 * time.Second
)

// Diagnostics is bound to the page on its own. It holds no Service, so a round
// can never touch approvals, the epoch, the source cache or the Hook. Only the
// exported methods are reachable from the page; every dependency stays private.
type Diagnostics struct {
	mu       sync.Mutex
	active   sync.WaitGroup
	quitting bool
	round    int
	cancel   context.CancelFunc
	running  bool
	status   string
	message  string
	report   *DiagReport

	// Unset dependencies fail the round instead of reaching this machine.
	paths   func(context.Context) (string, string, string, error)
	get     func(context.Context, string, string, any) error
	network func() ([]string, error)
	wait    func(context.Context, time.Duration) error
	now     func() time.Time
	timeout time.Duration
	// Without these no site request is ever sent.
	probe    func(context.Context, string) diagProbe
	proxy    func(context.Context) (string, error)
	environ  func() []string
	isPublic func(netip.Addr) bool
}

// DiagRequest carries enumerations only. Nothing in it can become a target.
type DiagRequest struct {
	Consent bool
	Client  string
	Source  string
	Line    string
	Browser string
	Sites   []string
	// External is a second grant, separate from Consent. ExternalSites names
	// exactly what it covers, so that a later selection cannot widen it.
	External      bool
	ExternalSites []string
}

type DiagContext struct {
	Mode        string
	Tun         string
	ConfigFP    string
	SelectionFP string
	NetworkFP   string
	Comparable  bool
	Note        string
}

type DiagReport struct {
	Round int
	// Partial marks a round whose second snapshot did not finish.
	Partial     bool
	Request     DiagRequest
	StartedAt   string
	BaselineAt  string
	FinishedAt  string
	Context     DiagContext
	Items       []DiagItem
	Matrix      []DiagRow
	Summary     DiagSummary
	Connections []DiagConnection
	Others      int
	Truncated   int
	BadRecords  int
	Notes       []string
}

type DiagState struct {
	Round   int
	Running bool
	Status  string // idle, running, completed, cancelled, failed, timeout
	Message string
	Report  *DiagReport
}

func newDiagnostics() *Diagnostics {
	prober := diagProber{dial: (&net.Dialer{}).DialContext, isPublic: publicAddr, timeout: diagProbeTimeout}
	return &Diagnostics{paths: clientPaths, get: localGet, network: localNetworks, wait: sleepContext, now: time.Now, timeout: diagTimeout,
		probe: prober.probe, proxy: readSystemProxy, environ: os.Environ, isPublic: publicAddr}
}

func localNetworks() ([]string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out, nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r DiagRequest) validate() error {
	invalid := errors.New("诊断条件无效")
	if !r.Consent {
		return errors.New("请先确认本次只读读取")
	}
	if diagClientBundles[r.Client] == "" || r.Source != "system" || r.Line != "current" ||
		r.Browser != "none" && diagBrowserBundles[r.Browser] == "" || len(r.Sites) == 0 || len(r.Sites) > len(diagSites) {
		return invalid
	}
	for i, site := range r.Sites {
		if !slices.Contains(diagSites, site) || slices.Contains(r.Sites[:i], site) {
			return invalid
		}
	}
	if r.External && !slices.Equal(r.ExternalSites, r.Sites) || !r.External && len(r.ExternalSites) != 0 {
		return invalid
	}
	return nil
}

func (d *Diagnostics) state() DiagState {
	status := d.status
	if status == "" {
		status = "idle"
	}
	return DiagState{d.round, d.running, status, d.message, d.report}
}

func (d *Diagnostics) State() DiagState {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.state()
}

// Start admits one round at a time. Admission and shutdown share the lock so no
// new round can race Wait.
func (d *Diagnostics) Start(req DiagRequest) (DiagState, error) {
	if err := req.validate(); err != nil {
		return d.State(), err
	}
	req.Sites, req.ExternalSites = slices.Clone(req.Sites), slices.Clone(req.ExternalSites)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.quitting {
		return d.state(), errors.New("应用正在退出")
	}
	if d.running {
		return d.state(), errors.New("已有一轮诊断在进行")
	}
	if d.paths == nil || d.get == nil || d.network == nil || d.wait == nil || d.now == nil || d.timeout <= 0 {
		return d.state(), errors.New("本机读取未配置")
	}
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	d.round++
	d.cancel, d.running, d.status, d.message = cancel, true, "running", ""
	d.active.Add(1)
	go d.run(ctx, cancel, d.round, req)
	return d.state(), nil
}

// kept says what is left when a round yields no report. Callers hold d.mu.
func (d *Diagnostics) kept() string {
	if d.report != nil {
		return "保留上一份报告"
	}
	return "本轮没有生成报告"
}

// Cancel keeps the previous report. A stale round number changes nothing.
func (d *Diagnostics) Cancel(round int) DiagState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.running && round == d.round {
		d.stop("cancelled", "已取消，"+d.kept())
	}
	return d.state()
}

// Revoke ends the local read grant: it cancels the round and drops the report.
func (d *Diagnostics) Revoke() DiagState {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stop("idle", "")
	d.report = nil
	return d.state()
}

func (d *Diagnostics) stop(status, message string) {
	if d.cancel != nil {
		d.cancel()
		d.cancel = nil
	}
	d.running, d.status, d.message = false, status, message
}

func (d *Diagnostics) shutdown() {
	d.mu.Lock()
	d.quitting = true
	d.stop("cancelled", "应用退出")
	d.report = nil
	d.mu.Unlock()
	d.active.Wait()
}

func (d *Diagnostics) run(ctx context.Context, cancel context.CancelFunc, round int, req DiagRequest) {
	defer d.active.Done()
	defer cancel()
	report, err := d.collect(ctx, round, req)

	d.mu.Lock()
	defer d.mu.Unlock()
	// A late result must not overwrite a newer, cancelled or revoked round.
	if d.round != round || !d.running || d.quitting {
		return
	}
	d.cancel, d.running = nil, false
	kept := d.kept()
	if report != nil {
		d.report, kept = report, "本轮为部分报告"
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && err != nil:
		d.status, d.message = "timeout", "本机接口超时，"+kept
	case err != nil:
		d.status, d.message = "failed", err.Error()+"，"+kept
	default:
		d.status, d.message = "completed", ""
	}
}

var errDiagRead = errors.New("无法读取本机内核接口")

// collect returns no report until the baseline is whole. After that a failure
// of the second snapshot yields both the evidence so far and the error.
func (d *Diagnostics) collect(ctx context.Context, round int, req DiagRequest) (*DiagReport, error) {
	started := d.now()
	_, _, socket, err := d.paths(ctx)
	if err != nil {
		return nil, err
	}
	business := diagBusinessHosts[req.Client]
	base, err := d.sample(ctx, socket, business)
	if err != nil {
		return nil, errDiagRead
	}
	var current diagSample
	failure := ""
	sent := d.send(ctx, req, base)
	err = d.wait(ctx, diagWindow)
	// Every probe has closed its connection before the second snapshot.
	sent.done.Wait()
	if err == nil {
		current, err = d.sample(ctx, socket, business)
	}
	if err != nil {
		failure, err = "第二次快照读取失败", errDiagRead
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			failure = "第二次快照超时"
		}
	}
	isPublic := d.isPublic
	if isPublic == nil {
		isPublic = publicAddr
	}
	// Read after every probe and snapshot has returned.
	return buildReport(round, req, started, d.now(), [2]diagSample{base, current}, failure, sent, diagEvaluator{isPublic}), err
}

// diagSent is the outbound part of one round.
type diagSent struct {
	done    sync.WaitGroup
	refused string
	mu      sync.Mutex
	results map[string]diagProbe
}

// send starts one probe per granted site, only after the baseline is whole.
func (d *Diagnostics) send(ctx context.Context, req DiagRequest, base diagSample) *diagSent {
	out := &diagSent{results: map[string]diagProbe{}}
	if !req.External {
		return out
	}
	if out.refused = d.gate(ctx, base); out.refused != "" {
		return out
	}
	for _, site := range req.ExternalSites {
		out.done.Go(func() {
			result := d.probe(ctx, site)
			out.mu.Lock()
			defer out.mu.Unlock()
			out.results[site] = result
		})
	}
	return out
}

const clockLayout = "15:04:05"

// across names a value shared by both snapshots without relabelling either. A
// value that was not obtained is never reported as a change.
func across(base, current string, both bool) string {
	switch {
	case !both || base == current:
		return base
	case base == duringSample || current == duringSample:
		return duringSample
	case base == unknownValue || base == notProvided:
		return base
	case current == unknownValue || current == notProvided:
		return current
	}
	return acrossSamples
}

// incomparable says which fingerprint blocks a comparison and why, without
// carrying any of its value.
func incomparable(base, current diagSample) string {
	var out []string
	for _, f := range []struct {
		name string
		of   func(diagFingerprint) string
	}{
		{"运行配置", func(f diagFingerprint) string { return f.Config }},
		{"节点选择", func(f diagFingerprint) string { return f.Selection }},
		{"网络", func(f diagFingerprint) string { return f.Network }},
	} {
		first, second := f.of(base.context()), f.of(current.context())
		switch {
		case first == unknownValue || current.read && second == unknownValue:
			out = append(out, f.name+"缺失")
		case first == duringSample || current.read && second == duringSample:
			out = append(out, f.name+"采样内变化")
		case current.read && first != second:
			out = append(out, f.name+"跨快照变化")
		}
	}
	return strings.Join(out, "、")
}

func buildReport(round int, req DiagRequest, started, finished time.Time, samples [2]diagSample, failure string, sent *diagSent, evaluator diagEvaluator) *DiagReport {
	base, current := samples[0], samples[1]
	before, after := base.context(), base.context()
	if current.read {
		after = current.context()
	}
	where := DiagContext{
		Mode: across(before.Mode, after.Mode, current.read), Tun: across(before.Tun, after.Tun, current.read),
		ConfigFP:    across(before.Config, after.Config, current.read),
		SelectionFP: across(before.Selection, after.Selection, current.read),
		NetworkFP:   across(before.Network, after.Network, current.read),
		Comparable:  comparableSamples(base, current),
	}
	switch {
	case failure != "":
		where.Comparable, where.Note = false, failure+"，本轮不判断新旧"
	case !base.listed || !current.listed:
		where.Note = "连接列表未提供，本轮不判断新旧"
	case !base.stable() || !current.stable():
		where.Note = "运行配置、节点选择或网络缺失或在采样期间变化，本轮不判断新旧"
	case !where.Comparable:
		where.Note = "两次快照间运行配置、节点选择或网络变化，本轮不判断新旧"
	}
	if where.Comparable {
		where.Note = "两端快照一致，不能排除中途变化后复原"
	}
	if why := incomparable(base, current); why != "" {
		where.Note += "（" + why + "）"
	}
	a := associate(base, current, req.Sites, req.Client, req.Browser)
	for i := range a.list {
		a.list[i].Binding.Round = round
	}
	report := &DiagReport{
		Round: round, Partial: failure != "", Request: req, StartedAt: started.Format(clockLayout),
		BaselineAt: base.window(), FinishedAt: finished.Format(clockMillis),
		Context: where, Connections: a.list, Others: a.others[0] + a.others[1], Truncated: a.truncated, BadRecords: a.bad,
		Notes: []string{
			"快照不是完整会话清单：短连接可能漏掉，复用连接可能承载多条请求，同一 UDP 套接字可能只记录首个目的地。",
			"连接记录不能证明远端所见出口，链路也可能未含前置中转。",
			"新旧只按基线区分，配置更新时刻未提供。",
			"链路项、入口和连接以本轮代号显示。两次快照的计数可能重复包含同一连接。",
		},
	}
	report.Items, report.Matrix, report.Summary = evaluator.evaluate(observations(round, req, samples, failure, a, sent), req.Sites)
	report.Notes = append(report.Notes, probeNotes(sent.results)...)
	redact(report)
	return report
}

// probeNotes claims no more than the probes showed: an attempt is not a sent
// request, and only a response proves a verified certificate or an address.
func probeNotes(results map[string]diagProbe) []string {
	if len(results) == 0 {
		return nil
	}
	responded, addressed := false, false
	for _, r := range results {
		responded = responded || r.responded
		addressed = addressed || r.failure == ""
	}
	notes := []string{"站点探测由 RouteCheck 发起，按当前系统路由尝试；不代表 Claude 等客户端走同一出口。"}
	if responded {
		notes = append(notes, "收到响应的站点，证书校验只表示系统信任链通过，不能排除受信任的本机中间人。HTTP 版本由探测器固定。")
	}
	if addressed {
		notes = append(notes, "出口地址只显示本轮代号，原值不保存。各站只取得一个地址族，族不同时不比较。")
	}
	return notes
}

// redact replaces every observed address with a code of this round before the
// report can be stored. The same address keeps the same code everywhere.
func redact(report *DiagReport) {
	codes := map[string]string{}
	code := func(address string) string {
		key := canonicalAddress(address)
		if codes[key] == "" {
			codes[key] = "出口 " + strconv.Itoa(len(codes)+1)
		}
		return codes[key]
	}
	for i := range report.Items {
		it := &report.Items[i]
		if it.Address != "" {
			region := it.Region
			if region == "" {
				region = notProvided
			}
			it.Result.Text = code(it.Address) + " · " + it.Family + " · 地区 " + region
		}
		it.Address, it.Fields = "", nil
	}
	for _, row := range report.Matrix {
		if row.Name != "公网 IP" {
			continue
		}
		for i, cell := range row.Cells {
			if cell.State != diagComplete {
				continue
			}
			parts := strings.Split(cell.Text, " / ")
			for j, part := range parts {
				if _, err := netip.ParseAddr(part); err == nil {
					parts[j] = code(part)
				}
			}
			row.Cells[i].Text = strings.Join(parts, " / ")
		}
	}
}

// wholeRound guards every comparison: evidence taken while anything may have
// moved is shown but never set against other evidence.
func wholeRound(samples [2]diagSample, failure string) bool {
	return failure == "" && samples[0].stable() && samples[1].stable() && samples[0].after == samples[1].after
}

// probeBinding carries real fingerprints only when both snapshots are whole,
// stable and equal. A result taken under anything else is kept but not compared.
func probeBinding(round int, samples [2]diagSample, failure string, result diagProbe) DiagBinding {
	first, second := samples[0].context(), samples[1].context()
	whole := wholeRound(samples, failure)
	field := func(x, y string) string {
		switch {
		case whole:
			return x
		case x == duringSample || y == duringSample:
			return duringSample
		case samples[1].read && known(x, y) && x != y:
			return acrossSamples
		}
		return unknownValue
	}
	return DiagBinding{
		Round: round, Subject: "RouteCheck", Instance: "本轮探测", Line: "当前系统路由（链路未确认）", Expected: "未设置",
		NetworkFP: field(first.Network, second.Network), ConfigFP: field(first.Config, second.Config),
		SelectionFP: field(first.Selection, second.Selection),
		SampledAt:   result.started.Format(clockMillis) + "–" + result.finished.Format(clockMillis), Provider: "站点 trace 端点",
	}
}

// observations is everything a round can honestly claim. Only a site probe
// holds a far-end address, and no allowed set exists to judge it against.
func observations(round int, req DiagRequest, samples [2]diagSample, failure string, a diagAssociation, sent *diagSent) []DiagObservation {
	bind := func(subject, provider, sampled, network, config, selection string) DiagBinding {
		return DiagBinding{
			Round: round, Subject: subject, Instance: unknownValue, Line: "当前运行线路", Expected: "未设置",
			NetworkFP: network, ConfigFP: config, SelectionFP: selection, SampledAt: sampled, Provider: provider,
		}
	}
	unsampled := bind(unknownValue, "未接入", "未采样", unknownValue, unknownValue, unknownValue)
	none := DiagLayer{Text: "无", Source: unknownValue, At: unknownValue}
	unwired := DiagLayer{Text: "首期未接入", Source: unknownValue, At: unknownValue}
	var out []DiagObservation
	for _, site := range diagSites {
		o := DiagObservation{
			ID: "http-" + site, Name: diagSiteNames[site] + " · HTTP 出口", Site: site, Channel: "http", Source: req.Source,
			Binding: unsampled, Config: none, Runtime: none, Result: none,
			Status: diagUnverified, Attribution: attributionNone,
		}
		result, probed := sent.results[site]
		switch {
		case !slices.Contains(req.Sites, site):
			o.Status, o.Reason = diagUnselected, "未选"
		case !req.External:
			o.Reason, o.Unasked = "本轮未授权站点请求", true
		case sent.refused != "":
			o.Reason = "未发送请求：" + sent.refused
		case !probed:
			o.Reason = "未取得结果"
		default:
			o.Binding = probeBinding(round, samples, failure, result)
			attempt := "已尝试探测，未确认是否发出 HTTP 请求"
			if result.responded {
				attempt = "已收到 HTTP 响应"
			}
			o.Runtime = DiagLayer{attempt, "站点探测", o.Binding.SampledAt}
			if result.failure != "" {
				o.Status, o.Reason = diagFailed, result.failure
				break
			}
			o.Status, o.Reason = diagComplete, "已取得站点所见出口"
			o.Evidence, o.Attribution = evidenceRemote, attributionConfirmed
			o.Address, o.Family = result.address.String(), addrFamily(result.address)
			o.Region, o.Fields = result.fields["出口地区"], result.fields
			o.Result = DiagLayer{"已取得", "站点 trace 端点", o.Binding.SampledAt}
		}
		out = append(out, o)
	}

	for i, s := range samples {
		fp := s.context()
		n := strconv.Itoa(i + 1)
		o := DiagObservation{
			ID: "snapshot-" + n, Name: "本机快照 " + n, Channel: "conn", Source: req.Source,
			Binding: bind("本机内核", "内核只读接口", s.window(), fp.Network, fp.Config, fp.Selection),
			Config:  DiagLayer{"模式 " + fp.Mode + " · TUN " + fp.Tun, "内核运行配置", s.window()},
			Runtime: DiagLayer{"相关 " + strconv.Itoa(a.relevant[i]) + " 条，其他 " + strconv.Itoa(a.others[i]) + " 条仅计数", "连接快照", s.window()},
			Result:  none, Status: diagComplete, Reason: "仅本机连接元数据；TUN 开关不能证明流量实际经过",
			Evidence: evidenceLocal, Attribution: attributionNone,
		}
		if !s.listed {
			o.Runtime.Text = "连接列表" + notProvided
		}
		if !s.read {
			o.Config.Text, o.Runtime.Text = notProvided, notProvided
		}
		switch {
		case i == 1 && failure != "":
			o.Status, o.Reason = diagFailed, failure
		case !s.listed:
			o.Status, o.Reason = diagPartial, "连接列表未提供，不能当作没有连接"
		case !s.stable() || fp.Mode == notProvided || fp.Tun == notProvided || s.bad > 0 || a.truncated > 0:
			o.Status, o.Reason = diagPartial, "字段缺失、采样期间变化、记录截断或坏记录，结果不完整"
		}
		out = append(out, o)
	}

	base, current := samples[0].context(), samples[1].context()
	both := samples[1].read
	sampled := samples[0].window()
	if both {
		sampled += " / " + samples[1].window()
	}
	for _, port := range diagUDPPorts {
		var counts []string
		seen := 0
		for i, s := range samples {
			text := "无结果"
			if s.listed {
				text = strconv.Itoa(a.udp[i][port]) + " 条"
				seen += a.udp[i][port]
			}
			counts = append(counts, "快照 "+strconv.Itoa(i+1)+"："+text)
		}
		o := DiagObservation{
			ID: "udp-" + port, Name: "UDP " + port + " 连接", Channel: "conn", Source: req.Source,
			Binding: bind("本机内核", "内核只读接口", sampled, across(base.Network, current.Network, both),
				across(base.Config, current.Config, both), across(base.Selection, current.Selection, both)),
			Config: none, Runtime: DiagLayer{strings.Join(counts, " · "), "连接快照", sampled}, Result: none,
			Status: diagPartial, Reason: "未观察到不等于没有发生", Evidence: evidenceLocal, Attribution: attributionNone,
		}
		switch {
		case !samples[0].listed && !samples[1].listed:
			o.Status, o.Reason = diagUnverified, "连接列表未提供"
		case seen > 0:
			o.Reason, o.Attribution = "全部列为候选或无法归属，不挑选其中一条；两次快照可能重复", attributionCandidate
		}
		out = append(out, o)
	}

	out = append(out, scopeObservation(req, samples, failure, bind("本机内核", "内核只读接口", sampled,
		across(base.Network, current.Network, both), across(base.Config, current.Config, both), across(base.Selection, current.Selection, both))))

	for _, pending := range []struct{ id, name, channel, source string }{
		{"dns-system", "系统 DNS", "dns", "system"},
		{"dns-clash", "Clash DNS", "dns", "system"},
		{"dns-browser", "浏览器 DNS", "dns", "browser"},
		{"ice-chrome", "Chrome WebRTC", "ice", "browser"},
		{"ice-safari", "Safari WebRTC", "ice", "browser"},
		{"stun-native", "原生 STUN", "stun", "system"},
		{"environment", "浏览器语言与时区", "env", "browser"},
	} {
		out = append(out, DiagObservation{
			ID: pending.id, Name: pending.name, Channel: pending.channel, Source: pending.source,
			Binding: unsampled, Config: none, Runtime: none, Result: unwired,
			Status: diagUnverified, Unwired: true, Reason: "首期未接入", Attribution: attributionNone,
		})
	}
	return out
}
