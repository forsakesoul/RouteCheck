package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const proxiesOff = `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
  }
  FTPPassive : 1
  HTTPEnable : 0
  HTTPSEnable : 0
  ProxyAutoConfigEnable : 0
}
`

func external() DiagRequest {
	r := consent()
	r.External, r.ExternalSites = true, slices.Clone(r.Sites)
	return r
}

type fakeSites struct {
	mu      sync.Mutex
	calls   []string
	address map[string]string
	failure map[string]string
	probes  atomic.Int32
}

// probing returns a collector whose outbound side is entirely synthetic.
func probing(k *fakeKernel, f *fakeSites) *Diagnostics {
	d := fakeDiagnostics(k)
	d.proxy = func(context.Context) (string, error) { return proxiesOff, nil }
	d.environ = func() []string { return []string{"HOME=/synthetic", "NO_PROXY=x", "HTTP_PROXY="} }
	d.isPublic = syntheticEvaluator().isPublic
	d.probe = func(_ context.Context, site string) diagProbe {
		f.probes.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, site)
		now := time.Now()
		if f.failure[site] != "" {
			return diagProbe{failure: f.failure[site], started: now, finished: now}
		}
		address := f.address[site]
		if address == "" {
			address = addrA
		}
		a := netip.MustParseAddr(address).Unmap()
		return diagProbe{address: a, started: now, finished: now,
			fields: map[string]string{"出口地区": "US", "IP 协议": addrFamily(a)}}
	}
	return d
}

func run(t *testing.T, d *Diagnostics, req DiagRequest) DiagState {
	t.Helper()
	if _, err := d.Start(req); err != nil {
		t.Fatal(err)
	}
	return settle(t, d)
}

func TestDiagSendGate(t *testing.T) {
	for name, edit := range map[string]func(*fakeKernel, *Diagnostics, *DiagRequest){
		"not granted": func(_ *fakeKernel, _ *Diagnostics, r *DiagRequest) { r.External, r.ExternalSites = false, nil },
		"tun off": func(k *fakeKernel, _ *Diagnostics, _ *DiagRequest) {
			k.reply["configs"] = `{"mode":"rule","tun":{"enable":false}}`
		},
		"tun unknown": func(k *fakeKernel, _ *Diagnostics, _ *DiagRequest) { k.reply["configs"] = `{"mode":"rule"}` },
		"direct mode": func(k *fakeKernel, _ *Diagnostics, _ *DiagRequest) {
			k.reply["configs"] = `{"mode":"direct","tun":{"enable":true}}`
		},
		"unstable baseline": func(k *fakeKernel, _ *Diagnostics, _ *DiagRequest) { k.reply["proxies"] = `{}` },
		"no network": func(_ *fakeKernel, d *Diagnostics, _ *DiagRequest) {
			d.network = func() ([]string, error) { return nil, nil }
		},
		"system proxy": func(_ *fakeKernel, d *Diagnostics, _ *DiagRequest) {
			d.proxy = func(context.Context) (string, error) {
				return strings.Replace(proxiesOff, "HTTPSEnable : 0", "HTTPSEnable : 1", 1), nil
			}
		},
		"pac": func(_ *fakeKernel, d *Diagnostics, _ *DiagRequest) {
			d.proxy = func(context.Context) (string, error) {
				return strings.Replace(proxiesOff, "ProxyAutoConfigEnable : 0", "ProxyAutoConfigEnable : 1", 1), nil
			}
		},
		"proxy unreadable": func(_ *fakeKernel, d *Diagnostics, _ *DiagRequest) {
			d.proxy = func(context.Context) (string, error) { return proxiesOff, io.EOF }
		},
		"environment": func(_ *fakeKernel, d *Diagnostics, _ *DiagRequest) {
			d.environ = func() []string { return []string{"all_proxy=socks5://synthetic"} }
		},
		"proxy reader unset": func(_ *fakeKernel, d *Diagnostics, _ *DiagRequest) { d.proxy = nil },
		"environment unset":  func(_ *fakeKernel, d *Diagnostics, _ *DiagRequest) { d.environ = nil },
	} {
		k, f := newFakeKernel(), &fakeSites{}
		d, req := probing(k, f), external()
		proxyReads := 0
		read := d.proxy
		d.proxy = func(ctx context.Context) (string, error) { proxyReads++; return read(ctx) }
		edit(k, d, &req)
		r := run(t, d, req).Report
		if f.probes.Load() != 0 || r == nil {
			t.Fatalf("%s sent %d: %+v", name, f.probes.Load(), r)
		}
		it := item(t, r, "http-claude")
		if it.Status != diagUnverified || it.Reason == "" {
			t.Fatalf("%s: %+v", name, it)
		}
		if name == "not granted" && (proxyReads != 0 || it.Reason != "本轮未授权站点请求" || r.Summary.Completeness.Applicable != 4) {
			t.Fatalf("%s: %d %+v %+v", name, proxyReads, it, r.Summary)
		}
		// An incomplete snapshot also leaves the rule scope unverified rather than inapplicable.
		applicable := 7
		if name == "tun unknown" || name == "unstable baseline" || name == "no network" {
			applicable = 8
		}
		if name != "not granted" && (!strings.Contains(it.Reason, "未发送请求") || r.Summary.Completeness.Applicable != applicable) {
			t.Fatalf("%s: %+v %+v", name, it, r.Summary)
		}
	}
	// No prober at all, and a grant that does not match the selection.
	d := probing(newFakeKernel(), &fakeSites{})
	d.probe = nil
	if it := item(t, run(t, d, external()).Report, "http-claude"); !strings.Contains(it.Reason, "站点探测未配置") {
		t.Fatalf("%+v", it)
	}
	f := &fakeSites{}
	d = probing(newFakeKernel(), f)
	for name, edit := range map[string]func(*DiagRequest){
		"narrower": func(r *DiagRequest) { r.ExternalSites = r.ExternalSites[:1] },
		"other":    func(r *DiagRequest) { r.Sites = []string{"claude"}; r.ExternalSites = []string{"chatgpt"} },
		"empty":    func(r *DiagRequest) { r.ExternalSites = nil },
		"unasked":  func(r *DiagRequest) { r.External = false },
		"no local": func(r *DiagRequest) { r.Consent = false },
	} {
		req := external()
		edit(&req)
		if _, err := d.Start(req); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Cancelled while the system proxy switches are being read.
	d.proxy = func(ctx context.Context) (string, error) { d.Cancel(1); <-ctx.Done(); return proxiesOff, nil }
	if s := run(t, d, external()); s.Status != "cancelled" || f.probes.Load() != 0 {
		t.Fatalf("%+v %d", s, f.probes.Load())
	}
}

func TestDiagSystemProxyReply(t *testing.T) {
	for name, c := range map[string]struct {
		out  string
		want bool
	}{
		"off":             {proxiesOff, true},
		"empty":           {"", false},
		"no https":        {"<dictionary> {\n HTTPEnable : 0\n}", false},
		"socks":           {"<dictionary> {\n HTTPEnable : 0\n HTTPSEnable : 0\n SOCKSEnable : 1\n}", false},
		"scoped":          {"<dictionary> {\n HTTPEnable : 0\n HTTPSEnable : 0\n __SCOPED__ : <dictionary> {\n  en0 : <dictionary> {\n   HTTPEnable : 1\n  }\n }\n}", false},
		"only scoped":     {"<dictionary> {\n __SCOPED__ : <dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n }\n}", false},
		"twice":           {"<dictionary> {\n HTTPEnable : 0\n HTTPEnable : 0\n HTTPSEnable : 0\n}", false},
		"not a number":    {"<dictionary> {\n HTTPEnable : no\n HTTPSEnable : 0\n}", false},
		"truncated":       {"<dictionary> {\n HTTPEnable : 0\n HTTPSEnable : 0\n x : <array> {\n}", false},
		"discovery":       {"<dictionary> {\n HTTPEnable : 0\n HTTPSEnable : 0\n ProxyAutoDiscoveryEnable : 1\n}", false},
		"not configured":  {"<dictionary> {\n HTTPEnable : 0\n HTTPSEnable : 0\n}", true},
		"unexpected line": {"<dictionary> {\n HTTPEnable : 0\n HTTPSEnable : 0\n junk\n}", false},
	} {
		if got := systemProxyOff(c.out); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// One request per granted site, after the baseline and before the second
// snapshot.
func TestDiagSendOrder(t *testing.T) {
	k, f := newFakeKernel(), &fakeSites{}
	d := probing(k, f)
	var seen []int
	inner := d.probe
	d.probe = func(ctx context.Context, site string) diagProbe {
		time.Sleep(20 * time.Millisecond)
		result := inner(ctx, site)
		k.set(func() { seen = append(seen, len(k.paths)) })
		return result
	}
	r := run(t, d, external()).Report
	slices.Sort(f.calls)
	if !slices.Equal(f.calls, []string{"chatgpt", "claude", "routecheck"}) || !slices.Equal(seen, []int{7, 7, 7}) || len(k.paths) != 14 {
		t.Fatalf("%v %v %d", f.calls, seen, len(k.paths))
	}
	if r.Summary.Headline != "已取得站点结果，未设置允许集合" || r.Summary.Consistency[0] != "系统默认 · IPv4 · 3 站地址一致" {
		t.Fatalf("%+v", r.Summary)
	}
	b := item(t, r, "http-claude").Binding
	if b.Subject != "RouteCheck" || b.Instance != "本轮探测" || b.Line != "当前系统路由（链路未确认）" {
		t.Fatalf("%+v", b)
	}
	// Only the granted sites, when fewer are selected.
	f.calls = nil
	req := external()
	req.Sites, req.ExternalSites = []string{"claude"}, []string{"claude"}
	r = run(t, d, req).Report
	if !slices.Equal(f.calls, []string{"claude"}) || item(t, r, "http-chatgpt").Reason != "未选" {
		t.Fatalf("%v", f.calls)
	}
}

func TestDiagProbeComparison(t *testing.T) {
	differ := map[string]string{"claude": addrB, "chatgpt": "::ffff:" + addrA}
	k, f := newFakeKernel(), &fakeSites{address: differ}
	r := run(t, probing(k, f), external()).Report
	text := func(id string) string { return item(t, r, id).Result.Text }
	if text("http-routecheck") != "出口 1 · IPv4 · 地区 US" || text("http-claude") != "出口 2 · IPv4 · 地区 US" ||
		text("http-chatgpt") != text("http-routecheck") || r.Summary.Consistency[0] != "系统默认 · IPv4 · 3 站地址存在差异" {
		t.Fatalf("%q %q %q %+v", text("http-routecheck"), text("http-claude"), text("http-chatgpt"), r.Summary)
	}
	if r.Matrix[0].Differs != "differs" || r.Matrix[0].Cells[0].Text != "出口 1" || r.Matrix[0].Cells[1].Text != "出口 2" || r.Matrix[0].Cells[2].Text != "出口 1" {
		t.Fatalf("%+v", r.Matrix[0])
	}
	// Different families are not compared and neither is called unavailable.
	r = run(t, probing(newFakeKernel(), &fakeSites{address: map[string]string{"claude": "2001:db8::7"}, failure: map[string]string{"chatgpt": probeTimeout}}), external()).Report
	if r.Summary.Consistency[0] != "不足以对照" || item(t, r, "http-claude").Family != "IPv6" ||
		item(t, r, "http-chatgpt").Status != diagFailed || r.Matrix[0].Cells[2].Text != "检测失败："+probeTimeout ||
		r.Summary.Headline != "已取得部分站点结果，未设置允许集合" {
		t.Fatalf("%+v %+v", r.Summary, r.Matrix[0])
	}

	// Anything less than two equal and stable snapshots keeps the results out of
	// every comparison.
	type change struct {
		name, note string
		apply      func(*fakeKernel, *Diagnostics)
	}
	during := func(edit func(*fakeKernel, *Diagnostics)) func(*fakeKernel, *Diagnostics) {
		return func(k *fakeKernel, d *Diagnostics) {
			d.wait = func(context.Context, time.Duration) error { k.set(func() { edit(k, d) }); return nil }
		}
	}
	for _, c := range []change{
		{"second fails", "", func(k *fakeKernel, _ *Diagnostics) { k.failAfter = 7 }},
		{"second closing read fails", "缺失", func(k *fakeKernel, _ *Diagnostics) { k.failAfter = 11 }},
		{"config", "运行配置跨快照变化", during(func(k *fakeKernel, _ *Diagnostics) { k.reply["rules"] = `{"rules":[]}` })},
		{"selection", "节点选择跨快照变化", during(func(k *fakeKernel, _ *Diagnostics) {
			k.reply["proxies"] = `{"proxies":{"group":{"now":"other","type":"Selector"}}}`
		})},
		{"network", "网络跨快照变化", during(func(_ *fakeKernel, d *Diagnostics) {
			d.network = func() ([]string, error) { return []string{"10.1.1.1/24"}, nil }
		})},
		{"missing later", "节点选择缺失", during(func(k *fakeKernel, _ *Diagnostics) { k.reply["proxies"] = `{}` })},
	} {
		k := newFakeKernel()
		d := probing(k, &fakeSites{})
		c.apply(k, d)
		r := run(t, d, external()).Report
		if r.Context.Comparable || !strings.Contains(r.Context.Note, c.note) || r.Summary.Consistency[0] != "不足以对照" || r.Matrix[0].Differs != "insufficient" {
			t.Fatalf("%s: %+v %+v", c.name, r.Context, r.Summary)
		}
		it := item(t, r, "http-claude")
		b := it.Binding
		if it.Status != diagComplete || it.Result.Text != "出口 1 · IPv4 · 地区 US" || known(b.NetworkFP, b.ConfigFP, b.SelectionFP) {
			t.Fatalf("%s: %+v", c.name, it)
		}
		// None of the three may look valid on its own.
		for _, fp := range []string{b.NetworkFP, b.ConfigFP, b.SelectionFP} {
			if known(fp) {
				t.Fatalf("%s: %+v", c.name, b)
			}
		}
	}
}

func TestDiagProbeRedaction(t *testing.T) {
	k, f := newFakeKernel(), &fakeSites{address: map[string]string{"routecheck": "203.0.113.77", "claude": "2001:db8::77"}}
	d := probing(k, f)
	state := run(t, d, external())
	raw, _ := json.Marshal(state)
	for _, secret := range []string{"203.0.113", "2001:db8", addrA, "synthetic"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("leaked %s: %s", secret, raw)
		}
	}
	// The stored report holds no raw value either, serialised or not.
	for _, it := range state.Report.Items {
		if it.Address != "" || it.Fields != nil {
			t.Fatalf("%+v", it)
		}
	}
}

func TestDiagProbeLifecycle(t *testing.T) {
	k := newFakeKernel()
	d := probing(k, &fakeSites{})
	first := run(t, d, external()).Report
	entered := make(chan struct{}, 3)
	var stopped atomic.Int32
	d.probe = func(ctx context.Context, _ string) diagProbe {
		entered <- struct{}{}
		<-ctx.Done()
		stopped.Add(1)
		return diagProbe{failure: probeCancelled}
	}
	await := func() {
		for range 3 {
			<-entered
		}
	}
	running, _ := d.Start(external())
	await()
	d.Cancel(running.Round)
	if s := settle(t, d); s.Status != "cancelled" || s.Report != first || stopped.Load() != 3 {
		t.Fatalf("%+v %d", s, stopped.Load())
	}
	d.Start(external())
	await()
	d.Revoke()
	if s := settle(t, d); s.Report != nil || stopped.Load() != 6 {
		t.Fatalf("%+v %d", s, stopped.Load())
	}
	d.timeout = 30 * time.Millisecond
	d.wait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	s := run(t, d, external())
	await()
	if s.Status != "timeout" || stopped.Load() != 9 || !s.Report.Partial || item(t, s.Report, "http-claude").Binding.ConfigFP != unknownValue {
		t.Fatalf("%+v %d", s, stopped.Load())
	}
	d.timeout, d.wait = time.Minute, sleepContext
	d.Start(external())
	await()
	d.shutdown()
	// Shutdown returns only once every probe has.
	if s := d.State(); s.Report != nil || stopped.Load() != 12 {
		t.Fatalf("%+v %d", s, stopped.Load())
	}
}

func TestDiagOwnConnections(t *testing.T) {
	k := newFakeKernel()
	k.reply["connections"] = `{"connections":[` + record("own", "2030-01-01T00:00:00Z",
		`"network":"tcp","host":"claude.ai","destinationPort":"443","processPath":"/Applications/RouteCheck.app/Contents/MacOS/RouteCheck"`) + `]}`
	c := run(t, fakeDiagnostics(k), consent()).Report.Connections[0]
	if c.Process != ownLabel || c.Attribution != attributionNone {
		t.Fatalf("%+v", c)
	}
}

// siteStandIn is a loopback TLS server holding the certificate of all three
// hosts. Every dial of the prober is redirected to it.
func siteStandIn(t *testing.T, handler http.HandlerFunc) diagProber {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{traceHost, "claude.ai", "chatgpt.com"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := x509.ParseCertificate(der)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.EnableHTTP2 = true
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	address := server.Listener.Addr().String()
	return diagProber{
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		roots: roots, isPublic: syntheticEvaluator().isPublic, timeout: 5 * time.Second,
	}
}

func TestDiagProbeTransport(t *testing.T) {
	// A proxy in the environment must not be consulted.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	trace := func(ip, host string) string {
		return "fl=marker\nh=" + host + "\nip=" + ip + "\nts=1\nuag=marker\ncolo=SJC\nloc=US\nwarp=off\ngateway=marker\n"
	}
	var requests atomic.Int32
	var served atomic.Pointer[http.HandlerFunc]
	serve := func(h http.HandlerFunc) { served.Store(&h) }
	p := siteStandIn(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.URL.Path != diagTracePath || r.Proto != "HTTP/1.1" || r.UserAgent() != "RouteCheck" ||
			r.Header.Get("Cookie")+r.Header.Get("Authorization")+r.Header.Get("Accept-Encoding") != "" {
			t.Errorf("request %s %s %s %v", r.Method, r.URL, r.Proto, r.Header)
		}
		(*served.Load())(w, r)
	})
	body := func(text string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, text) }
	}
	check := func(name, site, failure string) diagProbe {
		t.Helper()
		requests.Store(0)
		result := p.probe(t.Context(), site)
		// Never a second request, whatever went wrong.
		if result.failure != failure || requests.Load() > 1 {
			t.Fatalf("%s: %q after %d requests", name, result.failure, requests.Load())
		}
		// Only these failures happen after a response was obtained.
		answered := failure == "" || failure == probeStatus || failure == probeFormat || name == "large body" || name == "cut body"
		if result.responded != answered {
			t.Fatalf("%s: responded=%v", name, result.responded)
		}
		return result
	}
	for site, host := range diagProbeHosts {
		serve(body(trace(addrA, host)))
		got := check(site, site, "")
		if got.address.String() != addrA || got.fields["出口地区"] != "US" || got.fields["边缘机房"] != "SJC" || got.fields["WARP"] != "off" ||
			got.fields["Gateway"] != "" || got.fields["TLS 版本"] != "TLS 1.3" || got.fields["密钥交换组"] == "" ||
			got.fields["响应状态"] != "200" || got.fields["响应完成"] == "" || requests.Load() != 1 {
			t.Fatalf("%s: %+v", site, got)
		}
		raw, _ := json.Marshal(got.fields)
		if strings.Contains(string(raw), "marker") {
			t.Fatalf("kept %s", raw)
		}
	}
	for ip, family := range map[string]string{"2001:db8::9": "IPv6", "::ffff:" + addrB: "IPv4"} {
		serve(body(trace(ip, "claude.ai")))
		if got := check(ip, "claude", ""); got.fields["IP 协议"] != family {
			t.Fatalf("%s: %+v", ip, got)
		}
	}
	for name, text := range map[string]string{
		"wrong host": trace(addrA, "example.invalid"), "repeated key": trace(addrA, "claude.ai") + "ip=" + addrA + "\n",
		"private": trace("10.0.0.1", "claude.ai"), "not an address": trace("marker", "claude.ai"),
		"zone": trace("fe80::1%en0", "claude.ai"), "not key value": "<html>\n", "empty": "",
	} {
		serve(body(text))
		check(name, "claude", probeFormat)
	}
	serve(body(trace(addrA, "claude.ai") + "x=" + strings.Repeat("a", diagBodyLimit)))
	check("large body", "claude", probeOversize)
	serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Large", strings.Repeat("a", diagHeaderLimit+4096))
	})
	check("large header", "claude", probeOversize)
	serve(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) })
	check("redirect", "claude", probeStatus)
	serve(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	check("disconnect", "claude", probeConnect)
	if requests.Load() != 1 {
		t.Fatalf("disconnect: %d requests", requests.Load())
	}
	serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, "h=")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	check("cut body", "claude", probeConnect)
	release := make(chan struct{})
	defer close(release)
	serve(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	p.timeout = 100 * time.Millisecond
	check("slow", "claude", probeTimeout)
	p.timeout = 5 * time.Second

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	requests.Store(0)
	if got := p.probe(cancelled, "claude"); got.failure != probeCancelled || requests.Load() != 0 {
		t.Fatalf("%+v %d", got, requests.Load())
	}
	serve(body(trace(addrA, "claude.ai")))
	trusted := p.roots
	p.roots = x509.NewCertPool()
	check("untrusted certificate", "claude", probeCert)
	p.roots = trusted
	p.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "203.0.113.5", Name: "claude.ai"}}
	}
	check("resolve", "claude", probeResolve)
	if got := p.probe(t.Context(), "elsewhere"); got.failure == "" {
		t.Fatal("unknown site dialled")
	}
}

// What the report says happened must not exceed what the probes can show.
func TestDiagProbeStatements(t *testing.T) {
	const (
		attempted = "已尝试探测，未确认是否发出 HTTP 请求"
		answered  = "已收到 HTTP 响应"
	)
	var mu sync.Mutex
	mode, received := map[string]string{}, map[string]int{}
	p := siteStandIn(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received[r.Host]++
		behaviour := mode[r.Host]
		mu.Unlock()
		switch behaviour {
		case "disconnect":
			panic(http.ErrAbortHandler)
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			io.WriteString(w, "h="+r.Host+"\nip="+addrA+"\nloc=US\n")
		}
	})
	dial := p.dial
	every := func(value string) map[string]string {
		return map[string]string{traceHost: value, "claude.ai": value, "chatgpt.com": value}
	}
	all := func(value string) map[string]string {
		return map[string]string{"routecheck": value, "claude": value, "chatgpt": value}
	}
	for _, c := range []struct {
		name               string
		serve, runtime     map[string]string
		edit               func(*diagProber)
		requests           int
		certificate, codes bool
	}{
		{"dial", nil, all(attempted), func(p *diagProber) {
			p.dial = func(context.Context, string, string) (net.Conn, error) { return nil, io.ErrClosedPipe }
		}, 0, false, false},
		{"certificate", nil, all(attempted), func(p *diagProber) { p.roots = x509.NewCertPool() }, 0, false, false},
		{"disconnect", every("disconnect"), all(attempted), nil, 3, false, false},
		{"status", every("500"), all(answered), nil, 3, true, false},
		{"success", nil, all(answered), nil, 3, true, true},
		{"mixed", map[string]string{"claude.ai": "500", "chatgpt.com": "disconnect"},
			map[string]string{"routecheck": answered, "claude": answered, "chatgpt": attempted}, nil, 3, true, true},
	} {
		prober := p
		prober.dial = dial
		if c.edit != nil {
			c.edit(&prober)
		}
		mu.Lock()
		mode = c.serve
		clear(received)
		mu.Unlock()
		d := probing(newFakeKernel(), &fakeSites{})
		d.probe = prober.probe
		r := run(t, d, external()).Report
		for site, want := range c.runtime {
			if got := item(t, r, "http-"+site).Runtime.Text; got != want {
				t.Fatalf("%s %s: %q", c.name, site, got)
			}
		}
		mu.Lock()
		total := 0
		for host, n := range received {
			if n > 1 {
				t.Fatalf("%s: %d requests to %s", c.name, n, host)
			}
			total += n
		}
		mu.Unlock()
		notes := strings.Join(r.Notes, "\n")
		if total != c.requests || !strings.Contains(notes, "站点探测由 RouteCheck 发起") || strings.Contains(notes, "请求由") ||
			strings.Contains(notes, "证书校验") != c.certificate || strings.Contains(notes, "出口地址只显示") != c.codes {
			t.Fatalf("%s: %d %s", c.name, total, notes)
		}
	}
	// A refused or ungranted round attempted nothing and says nothing of probes.
	for _, req := range []DiagRequest{consent(), external()} {
		k := newFakeKernel()
		k.reply["configs"] = `{"mode":"direct","tun":{"enable":true}}`
		r := run(t, probing(k, &fakeSites{}), req).Report
		if item(t, r, "http-claude").Runtime.Text != "无" || strings.Contains(strings.Join(r.Notes, ""), "站点探测") {
			t.Fatalf("%+v", r.Notes)
		}
	}
}

// The report ends no earlier than anything it contains, with or without a
// second snapshot.
func TestDiagReportFinish(t *testing.T) {
	var ticks atomic.Int64
	clock := func() time.Time {
		return time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC).Add(time.Duration(ticks.Add(1)) * 100 * time.Millisecond)
	}
	var previous *DiagReport
	for _, failAfter := range []int{0, 7} {
		k := newFakeKernel()
		k.failAfter = failAfter
		d := probing(k, &fakeSites{})
		d.now = clock
		d.probe = func(context.Context, string) diagProbe {
			started := clock()
			return diagProbe{failure: probeTimeout, started: started, finished: clock()}
		}
		r := run(t, d, external()).Report
		if r.Partial != (failAfter > 0) {
			t.Fatalf("%+v", r)
		}
		ends := []string{r.BaselineAt}
		for _, it := range r.Items {
			ends = append(ends, it.Binding.SampledAt)
		}
		for _, window := range ends {
			if _, end, ok := strings.Cut(window, "–"); ok && !strings.Contains(window, "/") && r.FinishedAt < end {
				t.Fatalf("finished %s before %s", r.FinishedAt, window)
			}
		}
		previous = r
		// A later round without a baseline keeps this report and its time.
		finished := r.FinishedAt
		k.set(func() { k.fail = io.ErrClosedPipe })
		if s := run(t, d, external()); s.Report != previous || s.Report.FinishedAt != finished {
			t.Fatalf("%+v", s)
		}
	}
}

// The page names the targets to the user; they must be the ones dialled.
func TestDiagPageTargets(t *testing.T) {
	for site, host := range diagProbeHosts {
		if !strings.Contains(diagnosticsScript, site+`: "https://`+host+diagTracePath+`",`) {
			t.Errorf("page does not name %s as dialled", site)
		}
	}
	if n := strings.Count(diagnosticsScript, diagTracePath+`"`); n != len(diagProbeHosts) {
		t.Errorf("page names %d targets", n)
	}
}
