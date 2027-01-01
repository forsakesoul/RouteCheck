package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

const (
	diagProbeTimeout = 7 * time.Second
	diagBodyLimit    = 8 << 10
	diagHeaderLimit  = 32 << 10
	diagUserAgent    = "RouteCheck"
	diagTracePath    = "/cdn-cgi/trace"

	probeResolve   = "解析失败"
	probeConnect   = "连接失败"
	probeTLS       = "TLS 失败"
	probeCert      = "证书校验失败"
	probeStatus    = "HTTP 状态异常"
	probeTimeout   = "超时"
	probeFormat    = "响应格式无法识别"
	probeOversize  = "响应超限"
	probeCancelled = "已取消"
)

// diagProbeHosts is the whole set of destinations. A request names a site, never
// an address.
var diagProbeHosts = map[string]string{"routecheck": traceHost, "claude": "claude.ai", "chatgpt": "chatgpt.com"}

var diagTraceValues = []struct {
	key, field string
	format     *regexp.Regexp
}{
	{"loc", "出口地区", regexp.MustCompile(`^[A-Z]{2}$`)},
	{"colo", "边缘机房", regexp.MustCompile(`^[A-Z]{3}$`)},
	{"warp", "WARP", regexp.MustCompile(`^(off|on|plus)$`)},
	{"gateway", "Gateway", regexp.MustCompile(`^(off|on)$`)},
}

// diagProbe is what one site request yielded. It never crosses to the page.
type diagProbe struct {
	// responded is the only proof that an HTTP request reached the site. A
	// written request may still sit unflushed, so nothing earlier shows it.
	responded         bool
	failure           string
	address           netip.Addr
	fields            map[string]string
	started, finished time.Time
}

type diagProber struct {
	dial     func(context.Context, string, string) (net.Conn, error)
	roots    *x509.CertPool // nil means the system trust store
	isPublic func(netip.Addr) bool
	timeout  time.Duration
}

// probe sends at most one request. The transport is used directly, so there is
// no redirect, cookie or credential handling, and a connection is never reused,
// which is the only case in which the standard library would send a GET again.
func (p diagProber) probe(parent context.Context, site string) (result diagProbe) {
	result.started = time.Now()
	defer func() { result.finished = time.Now() }()
	host := diagProbeHosts[site]
	if host == "" {
		result.failure = probeConnect
		return result
	}
	ctx, cancel := context.WithTimeout(parent, p.timeout)
	defer cancel()

	var dialed, connected, handshaken atomic.Bool
	var handshakeAt, firstByteAt atomic.Int64
	// Closed before returning, so the second snapshot does not list it.
	var held atomic.Pointer[net.Conn]
	defer func() {
		if conn := held.Load(); conn != nil {
			(*conn).Close()
		}
	}()
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true, Protocols: protocols,
		MaxResponseHeaderBytes: diagHeaderLimit, TLSHandshakeTimeout: p.timeout,
		TLSClientConfig: &tls.Config{RootCAs: p.roots, MinVersion: tls.VersionTLS12},
		// The transport's dial context outlives the request, so ours is used.
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			if !dialed.CompareAndSwap(false, true) || ctx.Err() != nil {
				return nil, errors.New("second dial refused")
			}
			conn, err := p.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			connected.Store(true)
			held.Store(&conn)
			context.AfterFunc(ctx, func() { conn.Close() })
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	trace := &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				handshaken.Store(true)
				handshakeAt.Store(int64(time.Since(result.started)))
			}
		},
		GotFirstResponseByte: func() { firstByteAt.Store(int64(time.Since(result.started))) },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, "https://"+host+diagTracePath, nil)
	if err != nil {
		result.failure = probeConnect
		return result
	}
	req.Header.Set("User-Agent", diagUserAgent)
	fail := func(err error) diagProbe {
		result.failure = probeCategory(parent, ctx, err, connected.Load(), handshaken.Load())
		return result
	}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	result.responded = true
	if resp.StatusCode != http.StatusOK {
		result.failure = probeStatus
		return result
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, diagBodyLimit+1))
	if err != nil {
		return fail(err)
	}
	done := time.Since(result.started)
	if len(body) > diagBodyLimit {
		result.failure = probeOversize
		return result
	}
	address, fields, ok := parseDiagTrace(string(body), host)
	if !ok || !p.isPublic(address) || resp.TLS == nil {
		result.failure = probeFormat
		return result
	}
	millis := func(d time.Duration) string { return fmt.Sprintf("%d ms", d.Milliseconds()) }
	fields["IP 协议"] = addrFamily(address)
	fields["响应状态"] = "200"
	fields["HTTP 版本"] = "HTTP/1.1（探测器固定）"
	fields["TLS 版本"] = tls.VersionName(resp.TLS.Version)
	if resp.TLS.CurveID != 0 {
		fields["密钥交换组"] = resp.TLS.CurveID.String()
	}
	fields["证书校验"] = "系统信任链通过"
	fields["TLS 握手完成"] = millis(time.Duration(handshakeAt.Load()))
	fields["收到首字节"] = millis(time.Duration(firstByteAt.Load()))
	fields["响应完成"] = millis(done)
	result.address, result.fields = address, fields
	return result
}

// probeCategory reduces an error to a fixed word: the text of a network error
// carries addresses.
func probeCategory(parent, ctx context.Context, err error, connected, handshaken bool) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.Is(parent.Err(), context.Canceled):
		return probeCancelled
	case ctx.Err() != nil || errors.As(err, &timeout) && timeout.Timeout():
		return probeTimeout
	case errors.As(err, &dns):
		return probeResolve
	case errors.As(err, &cert):
		return probeCert
	case connected && !handshaken:
		return probeTLS
	case strings.Contains(err.Error(), "response headers exceeded"):
		return probeOversize
	case strings.Contains(err.Error(), "malformed"):
		return probeFormat
	}
	return probeConnect
}

// parseDiagTrace keeps the address and four constrained values. Every other
// field of the reply is dropped here.
func parseDiagTrace(raw, host string) (netip.Addr, map[string]string, bool) {
	values := map[string]string{}
	for line := range strings.Lines(raw) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if _, twice := values[k]; !ok || twice {
			return netip.Addr{}, nil, false
		}
		values[k] = v
	}
	address, err := netip.ParseAddr(values["ip"])
	if err != nil || address.Zone() != "" || values["h"] != host {
		return netip.Addr{}, nil, false
	}
	fields := map[string]string{}
	for _, t := range diagTraceValues {
		if t.format.MatchString(values[t.key]) {
			fields[t.field] = values[t.key]
		}
	}
	return address.Unmap(), fields, true
}

func readSystemProxy(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
	return string(out), err
}

// systemProxyOff requires HTTP and HTTPS to be stated as off. Any other switch
// may be absent, which the system uses for "not configured".
func systemProxyOff(out string) bool {
	out = strings.TrimSpace(out)
	if !strings.HasPrefix(out, "<dictionary> {") {
		return false
	}
	depth := 0
	top := map[string]bool{}
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		switch {
		case line == "}":
			if depth--; depth < 0 {
				return false
			}
		case strings.HasSuffix(line, "{"):
			depth++
		default:
			key, value, ok := strings.Cut(line, " :")
			if !ok || depth == 0 {
				return false
			}
			if strings.HasSuffix(key, "Enable") {
				if strings.TrimSpace(value) != "0" || depth == 1 && top[key] {
					return false
				}
				if depth == 1 {
					top[key] = true
				}
			}
		}
	}
	return depth == 0 && top["HTTPEnable"] && top["HTTPSEnable"]
}

func proxyEnvironment(environ []string) bool {
	for _, entry := range environ {
		key, value, _ := strings.Cut(entry, "=")
		switch strings.ToLower(key) {
		case "http_proxy", "https_proxy", "all_proxy":
			if value != "" {
				return true
			}
		}
	}
	return false
}

// gate returns why no site request may leave, or "" when every condition holds.
// Only a plain TUN route is accepted: this client ignores the system proxy, so
// sending past a configured one could show the sites the machine's own egress.
func (d *Diagnostics) gate(ctx context.Context, base diagSample) string {
	if d.probe == nil || d.proxy == nil || d.environ == nil {
		return "站点探测未配置"
	}
	fp := base.context()
	switch {
	case ctx.Err() != nil:
		return "本轮已取消"
	case !base.stable():
		return "本机状态缺失或在采样期间变化"
	case fp.Mode != "rule":
		return "内核未确认处于规则模式"
	case fp.Tun != "开启":
		return "未确认 TUN 已开启"
	case proxyEnvironment(d.environ()):
		return "进程环境设置了代理"
	}
	out, err := d.proxy(ctx)
	switch {
	case err != nil:
		return "无法读取系统代理开关"
	case !systemProxyOff(out):
		return "系统代理、自动代理已开启或状态不明"
	case ctx.Err() != nil:
		return "本轮已取消"
	}
	return ""
}
