package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const traceHost = "ip-check-origin.leeguoo.com"
const checkHost = "ip-check.leeguoo.com"
const limit = 5 * time.Second

type Measure struct {
	IP, Country    string
	Connect, Total int64
	Timeout        bool
	Failure        string
}

func randomID() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

var physicalRoute = regexp.MustCompile(`(?m)^[ \t]*interface:[ \t]+(en[0-9]+)[ \t]*$`)

// The isolated core is not excluded from the running client's TUN. Only
// reproduce an explicit direct route to the first server, never the exit.
func (s *source) firstInterface(ctx context.Context, node Node) string {
	if !s.Tun || len(node.Hops) == 0 {
		return ""
	}
	ip, _ := s.proxies[node.Hops[0]]["server"].(string)
	if !publicIPv4(ip) {
		return ""
	}
	for _, rule := range s.rules {
		fields := strings.Split(rule, ",")
		if fields[0] == "MATCH" {
			break
		}
		if len(fields) < 3 || fields[0] != "IP-CIDR" || fields[1] != ip+"/32" {
			continue
		}
		if fields[2] != "DIRECT" {
			return ""
		}
		out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "-inet", "default").Output()
		if parts := physicalRoute.FindSubmatch(out); err == nil && len(parts) == 2 {
			return string(parts[1])
		}
		break
	}
	return ""
}

// Never inherit a subscription's listeners, providers, health checks or DNS policy.
func (s *source) isolated(node Node, port int, pass, firstInterface string) ([]byte, error) {
	if node.Problem != "" || len(node.Hops) == 0 {
		return nil, errors.New("无法确认候选路径")
	}
	var proxies []map[string]any
	for i, name := range node.Hops {
		p := s.proxies[name]
		switch p["type"] {
		case "ss", "vmess", "vless", "trojan":
		default:
			return nil, errors.New("此协议暂不支持安全隔离")
		}
		if p["plugin"] != nil || p["smux"] != nil || p["interface-name"] != nil {
			return nil, errors.New("无法隔离插件或指定网卡")
		}
		copy := map[string]any{}
		for k, v := range p {
			copy[k] = v
		}
		copy["name"] = fmt.Sprintf("hop%d", i)
		if i > 0 {
			copy["dialer-proxy"] = fmt.Sprintf("hop%d", i-1)
		} else {
			delete(copy, "dialer-proxy")
			if firstInterface != "" {
				copy["interface-name"] = firstInterface
			}
		}
		proxies = append(proxies, copy)
	}
	exit := fmt.Sprintf("hop%d", len(proxies)-1)
	return yaml.Marshal(map[string]any{
		"bind-address": "127.0.0.1", "port": port, "authentication": []string{"rc:" + pass}, "allow-lan": false, "mode": "rule", "log-level": "silent",
		"tun": map[string]bool{"enable": false}, "dns": map[string]bool{"enable": false}, "proxies": proxies,
		"rules": []string{"DOMAIN," + traceHost + "," + exit, "DOMAIN," + checkHost + "," + exit, "MATCH,REJECT"},
	})
}

func startCore(ctx context.Context, config []byte, addr string) (func(), error) {
	core, _, _, e := clientPaths(ctx)
	if e != nil {
		return nil, e
	}
	dir, e := os.MkdirTemp("", "routecheck-")
	if e != nil {
		return nil, e
	}
	started := false
	defer func() {
		if !started {
			os.RemoveAll(dir)
		}
	}()
	file := filepath.Join(dir, "config.yaml")
	if e = os.WriteFile(file, config, 0600); e != nil {
		return nil, e
	}
	cmd := exec.CommandContext(ctx, core, "-d", dir, "-f", file)
	cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
	if cmd.Start() != nil {
		return nil, errors.New("无法启动隔离内核")
	}
	// Keep the working directory until the process exits.
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop := func() { cmd.Process.Kill(); <-done; os.RemoveAll(dir) }
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		conn, err := net.DialTimeout("tcp", addr, 60*time.Millisecond)
		if err == nil {
			conn.Close()
			if err := os.Remove(file); err != nil {
				stop()
				return nil, errors.New("无法清除隔离配置")
			}
			started = true
			return stop, nil
		}
		select {
		case <-done:
			return nil, errors.New("隔离内核提前退出，请检查节点配置")
		case <-ctx.Done():
		case <-time.After(40 * time.Millisecond):
		}
	}
	stop()
	return nil, errors.New("隔离内核未启动，请检查候选节点和内核版本")
}

func probe(ctx context.Context, s *source, node Node) (m Measure) {
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		m.Failure = "本机端口不可用"
		return
	}
	addr := listener.Addr().String()
	pass := randomID()
	config, e := s.isolated(node, listener.Addr().(*net.TCPAddr).Port, pass, s.firstInterface(ctx, node))
	listener.Close()
	if e != nil {
		m.Failure = e.Error()
		return
	}
	stop, e := startCore(ctx, config, addr)
	if e != nil {
		m.Failure = e.Error()
		return
	}
	defer stop()
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var firstTLS atomic.Int64
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32768}
	tr.DialTLSContext = func(c context.Context, network, target string) (net.Conn, error) {
		if target != traceHost+":443" && target != checkHost+":443" {
			return nil, errors.New("非 Check 地址")
		}
		raw, err := (&net.Dialer{}).DialContext(c, "tcp4", addr)
		if err != nil {
			return nil, err
		}
		success := false
		defer func() {
			if !success {
				raw.Close()
			}
		}()
		cancelDial := context.AfterFunc(c, func() { raw.Close() })
		defer cancelDial()
		raw.SetDeadline(start.Add(limit))
		auth := base64.StdEncoding.EncodeToString([]byte("rc:" + pass))
		if _, err = fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth); err != nil {
			return nil, err
		}
		res, err := http.ReadResponse(bufio.NewReader(io.LimitReader(raw, 8192)), &http.Request{Method: "CONNECT"})
		if err != nil || res.StatusCode != 200 {
			return nil, errors.New("候选连接失败")
		}
		conn := tls.Client(raw, &tls.Config{ServerName: strings.TrimSuffix(target, ":443"), MinVersion: tls.VersionTLS12})
		if err = conn.HandshakeContext(c); err != nil {
			return nil, err
		}
		firstTLS.CompareAndSwap(0, time.Since(start).Milliseconds())
		success = true
		return conn, nil
	}
	client := http.Client{Transport: tr, CheckRedirect: denyRedirect}
	defer func() {
		m.Total = time.Since(start).Milliseconds()
		if ctx.Err() == context.DeadlineExceeded || m.Total >= limit.Milliseconds() {
			m.Timeout = true
			m.Failure = "Check 超时"
		}
	}()
	// Independent HTTPS requests share the same deadline. Collect both before
	// reading timing fields or stopping the isolated core.
	urls := []string{"https://" + traceHost + "/cdn-cgi/trace", "https://" + checkHost + "/"}
	results := make([]Measure, len(urls))
	var wg sync.WaitGroup
	for i, url := range urls {
		wg.Go(func() { results[i] = checkURL(ctx, &client, url) })
	}
	wg.Wait()
	m.Connect = firstTLS.Load()
	m.IP, m.Country = results[0].IP, results[0].Country
	for i, r := range results {
		if r.Failure != "" {
			m.Failure = []string{"出口探测", "检测页"}[i] + " · " + r.Failure
			break
		}
	}
	return
}

func checkURL(ctx context.Context, client *http.Client, url string) (m Measure) {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := client.Do(req)
	if err != nil {
		m.Failure = "无法完成 Check 连接或 TLS 验证"
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()
	if err != nil || len(body) >= 2<<20 || len(body) == 0 || resp.StatusCode != 200 {
		m.Failure = fmt.Sprintf("Check 响应无效（HTTP %d）", resp.StatusCode)
		return
	}
	if req.URL.Host == traceHost {
		m.IP, m.Country, err = parseTrace(string(body))
		if err != nil {
			m.Failure = err.Error()
			return
		}
	}
	return
}

func parseTrace(raw string) (string, string, error) {
	var ip, cc string
	for line := range strings.Lines(raw) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ip":
			ip = v
		case "loc":
			cc = v
		}
	}
	if !publicIPv4(ip) || !countryCode.MatchString(cc) {
		return "", "", errors.New("Check 未返回有效的公网 IPv4 地址和地区")
	}
	return ip, cc, nil
}
