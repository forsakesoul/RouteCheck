package main

import (
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPreflightPrivacyAndDecisions(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "check.py")
	if err := os.WriteFile(script, []byte(preflightTemplate), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"pass", "block", "unwritable", "setup"} {
		log := filepath.Join(dir, mode)
		cmd := exec.Command("/usr/bin/python3", "-I", "-c", `
import runpy,sys
m=runpy.run_path(sys.argv[1])["main"].__globals__
m["LOG"]=m["Path"](sys.argv[2])
if sys.argv[3]=="unwritable":
    m["LOG"].touch()
if sys.argv[3]!="setup":
    m["TARGET"]="test"
    m["ZONE"]="test"
    m["ADDRESS"]="test"
    for key in ["local","system","zone","git","npm","routes"]:
        exec("def "+key+"(): pass",m)
    def trace(family):
        if family=="-6" and sys.argv[3] in ("block","unwritable"):
            m["block"]("sensitive-value")
    m["trace"]=trace
    m["os"].environ.clear()
    m["ROOT"]=m["LOG"].parent
m["main"]()
`, script, log, mode)
		cmd.Stdin = strings.NewReader("sensitive-prompt")
		err := cmd.Run()
		if (mode == "pass" && err != nil) || (mode != "pass" && cmd.ProcessState.ExitCode() != 2) {
			t.Fatalf("%s: %v", mode, err)
		}
		if mode == "unwritable" {
			continue
		}
		var view guardView
		view.readHistory(log)
		if len(view.History) != 1 || (view.History[0].Status == "passed") != (mode == "pass") {
			t.Fatal(mode, view)
		}
		files, _ := os.ReadDir(log)
		raw, _ := os.ReadFile(filepath.Join(log, files[0].Name()))
		if strings.Contains(string(raw), "sensitive") {
			t.Fatal("unexpected log content")
		}
	}
}

func TestPreflightConnections(t *testing.T) {
	var data guardConnections
	err := json.Unmarshal([]byte(`{"connections":[{"metadata":{"host":"api.anthropic.com","inboundName":"claude-code-guard","specialProxy":"exit"},"chains":["exit","relay"]},{"metadata":{"host":"ip-check-origin.leeguoo.com"}},{"metadata":{"host":"notanthropic.com"}}]}`), &data)
	lines := data.lines()
	if err != nil || len(lines) != 2 || !strings.Contains(lines[0], "专用入口") || !strings.Contains(lines[0], "relay → exit") || !strings.Contains(lines[1], "出口探测") {
		t.Fatal(err, lines)
	}
	if _, err := new(Service).Preflight(); err != stale {
		t.Fatal("missing authorization check")
	}
}

func TestHookDetection(t *testing.T) {
	assertNoLeak := func(t *testing.T, detail string, forbidden ...string) {
		t.Helper()
		for _, f := range append([]string{"/", "~"}, forbidden...) {
			if f != "" && strings.Contains(detail, f) {
				t.Fatalf("HookDetail leaked %q: %q", f, detail)
			}
		}
	}

	// 1. Missing .claude dir
	homeMissing := t.TempDir()
	status, detail := checkClaudeHook(homeMissing)
	if status != "missing" {
		t.Fatalf("expected missing, got %q (%q)", status, detail)
	}
	assertNoLeak(t, detail, homeMissing)

	// 2. .claude is a symlink -> unreadable
	homeLinkDir := t.TempDir()
	realDir := filepath.Join(homeLinkDir, "real")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(homeLinkDir, ".claude")); err != nil {
		t.Fatal(err)
	}
	status, detail = checkClaudeHook(homeLinkDir)
	if status != "unreadable" {
		t.Fatalf("expected unreadable for symlinked .claude, got %q", status)
	}
	assertNoLeak(t, detail, homeLinkDir, realDir)

	// 3. settings.json is a symlink -> unreadable
	homeLinkFile := t.TempDir()
	if err := os.MkdirAll(filepath.Join(homeLinkFile, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(homeLinkFile, "secret.json")
	if err := os.WriteFile(targetFile, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, filepath.Join(homeLinkFile, ".claude", "settings.json")); err != nil {
		t.Fatal(err)
	}
	status, detail = checkClaudeHook(homeLinkFile)
	if status != "unreadable" {
		t.Fatalf("expected unreadable for symlinked settings.json, got %q", status)
	}
	assertNoLeak(t, detail, homeLinkFile, targetFile)

	// 4. FIFO -> unreadable
	homeFIFO := t.TempDir()
	if err := os.MkdirAll(filepath.Join(homeFIFO, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(homeFIFO, ".claude", "settings.json"), 0600); err != nil {
		t.Fatal(err)
	}
	status, detail = checkClaudeHook(homeFIFO)
	if status != "unreadable" {
		t.Fatalf("expected unreadable for FIFO, got %q", status)
	}

	// 5. Oversized (> 256 KiB) -> unreadable
	homeBig := t.TempDir()
	if err := os.MkdirAll(filepath.Join(homeBig, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat(" ", (256<<10)+10)
	if err := os.WriteFile(filepath.Join(homeBig, ".claude", "settings.json"), []byte(big), 0600); err != nil {
		t.Fatal(err)
	}
	status, detail = checkClaudeHook(homeBig)
	if status != "unreadable" {
		t.Fatalf("expected unreadable for oversized file, got %q", status)
	}

	// 6. Fake / async / disabled / suffix-spoof commands -> missing
	homeFake := t.TempDir()
	if err := os.MkdirAll(filepath.Join(homeFake, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	fakeJSON := `{
		"hooks": {
			"UserPromptSubmit": [{
				"hooks": [
					{"type": "command", "command": "echo preflight.py"},
					{"type": "command", "command": "/usr/bin/python3 -I \"$HOME/.claude/hooks/preflight.py\"", "async": true},
					{"type": "command", "command": "/usr/bin/python3 -I \"$HOME/.claude/hooks/preflight.py\"", "enabled": false},
					{"type": "command", "command": "/usr/bin/python3 -I \"$HOME/.claude/hooks/preflight.py\"", "disabled": true},
					{"type": "", "command": "/usr/bin/python3 -I \"$HOME/.claude/hooks/preflight.py\""},
					{"type": "command", "command": "/usr/bin/python3 -I \"$HOME/.claude/hooks/not-preflight.py\""},
					{"type": "command", "command": "python3 -c \"preflight.py\""},
					{"type": "command", "command": "python3 -cpass preflight.py"}
				]
			}]
		}
	}`
	if err := os.WriteFile(filepath.Join(homeFake, ".claude", "settings.json"), []byte(fakeJSON), 0600); err != nil {
		t.Fatal(err)
	}
	status, detail = checkClaudeHook(homeFake)
	if status != "missing" {
		t.Fatalf("expected missing for fake commands, got %q (%q)", status, detail)
	}
	assertNoLeak(t, detail, "not-preflight.py", "echo", homeFake)

	// 6b. disableAllHooks: true -> missing (not installed)
	homeDisabled := t.TempDir()
	if err := os.MkdirAll(filepath.Join(homeDisabled, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	disabledJSON := `{"disableAllHooks": true, "hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "/usr/bin/python3 -I \"$HOME/.claude/hooks/network-check.py\" || exit 2"}]}]}}`
	if err := os.WriteFile(filepath.Join(homeDisabled, ".claude", "settings.json"), []byte(disabledJSON), 0600); err != nil {
		t.Fatal(err)
	}
	status, detail = checkClaudeHook(homeDisabled)
	if status != "missing" {
		t.Fatalf("expected missing when disableAllHooks=true, got %q (%q)", status, detail)
	}
	assertNoLeak(t, detail, homeDisabled)

	// 6c. Top-level null / hooks.UserPromptSubmit: null -> unreadable
	for _, badJSON := range []string{`null`, `{"hooks": null}`, `{"hooks": {"UserPromptSubmit": null}}`} {
		homeNull := t.TempDir()
		if err := os.MkdirAll(filepath.Join(homeNull, ".claude"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(homeNull, ".claude", "settings.json"), []byte(badJSON), 0600); err != nil {
			t.Fatal(err)
		}
		status, detail = checkClaudeHook(homeNull)
		if status != "unreadable" {
			t.Fatalf("expected unreadable for %s, got %q (%q)", badJSON, status, detail)
		}
		assertNoLeak(t, detail, homeNull)
	}

	// 7. Valid preflight.py and network-check.py commands -> installed
	for _, cmd := range []string{
		`/usr/bin/python3 -I "$HOME/.claude/hooks/network-check.py" || exit 2`,
		`python3 ~/.claude/hooks/preflight.py`,
		`/usr/bin/python3 -I "$HOME/.claude/hooks/network-check.py" || { echo "Claude 网络预检失败或不可用，本次提交已取消。" >&2; exit 2; }`,
	} {
		homeOK := t.TempDir()
		if err := os.MkdirAll(filepath.Join(homeOK, ".claude"), 0700); err != nil {
			t.Fatal(err)
		}
		okJSON, _ := json.Marshal(map[string]any{
			"hooks": map[string]any{
				"UserPromptSubmit": []any{
					map[string]any{
						"hooks": []any{
							map[string]any{
								"type":    "command",
								"command": cmd,
								"timeout": 18,
							},
						},
					},
				},
			},
		})
		if err := os.WriteFile(filepath.Join(homeOK, ".claude", "settings.json"), okJSON, 0600); err != nil {
			t.Fatal(err)
		}
		status, detail = checkClaudeHook(homeOK)
		if status != "installed" {
			t.Fatalf("expected installed for %q, got %q (%q)", cmd, status, detail)
		}
		assertNoLeak(t, detail, cmd, "network-check.py", "preflight.py", homeOK)
	}
}

func TestPureTunFailClosed(t *testing.T) {
	for _, tc := range []struct{ mode, stage, reason string }{
		{"offline", "routes", "controller"}, {"staleProxy", "local", "mismatch"}, {"afterProbe", "recheck", "controller"},
	} {
		log := filepath.Join(t.TempDir(), "history")
		cmd := exec.Command("/usr/bin/python3", "-I", "-c", `
import runpy,sys
m=runpy.run_path("preflight.py")["main"].__globals__
m["os"].environ.clear()
m["ROOT"]=m["LOG"]=m["Path"](sys.argv[1])
m["SOCK"]=str(m["ROOT"]/"missing.sock")
m["TARGET"]=m["ADDRESS"]=m["ZONE"]="fixture"
if sys.argv[2]=="staleProxy":
    m["os"].environ["https_proxy"]="http://127.0.0.1:18763"
for name in ["system","zone","git","npm"]:
    exec("def "+name+"(): pass",m)
if sys.argv[2]=="afterProbe":
    def first():
        m["routes"]=original
    original=m["routes"]
    first.__name__="routes"
    m["routes"]=first
    m["trace"]=lambda family: None
else:
    m["trace"]=lambda family: sys.exit(42)
m["main"]()
`, log, tc.mode)
		if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Fatalf("%s: %v", tc.mode, err)
		}
		var v guardView
		v.readHistory(log)
		if len(v.History) != 1 || v.History[0].Steps[tc.stage] != [2]string{"blocked", tc.reason} {
			t.Fatal(tc.mode, v)
		}
	}
}

// Exercise the actual inter-process lock with separate Python interpreters.
// The trace substitute only records address families and never uses the network.
func TestSharedExitProbe(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", `
import json, pathlib, subprocess, sys, time
root=pathlib.Path(sys.argv[1])
worker="""
import os,runpy,sys,time
m=runpy.run_path('preflight.py')['main'].__globals__
root=m['Path'](sys.argv[1])
m['LOG']=root/'history'
m['ROOT']=root
m['os'].environ.clear()
m['TARGET']=m['ADDRESS']=m['ZONE']='fixture'
for name in ('system','zone','git','npm'):
    exec('def '+name+'(): pass',m)
def routes():
    if sys.argv[2]=='offline':
        m['block']('offline','controller')
    return sys.argv[2] if sys.argv[2]!='change' or not (root/'changed').exists() else 'different'
def ready(): (root/('ready.%d'%os.getpid())).touch()
real_pause=m['pause']
def pause():
    m['pause']=real_pause
    ready()
    real_pause()
m['pause']=pause
# Production gives up on a busy stats lock after a few milliseconds and loses the count.
# Exact totals need every writer in, so this worker waits longer on the real lock.
real_summarize=m['summarize']
def summarize():
    real,end=m['fcntl'],time.monotonic()+2
    class Patient:
        def __getattr__(self,name): return getattr(real,name)
        def flock(self,fd,op):
            while True:
                try: return real.flock(fd,op)
                except BlockingIOError:
                    if time.monotonic()>=end: raise
                    time.sleep(.002)
    # Production swallows every failure, so note what left its frame for the parent to report.
    def note(frame,event,arg):
        if event=='exception':
            with (root/('stats-error.%d'%os.getpid())).open('a') as f: print(arg[0].__name__,arg[1],file=f)
        return note
    m['fcntl']=Patient()
    sys.settrace(lambda frame,event,arg: note if frame.f_code is real_summarize.__code__ else None)
    try:
        real_summarize()
    finally:
        sys.settrace(None)
        m['fcntl']=real
m['summarize']=summarize
def trace(family):
    with (root/'calls').open('a') as f:
        print(family,file=f)
    if sys.argv[2]=='fail':
        ready()
        end=time.monotonic()+7
        while not (root/'go').exists():
            assert time.monotonic()<end
            time.sleep(.005)
    if sys.argv[2]=='change':
        (root/'changed').touch()
    time.sleep(.2)
    if sys.argv[2]=='fail' and family=='-6':
        m['block']('failure')
m.update(routes=routes,trace=trace,ipv6_routes=lambda: ("utun",))
if sys.argv[2]=='proxy':
    os.environ['HTTPS_PROXY']='http://127.0.0.1:18763'
m['main']()
"""
# A failing round is released only once every submission of the batch has joined it.
def barrier(key,jobs):
    end=time.monotonic()+6
    while True:
        codes={job.pid:job.poll() for job in jobs}
        missing=[job.pid for job in jobs if not (root/('ready.%d'%job.pid)).exists()]
        exited=any(code is not None for code in codes.values())
        if not exited and not missing: return
        if exited or time.monotonic()>=end: break
        time.sleep(.005)
    for job in jobs: job.kill()
    errs={job.pid:job.communicate()[1] for job in jobs}
    calls=(root/'calls').read_text() if (root/'calls').exists() else ''
    raise AssertionError('barrier %s: %s missing=%s returncodes=%s stderr=%s calls=%r'%(key,'early exit' if exited else 'timeout',missing,codes,errs,calls))
def batch(key,n,expected,probes):
    (root/'go').unlink(missing_ok=True)
    jobs=[]
    try:
        for _ in range(n):
            jobs.append(subprocess.Popen([sys.executable,'-I','-c',worker,str(root),key],stderr=subprocess.PIPE))
        if key=='fail':
            barrier(key,jobs)
            (root/'go').touch()
        for job in jobs:
            _,err=job.communicate(timeout=8)
            assert job.returncode==expected,(key,job.returncode,err)
    finally:
        for job in jobs:
            if job.poll() is None: job.kill()
            job.wait()
    calls=(root/'calls').read_text().splitlines()
    assert sorted(calls)==sorted(['-4','-6']*probes),(key,calls)
batch('same',8,0,1)
cache=root/'history'/'.exit-v1'
original=cache.read_bytes()
batch('same',1,0,1)
assert cache.read_bytes()==original
batch('proxy',1,2,1)
batch('new',1,0,2)
doc=json.loads(cache.read_text())
key,wall,mono=doc['ok']
def ticket(*ok): cache.write_text(json.dumps(dict(doc,ok=list(ok),fails=[])))
ticket(key,wall-31000000000,mono-31000000000)
batch('new',1,0,3)
ticket(key,time.time_ns()+30000000000,mono)
batch('new',1,0,4)
# A controller failure before identity is known leaves other sessions' verdicts alone.
kept=cache.read_bytes()
batch('offline',1,2,4)
assert cache.read_bytes()==kept
batch('new',1,0,4)
batch('fail',4,2,5)
assert json.loads(cache.read_text())['ok'] is None
batch('fail',1,2,6)
batch('change',1,2,7)
assert json.loads(cache.read_text())['ok'] is None
batch('new',1,0,8)
`, dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	var v guardView
	v.readHistory(filepath.Join(dir, "history"))
	counts := map[string]int{}
	for _, r := range v.History {
		counts[r.Probe]++
	}
	notes, _ := filepath.Glob(filepath.Join(dir, "stats-error.*"))
	for _, name := range notes {
		b, _ := os.ReadFile(name)
		t.Logf("%s: %s", filepath.Base(name), b)
	}
	if v.Summary.Total != int64(len(v.History)) || v.Summary.Blocked != 8 || v.Summary.Shared != int64(counts["shared"]) || v.Summary.Live != 8 {
		t.Fatal("concurrent hourly stats", v.Summary, counts)
	}
	if v.HistoryIssue != "" || counts["shared"] == 0 || counts["cache"] == 0 || counts["live"] != 8 {
		t.Fatal(v.HistoryIssue, counts)
	}
}

func TestIPv6Fallback(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", `
import json,runpy,sys,subprocess
from unittest.mock import patch
m=runpy.run_path("preflight.py")["main"].__globals__
m["LOG"]=m["Path"](sys.argv[1])/"log"
m["ADDRESS"]="test"
m["routes"]=lambda:"fixed"
m["check_proxy_absent"]=lambda:None
m["get"]=lambda _:{"tun":{"inet6-address":["fd::1"]}}
table="""Internet6:
Destination Gateway Flags Netif
default fe80::%utun0 UGcIg utun0
::1 ::1 UHL lo0
fe80::%en0/64 link#3 UCI en0
"""
assert m["public_routes"](table)==()
for route in ("2000::/3","2607:6bc0::/32","default"):
    assert m["public_routes"](table+route+" link#3 UG en0\n")
def check(code,expected,v4=0,restore=False,routed=False,wrong=False,unknown=False):
    count=0
    def fake(args,**kw):
        nonlocal count
        if args[0]=="/usr/sbin/netstat":
            count+=1
            extra="2000::/3 link#1 UG utun1" if routed or restore and count>=3 else ""
            return subprocess.CompletedProcess(args,0,table+extra,"")
        if args[0]=="/sbin/route":
            return subprocess.CompletedProcess(args,0,"","error" if unknown else "route: writing to routing socket: not in table")
        assert args[0]=="/usr/bin/curl"
        return subprocess.CompletedProcess(args,code if "-6" in args else v4,
             "ip="+("other" if wrong and "-6" in args else "test")+"\nloc=US\nwarp=off","")
    m["state"].clear()
    with patch("subprocess.run",side_effect=fake):
        m["begin"]()
        for k in ("local","system","zone","git","npm"):
            m["record"](k,"passed")
        with m["exit_cache"]() as cache:
            try:
                m["exits"](cache)
            except SystemExit as e:
                assert e.code==2 and expected=="blocked"
                return
            assert expected!="blocked"
            m["record"]("decision","passed")
            assert m["state"]["steps"]["-6"][0]==expected
            if expected=="warning":
                raw=(m["LOG"]/".exit-v1").read_bytes()
                assert not raw or json.loads(raw)["ok"] is None
for c in (6,22,28,35,60):
    check(c,"blocked")
check(7,"blocked",v4=28)
check(7,"blocked",restore=True)
check(7,"blocked",routed=True)
check(7,"blocked",unknown=True)
check(0,"blocked",wrong=True)
check(7,"warning")
check(0,"passed",routed=True)
assert m["state"]["probe"]=="live"
`, dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	var view guardView
	view.readHistory(filepath.Join(dir, "log"))
	if view.HistoryIssue != "" || len(view.History) != 12 || view.History[1].Steps["-6"] != [2]string{"warning", "no_route"} || view.History[1].Status != "passed" {
		t.Fatal(view.HistoryIssue, view.History)
	}
}

func TestPreflightNpmBatch(t *testing.T) {
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", `
import runpy
m=runpy.run_path("preflight.py")["npm"].__globals__
for raw,ok in [("proxy=null\nhttps-proxy=null",True),("proxy=other\nhttps-proxy=null",False),
               ("proxy=null\nhttps-proxy=other",False),("proxy=null",False),
               ("proxy=null\nproxy=null",False),("proxy=null\nhttps-proxy=null\nother",False)]:
    calls=[]
    def run(*args):
        calls.append(args)
        return raw
    m["run"]=run
    try:
        m["npm"]()
    except SystemExit as e:
        assert not ok and e.code==2
    else:
        assert ok
    assert len(calls)==1 and calls[0][-2:]==("proxy","https-proxy")
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}

func TestPreflightTimingAndSummaryWindow(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix() / 3600
	rows := map[int64][]int64{
		now - 24: {19, 0, 0, 0, 19, 0, 1900},
		now - 22: {2, 1, 0, 1, 0, 0, 420},
		now:      {3, 0, 1, 1, 1, 1, 810},
	}
	raw, _ := json.Marshal(rows)
	if err := os.WriteFile(filepath.Join(dir, ".hours-v1"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	var view guardView
	view.readSummary(dir)
	if view.Summary != (preflightSummary{now - 22, 5, 1, 1, 2, 1, 1, 1230}) {
		t.Fatal(view)
	}
	r := submission{Version: 1, At: 1, Ms: 42, Status: "running", Steps: map[string][2]string{"npm": {"passed", ""}}, Timings: map[string]int64{"npm": 13, "wait": 2}}
	if !r.valid() {
		t.Fatal("valid timing rejected")
	}
	r.Timings["wait"] = 43
	if r.valid() {
		t.Fatal("accepted wait exceeding elapsed time")
	}
	delete(r.Timings, "wait")
	r.Timings["private"] = 1
	if r.valid() {
		t.Fatal("unexpected timing label accepted")
	}
}

func TestPreflightArchive(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", `
import json,runpy,sqlite3,sys,time,os
m=runpy.run_path("preflight.py")["main"].__globals__
d=m["Path"](sys.argv[1])/"log"
m["LOG"]=d
d.mkdir(mode=0o700)
now=time.time_ns()
def add(i,age=0):
    stamp=now+i-age*3600*10**9
    row=dict(version=1,at=stamp//10**6,ms=i,probe="live",status="blocked",
        steps={"-6":["blocked","command"]},timings={"wait":2},curlCodes={"-6":28},
        private="sensitive-prompt")
    m["archive"](str(stamp)+"-42.json",row)
add(1,49)
for i in range(2,65): add(i)
add(64)
p=d/".details-v1.sqlite"
assert p.stat().st_mode & 0o077==0
with sqlite3.connect(p) as db:
    rows=db.execute("select payload from events").fetchall()
    assert len(rows)==63 and all("sensitive" not in r[0] for r in rows)
    assert json.loads(rows[0][0])["curlCodes"]=={"-6":28}
    m["DETAIL_LIMIT"]=4
    add(65)
    assert sorted(json.loads(r[0])["ms"] for r in db.execute("select payload from events"))==[62,63,64,65]
p.unlink()
other=d/"other"
other.write_text("untouched")
p.symlink_to(other)
add(66)
assert other.read_text()=="untouched"
`, dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}
