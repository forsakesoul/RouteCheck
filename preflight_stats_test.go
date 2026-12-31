package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// seedArchive writes synthetic rows, including old-format, damaged and hostile ones.
const seedArchive = `
import json,os,sqlite3,sys,time
d=sys.argv[1]; os.makedirs(d,mode=0o700,exist_ok=True)
now=time.time_ns(); H=3600*10**9
db=sqlite3.connect(d+'/.details-v1.sqlite')
db.execute('CREATE TABLE events (id TEXT PRIMARY KEY, payload TEXT NOT NULL) WITHOUT ROWID')
def add(age,payload):
    stamp=now-int(age*H)
    if type(payload) is dict: payload=json.dumps(dict(dict(version=1,at=stamp//10**6),**payload))
    db.execute('INSERT INTO events VALUES (?,?)',('%019d-%d'%(stamp,len(payload)),payload))
ok={'local':['passed',''],'-4':['passed',''],'-6':['passed','']}
add(30,dict(ms=9000,probe='live',status='passed',steps=ok,timings={'wait':0,'-4':10,'-6':20}))
for i in range(1,11):
    add(i/10,dict(ms=i*100,probe='live',status='passed',steps=ok,timings={'wait':i*10,'-4':i,'-6':i*2,'npm':5}))
add(2,dict(ms=50,probe='cache',status='passed',steps=ok,timings={'wait':0},note='expired_retry'))
add(2.1,dict(status='passed',steps={'-6':['warning','no_route']}))
add(3,dict(ms=70,status='blocked',cause='ip',steps={'-4':['blocked','mismatch'],'-6':['blocked','command']},curlCodes={'-6':28},timings={}))
add(3.1,dict(ms=70,probe='SECRET-probe',status='blocked',cause='SECRET-cause',steps={'routes':['blocked','SECRET-reason'],'SECRET-stage':['blocked','']},secret='SECRET-extra'))
add(4,'SECRET-not-json')
add(5,json.dumps({'at':'x','status':'passed','steps':{}}))
db.commit(); db.close()
os.chmod(d+'/.details-v1.sqlite',0o600)
`

func seedStats(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "preflight")
	if out, err := exec.Command("/usr/bin/python3", "-I", "-c", seedArchive, dir).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	return dir
}

func TestPreflightStatsAggregate(t *testing.T) {
	dir := seedStats(t)
	db := filepath.Join(dir, ".details-v1.sqlite")
	before, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	s, err := readPreflightStats(context.Background(), dir, 24)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "SECRET") {
		t.Fatal("archived text reached the aggregate", string(raw))
	}
	if s.State != "ok" || s.Total != 14 || s.Passed != 12 || s.Blocked != 2 || s.Warnings != 1 || s.Bad != 2 || s.Truncated {
		t.Fatalf("%s", raw)
	}
	live := s.Kinds[1]
	if live.Kind != "live" || live.Count != 10 || live.Ms != (statsDistribution{10, 500, 1000, 1000}) {
		t.Fatal("nearest rank", live)
	}
	if s.Unknown.Ms != 1 || s.Unknown.Probe != 3 || s.Unknown.Wait != 3 {
		t.Fatal("missing fields are unknown, not zero", s.Unknown)
	}
	// wait samples: ten live rows and one cache row.
	if s.Wait.N != 11 || s.Wait.WaitMs != 550 || s.Wait.TotalMs != 5550 {
		t.Fatal(s.Wait)
	}
	for _, stage := range s.Stages {
		if stage.Stage == "slow" && stage.Ms != (statsDistribution{10, 10, 20, 20}) {
			t.Fatal("slower family", stage.Ms)
		}
	}
	stageCount := int64(0)
	for _, f := range s.Failures {
		stageCount += f.Count
		if f.Stage == "-6" && f.Curl != 28 {
			t.Fatal(f)
		}
	}
	if stageCount != 3 || len(s.Causes) != 2 {
		t.Fatal("submissions and failed stages are separate counts", s.Failures, s.Causes)
	}
	if long, err := readPreflightStats(context.Background(), dir, 48); err != nil || long.Total != 15 || long.Oldest > long.From+19*3600*1000 {
		t.Fatal(long.Total, long.Oldest, err)
	}
	if after, _ := os.ReadFile(db); string(after) != string(before) {
		t.Fatal("reader changed the archive")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal("reader created files", entries)
	}
	cmd := exec.Command("/usr/bin/python3", "-I", "scripts/preflight-stats.py", "--hours", "48", "--db", db)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "锁等待占总耗时") || strings.Contains(string(out), "SECRET") {
		t.Fatal(err, string(out))
	}
}

func TestPreflightStatsStates(t *testing.T) {
	root := t.TempDir()
	read := func(dir string) string {
		s, err := readPreflightStats(context.Background(), dir, 24)
		if err != nil {
			return "error"
		}
		return s.State
	}
	if got := read(filepath.Join(root, "absent")); got != "empty" {
		t.Fatal(got)
	}
	dir := seedStats(t)
	db := filepath.Join(dir, ".details-v1.sqlite")
	os.Chmod(db, 0644)
	if got := read(dir); got != "unavailable" {
		t.Fatal("wide file", got)
	}
	os.Chmod(db, 0600)
	os.Chmod(dir, 0755)
	if got := read(dir); got != "unavailable" {
		t.Fatal("wide directory", got)
	}
	os.Chmod(dir, 0700)
	os.Link(db, filepath.Join(dir, "second"))
	if got := read(dir); got != "unavailable" {
		t.Fatal("hard link", got)
	}
	os.Remove(filepath.Join(dir, "second"))
	if err := os.WriteFile(db, []byte("not a database"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := read(dir); got != "unavailable" {
		t.Fatal("corrupt", got)
	}
	os.Remove(db)
	os.Symlink(filepath.Join(root, "elsewhere"), db)
	if got := read(dir); got != "unavailable" {
		t.Fatal("symlink", got)
	}
}

func TestPreflightStatsLifecycle(t *testing.T) {
	base := filepath.Dir(seedStats(t))
	v := &Service{dir: base}
	if _, err := v.PreflightStats(24); err != stale {
		t.Fatal("missing authorization check", err)
	}
	authorize := func() {
		v.mu.Lock()
		defer v.mu.Unlock()
		v.ctx, v.cancel = context.WithCancel(context.Background())
		v.source = &source{}
	}
	authorize()
	if _, err := v.PreflightStats(12); err == nil {
		t.Fatal("unexpected window accepted")
	}
	first, err := v.PreflightStats(24)
	if err != nil || first.Total != 14 {
		t.Fatal(first, err)
	}
	// A repeated call reuses the recent aggregate instead of scanning again.
	original := preflightStatsScript
	defer func() { preflightStatsScript = original }()
	preflightStatsScript = "import time\ntime.sleep(30)"
	if again, err := v.PreflightStats(24); err != nil || again.Now != first.Now {
		t.Fatal(again, err)
	}
	for name, stop := range map[string]func(){"revoke": v.Revoke, "shutdown": v.shutdown} {
		authorize()
		done := make(chan error, 2)
		for range 2 {
			go func() { _, err := v.PreflightStats(48); done <- err }()
		}
		time.Sleep(300 * time.Millisecond)
		began := time.Now()
		stop()
		for range 2 {
			if err := <-done; err != stale {
				t.Fatal(name, err)
			}
		}
		if time.Since(began) > 3*time.Second {
			t.Fatal(name, "did not cancel the reader")
		}
	}
	authorize()
	if _, err := v.PreflightStats(48); err != stale {
		t.Fatal("admitted after shutdown", err)
	}
}

// An oversized or unexpected reply is rejected instead of being buffered or shown.
func TestPreflightStatsOutputBounds(t *testing.T) {
	dir := seedStats(t)
	original := preflightStatsScript
	defer func() { preflightStatsScript = original }()
	valid := `{"version":1,"state":"empty","hours":24}`
	for name, script := range map[string]string{
		"oversized": `print('` + valid + `' + ' ' * 400000)`,
		"extra":     `print('{"version":1,"state":"empty","hours":24,"raw":"x"}')`,
		"label":     `print('{"version":1,"state":"ok","hours":24,"causes":[{"cause":"private","count":1}]}')`,
		"window":    `print('{"version":1,"state":"empty","hours":48}')`,
		"crash":     `raise SystemExit(1)`,
	} {
		preflightStatsScript = script
		if _, err := readPreflightStats(context.Background(), dir, 24); err != errStats {
			t.Fatal(name, err)
		}
	}
	preflightStatsScript = `print('` + valid + `')`
	if s, err := readPreflightStats(context.Background(), dir, 24); err != nil || s.State != "empty" {
		t.Fatal(s, err)
	}
}

// windowArchive writes rows as (age in hours, payload or null for a damaged record, count).
const windowArchive = `
import json,os,sqlite3,sys,time
d,groups=sys.argv[1],json.loads(sys.argv[2]); os.makedirs(d,mode=0o700,exist_ok=True)
now=time.time_ns(); H=3600*10**9
db=sqlite3.connect(d+'/.details-v1.sqlite')
db.execute('CREATE TABLE events (id TEXT PRIMARY KEY, payload TEXT NOT NULL) WITHOUT ROWID')
serial=0
for age,row,count in groups:
    for _ in range(count):
        serial+=1
        stamp=now-int(age*H)-serial*1000
        payload='damaged' if row is None else json.dumps(dict(version=1,at=stamp//10**6,status='passed',steps={},**row))
        db.execute('INSERT INTO events VALUES (?,?)',('%019d-%d'%(stamp,serial),payload))
db.commit(); db.close()
os.chmod(d+'/.details-v1.sqlite',0o600)
`

func windowDir(t *testing.T, groups string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "preflight")
	if out, err := exec.Command("/usr/bin/python3", "-I", "-c", windowArchive, dir, groups).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	return dir
}

// The slower family exists only when both were timed; zero is a measurement.
func TestPreflightStatsSlowerFamily(t *testing.T) {
	dir := windowDir(t, `[
		[1, {"ms":10,"probe":"live","timings":{"-4":100,"-6":300}}, 1],
		[1, {"ms":10,"probe":"live","timings":{"-4":500,"-6":200}}, 1],
		[1, {"ms":10,"probe":"live","timings":{"-4":0,"-6":0}}, 1],
		[1, {"ms":10,"probe":"live","timings":{"-4":9000}}, 1],
		[1, {"ms":10,"probe":"live","timings":{"-6":9000}}, 1],
		[1, {"ms":10,"probe":"live","timings":{}}, 1],
		[1, {"ms":10,"probe":"live"}, 1]]`)
	s, err := readPreflightStats(context.Background(), dir, 24)
	if err != nil || s.Total != 7 {
		t.Fatal(s.Total, err)
	}
	got := map[string]statsDistribution{}
	for _, stage := range s.Stages {
		got[stage.Stage] = stage.Ms
	}
	if got["slow"] != (statsDistribution{3, 300, 500, 500}) {
		t.Fatal("slower family", got["slow"])
	}
	if got["-4"] != (statsDistribution{4, 100, 9000, 9000}) || got["-6"].N != 4 {
		t.Fatal("single families are still counted", got["-4"], got["-6"])
	}
}

// Empty, fully damaged, truncated and combined windows stay distinguishable in both ranges.
func TestPreflightStatsDegradedWindows(t *testing.T) {
	for name, tc := range map[string]struct {
		groups              string
		total, bad24, bad48 int64
		truncated           bool
		cli, absent         []string
	}{
		"vacuum":    {groups: `[]`, absent: []string{"损坏", "上限"}},
		"damaged":   {groups: `[[1,null,2],[30,null,1]]`, bad24: 2, bad48: 3, cli: []string{"跳过损坏记录"}, absent: []string{"上限"}},
		"truncated": {groups: `[[1,{"ms":5},20000]]`, total: 20000, truncated: true, cli: []string{"上限"}, absent: []string{"损坏"}},
		"both":      {groups: `[[1,null,20000]]`, bad24: 20000, bad48: 20000, truncated: true, cli: []string{"跳过损坏记录", "上限"}},
	} {
		dir := windowDir(t, tc.groups)
		for _, hours := range []int{24, 48} {
			s, err := readPreflightStats(context.Background(), dir, hours)
			bad := tc.bad24
			if hours == 48 {
				bad = tc.bad48
			}
			if err != nil || s.State != "ok" || s.Total != tc.total || s.Bad != bad || s.Truncated != tc.truncated {
				t.Fatal(name, hours, s.State, s.Total, s.Bad, s.Truncated, err)
			}
			out, err := exec.Command("/usr/bin/python3", "-I", "scripts/preflight-stats.py", "--hours", strconv.Itoa(hours),
				"--db", filepath.Join(dir, ".details-v1.sqlite")).CombinedOutput()
			if err != nil {
				t.Fatal(name, err, string(out))
			}
			for _, want := range tc.cli {
				if !strings.Contains(string(out), want) {
					t.Fatal(name, hours, "missing", want, string(out))
				}
			}
			for _, unwanted := range tc.absent {
				if strings.Contains(string(out), unwanted) {
					t.Fatal(name, hours, "unexpected", unwanted, string(out))
				}
			}
		}
	}
}

// A recent aggregate is reused within its window only, never one dated in the future.
func TestPreflightStatsReuseWindow(t *testing.T) {
	v := &Service{dir: filepath.Dir(seedStats(t)), source: &source{}}
	v.ctx, v.cancel = context.WithCancel(context.Background())
	defer v.cancel()
	for name, tc := range map[string]struct {
		offset time.Duration
		reused bool
	}{"recent": {-2 * time.Second, true}, "old": {-time.Minute, false}, "future": {time.Hour, false}} {
		v.statsRecent = map[int]preflightStats{24: {Now: time.Now().Add(tc.offset).UnixMilli()}}
		s, err := v.PreflightStats(24)
		if err != nil || (s.Total == 0) != tc.reused {
			t.Fatal(name, s.Total, err)
		}
	}
}
