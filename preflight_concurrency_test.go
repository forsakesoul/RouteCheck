package main

import (
	"os/exec"
	"testing"
)

// preflightHarness loads the template with every path temporary and real commands or sockets forbidden.
const preflightHarness = `
import fcntl,hashlib,json,os,runpy,socket,subprocess,sys,time
SCRIPT=os.path.abspath('preflight.py')
def forbidden(*a,**k): raise AssertionError('real system access')
def load(root):
    os.environ.clear()
    m=runpy.run_path(SCRIPT)['main'].__globals__
    r=m['Path'](root)
    m.update(LOG=r/'history',ROOT=r,PROFILE=r/'no-profile',SOCK=str(r/'no.sock'),TARGET='fixture',ADDRESS='192.0.2.1',ZONE='fixture')
    for name in ('system','zone','git','npm'):
        exec('def '+name+'(): pass',m)
    m.update(routes=lambda:'identity',ipv6_routes=lambda:('utun',),trace=lambda family:None)
    return m
KEY=hashlib.sha256(json.dumps(['v2','identity',['utun']]).encode()).hexdigest()
def seed(log,age_ms,wall=None,mono=None,fails=()):
    log.mkdir(mode=0o700,exist_ok=True)
    wall=wall if wall is not None else time.time_ns()-age_ms*10**6
    mono=mono if mono is not None else time.clock_gettime_ns(time.CLOCK_MONOTONIC)-age_ms*10**6
    p=log/'.exit-v1'
    p.write_text(json.dumps({'v':2,'ok':[KEY,wall,mono],'run':None,'fails':list(fails)}))
    p.chmod(0o600)
def doc(log):
    return json.loads((log/'.exit-v1').read_text())
def last(log):
    return json.loads(sorted(log.glob('*.json'))[-1].read_text())
`

func runPreflightPython(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", preflightHarness+body, dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("%s", out)
}

// Virtual wall and monotonic clocks place the final check on either side of the 30 s limit.
func TestPreflightCacheExpiry(t *testing.T) {
	runPreflightPython(t, `
import contextlib,io
subprocess.run=subprocess.check_output=forbidden
socket.socket.connect=forbidden
root=sys.argv[1]
real_time,real_clock=time.time_ns,time.clock_gettime_ns
offset={'wall':0,'mono':0}
time.time_ns=lambda:10**18+offset['wall']
time.clock_gettime_ns=lambda _:10**15+offset['mono']
def case(name,age,delay=0,*,change_retry=False,change_now=False,jump=None,probe_delay=0,fail=False,limit=None,**seeding):
    offset.update(wall=0,mono=0)
    m=load(os.path.join(root,name))
    os.makedirs(os.path.join(root,name),exist_ok=True)
    if age is not None:
        seed(m['LOG'],age,**seeding)
    calls={'routes':0,'trace':0}
    def routes():
        calls['routes']+=1
        if calls['routes']==2:
            offset['wall']+=delay*10**6
            offset['mono']+=delay*10**6
            if jump: offset[jump[0]]+=jump[1]*10**6
        return 'other' if change_retry and calls['routes']>2 or change_now and calls['routes']>1 else 'identity'
    def trace(family):
        calls['trace']+=1
        if family=='-4':
            offset['wall']+=probe_delay*10**6
            offset['mono']+=probe_delay*10**6
        if fail: m['block']('failure')
    m.update(routes=routes,trace=trace)
    if limit is not None: m['SOFT_LIMIT']=limit
    code=0
    with contextlib.redirect_stderr(io.StringIO()):
        try: m['main']()
        except SystemExit as e: code=e.code
    row=last(m['LOG'])
    got=(code,calls['trace']//2,row.get('probe'),row.get('cause',''),row.get('note',''))
    print(name,age,delay,'->',got)
    return got,m['LOG'],row

def expect(want,*args,**kw):
    got,log,row=case(*args,**kw)
    assert got==want,(args,kw,got,want)
    return log,row

expect((0,0,'cache','',''),'fresh',1000,10)
expect((0,0,'cache','',''),'below_margin',29699,0)
expect((0,1,'live','','near_expiry'),'at_margin',29700,0)
expect((0,1,'live','','near_expiry'),'history_29890',29890,112)
expect((0,1,'live','','near_expiry'),'history_29997',29997,34)
expect((0,0,'cache','',''),'verified_29999',29600,399)
log,row=expect((0,1,'live','','expired_retry'),'crossed_30000',29600,400)
assert 'ageMs' not in row and doc(log)['ok'][1]>=10**18
expect((0,1,'live','','expired_retry'),'crossed_late',29650,500)
expect((0,1,'live','',''),'expired',30000)
expect((2,0,'cache','identity_changed',''),'changed_on_hit',1000,change_now=True)
expect((2,1,'live','identity_changed','expired_retry'),'retry_changed',29600,500,change_retry=True)
log,_=expect((2,1,'live','','expired_retry'),'retry_failed',29600,500,fail=True)
assert doc(log)['ok'] is None and doc(log)['fails'][-1][0]==KEY
expect((0,1,'live','','expired_retry'),'wall_back_during_check',1000,jump=('wall',-5000))
expect((0,1,'live','','expired_retry'),'mono_back_during_check',1000,jump=('mono',-5000))
expect((0,1,'live','','expired_retry'),'wall_ahead_during_check',1000,jump=('wall',60000))
expect((0,1,'live','',''),'future_wall',1000,wall=10**18+10**12)
expect((0,1,'live','',''),'future_mono',1000,mono=10**15+10**12)
log,_=expect((2,1,'live','expired',''),'own_result_expired',None,probe_delay=1,jump=('mono',30000))
assert doc(log)['ok'] is None
expect((2,0,None,'budget',''),'no_budget',None,limit=.5)
expect((0,0,'cache','',''),'hit_needs_no_probe_budget',1000,limit=.5)
# A failure recorded during this submission wins over any later success; other boots are ignored.
now=10**15
expect((2,0,None,'round_failed',''),'same_round',1000,fails=[[KEY,now,'ip']])
expect((0,0,'cache','',''),'earlier_round',1000,fails=[[KEY,now-1,'ip']])
expect((0,0,'cache','',''),'previous_boot',1000,fails=[[KEY,now+10**12,'ip']])
expect((0,0,'cache','',''),'other_key',1000,fails=[['x',now,'ip']])
`)
}

// Eight real interpreters contend on the real lock file. Only the exit probe is replaced.
func TestPreflightConcurrentProcesses(t *testing.T) {
	runPreflightPython(t, `
import pathlib,signal
root=pathlib.Path(sys.argv[1])
`+"WORKER='''"+preflightHarness+`
root,mode,limit=sys.argv[1],sys.argv[2],float(sys.argv[3])
m=load(root)
m['SOFT_LIMIT']=limit
def trace(family):
    with open(root+'/calls','a') as f: f.write(mode+' '+family+'\\n')
    if mode=='hang' and family=='-4': time.sleep(30)
    time.sleep(.4)
    if mode=='fail' and family=='-6': m['block']('failure')
m['trace']=trace
if mode=='local':
    m['check_proxy_absent']=lambda: m['block']('local failure')
m['main']()
'''
def start(case,mode,limit=10.5):
    job=subprocess.Popen([sys.executable,'-I','-c',WORKER,str(case),mode,str(limit)],stderr=subprocess.PIPE,text=True)
    job.began=time.monotonic()
    return job
def finish(label,jobs,limit=12.5):
    codes,waits=[],[]
    for job in jobs:
        _,err=job.communicate(timeout=20)
        codes.append(job.returncode)
        waits.append(round(time.monotonic()-job.began,2))
        assert job.returncode in (0,2,-9),err
    calls=len((jobs[0].case/'calls').read_text().splitlines())//2 if (jobs[0].case/'calls').exists() else 0
    print('%-28s exits=%s max_wait=%.2fs probe_rounds_total=%d'%(label,codes,max(waits),calls))
    assert max(waits)<limit
    return codes,calls
def batch(label,case,mode,n=8,limit=10.5):
    jobs=[start(case,mode,limit) for _ in range(n)]
    for job in jobs: job.case=case
    return finish(label,jobs)
def new(name):
    case=root/name
    (case/'history').mkdir(mode=0o700,parents=True)
    return case
def causes(case,n):
    return sorted(json.loads(p.read_text()).get('cause','') for p in sorted((case/'history').glob('*.json'))[-n:])
def wait_for(path):
    end=time.monotonic()+8
    while not path.exists():
        assert time.monotonic()<end
        time.sleep(.01)
class Hold:
    def __init__(self,case):
        self.fd=os.open(case/'history'/'.exit-v1',os.O_RDWR|os.O_CREAT,0o600)
        fcntl.flock(self.fd,fcntl.LOCK_EX)
    def write(self,data):
        os.ftruncate(self.fd,0); os.pwrite(self.fd,data,0)
    def release(self): os.close(self.fd)

case=new('success')
assert batch('cold 8 success',case,'ok')==([0]*8,1)
assert batch('warm 8 cached',case,'ok')==([0]*8,1)

case=new('failure')
assert batch('cold 8 leader fails',case,'fail')==([2]*8,1)
assert causes(case,8)==['']+['round_failed']*7
assert batch('next submission recovers',case,'ok',1)==([0],2)

case=new('expired')
seed(case/'history',31000)
assert batch('8 behind expired success',case,'ok')==([0]*8,1)

case=new('margin')
seed(case/'history',29750)
assert batch('8 at refresh boundary',case,'ok')==([0]*8,1)

case=new('killed')
leader=start(case,'hang'); leader.case=case
wait_for(case/'calls')
jobs=[start(case,'ok') for _ in range(7)]
for job in jobs: job.case=case
time.sleep(1.5)
leader.kill()
assert finish('leader killed, 7 waiters',jobs)==([2]*7,1)
leader.communicate()
assert causes(case,8).count('interrupted')==7
assert batch('next submission after kill',case,'ok',1)==([0],2)

case=new('slow')
hold=Hold(case)
codes,rounds=batch('8 behind stuck lock',case,'ok',limit=1.5)
assert codes==[2]*8 and rounds==0
assert causes(case,8)==['lock_timeout']*8
assert all(json.loads(p.read_text())['status']=='blocked' for p in (case/'history').glob('*.json'))
import sqlite3
with sqlite3.connect(case/'history'/'.details-v1.sqlite') as db:
    assert db.execute('select count(*) from events').fetchone()[0]==8
hold.release()

case=new('corrupt')
hold=Hold(case)
jobs=[start(case,'ok') for _ in range(8)]
for job in jobs: job.case=case
time.sleep(1.5)
hold.write(b'{"v":2,"ok":[')
hold.release()
codes,rounds=finish('8 waiting, partial write',jobs)
assert codes==[2]*8 and rounds==0
assert causes(case,8)==['cache_corrupt']*8
assert batch('next after corruption',case,'ok',1)==([0],1)

# A later round may publish success before an earlier waiter runs; its own failure still applies.
case=new('overwritten')
hold=Hold(case)
job=start(case,'ok'); job.case=case
time.sleep(1.0)
now=time.clock_gettime_ns(time.CLOCK_MONOTONIC)
hold.write(json.dumps({'v':2,'ok':[KEY,time.time_ns(),now],'run':None,'fails':[[KEY,now,'ip']]}).encode())
hold.release()
assert finish('failure then later success',[job])==([2],0)

# A local failure after reading a success leaves the success for healthy sessions.
case=new('local')
seed(case/'history',1000)
before=(case/'history'/'.exit-v1').read_bytes()
assert batch('local failure on hit',case,'local',1)==([2],0)
assert (case/'history'/'.exit-v1').read_bytes()==before

# An older three-member ticket is not a success, and the new document cannot be unpacked as one.
case=new('legacy')
p=case/'history'/'.exit-v1'
p.write_text(json.dumps([KEY,time.time_ns(),time.clock_gettime_ns(time.CLOCK_MONOTONIC)])); p.chmod(0o600)
assert batch('legacy ticket ignored',case,'ok',1)==([0],1)
try:
    saved,wall,mono=json.loads(p.read_text())
    raise AssertionError('old hook would accept the new document')
except ValueError:
    pass
`)
}

func TestPreflightCacheFaults(t *testing.T) {
	runPreflightPython(t, `
import contextlib,io
subprocess.run=subprocess.check_output=forbidden
socket.socket.connect=forbidden
def run(name,prepare=None,**updates):
    root=os.path.join(sys.argv[1],name); os.makedirs(root)
    m=load(root)
    rounds=[]
    m['trace']=lambda family: rounds.append(family)
    m.update(updates)
    if prepare: prepare(m)
    with contextlib.redirect_stderr(io.StringIO()):
        try: m['main'](); code=0
        except SystemExit as e: code=e.code
    row=last(m['LOG'])
    got=(code,len(rounds)//2,row.get('cause',''),row.get('note',''))
    print(name,got)
    return got,m

def ensure(m): m['LOG'].mkdir(mode=0o700,exist_ok=True)
# Unusable lock files still get a full live check, without sharing.
def linked(m):
    ensure(m); (m['ROOT']/'elsewhere').write_text('keep'); (m['LOG']/'.exit-v1').symlink_to(m['ROOT']/'elsewhere')
got,m=run('symlink',linked)
assert got==(0,1,'','cache_unavailable') and (m['ROOT']/'elsewhere').read_text()=='keep'
def wide(m):
    ensure(m); seed(m['LOG'],100); (m['LOG']/'.exit-v1').chmod(0o644)
assert run('permissions',wide)[0]==(0,1,'','cache_unavailable')
def fifo(m):
    ensure(m); os.mkfifo(m['LOG']/'.exit-v1',0o600)
assert run('fifo',fifo)[0]==(0,1,'','cache_unavailable')

# Replacing the path after it was opened breaks mutual exclusion and blocks.
def swapped(m):
    lock=m['try_lock']
    def replace(cache,mode):
        p=m['LOG']/'.exit-v1'; p.rename(m['LOG']/'old'); p.write_text(''); p.chmod(0o600)
        return lock(cache,mode)
    m['try_lock']=replace
assert run('replaced',swapped)[0]==(2,0,'cache_unsafe','')

class Writer:
    def __init__(self,file,chunk,fail_after=None): self.file,self.chunk,self.left=file,chunk,fail_after
    def write(self,data):
        if self.left is not None:
            if self.left==0: raise OSError('disk full')
            self.left-=1
        return self.file.write(data[:self.chunk])
    def __getattr__(self,name): return getattr(self.file,name)
def writes(chunk,fail_after=None):
    def prepare(m):
        store=m['store_ticket']
        m['store_ticket']=lambda cache,doc: store(Writer(cache,chunk,fail_after),doc)
    return prepare
got,m=run('short_writes',writes(3))
assert got==(0,1,'','') and doc(m['LOG'])['ok'][0]==KEY
got,m=run('write_error',writes(5,2))
assert got==(2,0,'cache_io','')
assert len((m['LOG']/'.exit-v1').read_bytes())==10

# Degraded IPv6 passes with a warning, never publishes, and a failed round drops an older success.
degraded=dict(ipv6_routes=lambda:(),trace=lambda family:'no_route' if family=='-6' else None)
def old_success(m): seed(m['LOG'],100)
got,m=run('no_route',old_success,**degraded)
assert got==(0,0,'','no_identity') and doc(m['LOG'])['ok'] is None
def failing(family): raise SystemExit(2)
got,m=run('unidentified_failure',old_success,routes=lambda:None,trace=failing)
assert got[0]==2 and doc(m['LOG'])['ok'] is None
`)
}

// Rejected probe responses are classified from fixed codes; no response text reaches a record.
func TestPreflightProbeClassification(t *testing.T) {
	runPreflightPython(t, `
import contextlib,io
socket.socket.connect=forbidden
subprocess.check_output=forbidden
good='ip=192.0.2.1\nloc=US\nwarp=off'
cases=[
 ('good',0,good,0,''),
 ('duplicate_same',0,good+'\nip=192.0.2.1',2,'format'),
 ('duplicate_conflict',0,'ip=198.51.100.7\n'+good,2,'format'),
 ('missing_warp',0,'ip=192.0.2.1\nloc=US',2,'format'),
 ('missing_ip',0,'loc=US\nwarp=off',2,'format'),
 ('html',0,'<html>SECRET-BODY</html>',2,'format'),
 ('garbage_ip',0,'ip=SECRET-BODY\nloc=US\nwarp=off',2,'format'),
 ('other_ip',0,good.replace('192.0.2.1','198.51.100.7'),2,'ip'),
 ('region',0,good.replace('US','JP'),2,'region'),
 ('warp',0,good.replace('off','on'),2,'warp'),
 ('dns',6,'',2,'dns'),('connect',7,'',2,'connect'),('http',22,'',2,'http'),('timeout',28,'',2,'timeout'),
 ('tls',35,'',2,'tls'),('cert51',51,'',2,'cert'),('cert',60,'',2,'cert'),('oversize',63,'',2,'format'),('other',56,'',2,'curl'),
]
for name,code,body,want,cause in cases:
    root=os.path.join(sys.argv[1],name); os.makedirs(root)
    m=load(root)
    m['trace']=runpy.run_path(SCRIPT)['trace'].__globals__['trace']
    fresh=runpy.run_path(SCRIPT)['main'].__globals__
    fresh.update({k:m[k] for k in ('LOG','ROOT','PROFILE','SOCK','TARGET','ADDRESS','ZONE','routes','ipv6_routes','system','zone','git','npm')})
    m=fresh
    m['get']=lambda path:{'tun':{'inet6-address':['fd::1']}}
    urls=[]
    def fake(args,**kw):
        assert args[0]=='/usr/bin/curl' and args[-1]==m['TRACE'] and args[args.index('--noproxy')+1]=='*'
        assert 0<kw['timeout']<=7 and float(args[args.index('--max-time')+1])<=5
        urls.append(args)
        return subprocess.CompletedProcess(args,code,body,'SECRET-STDERR')
    subprocess.run=fake
    with contextlib.redirect_stderr(io.StringIO()) as err:
        try: m['main'](); got=0
        except SystemExit as e: got=e.code
    row=last(m['LOG'])
    stored=''.join(p.read_bytes().decode('latin1') for p in m['LOG'].iterdir())
    print(name,got,row.get('cause',''),len(urls))
    assert (got,row.get('cause',''))==(want,cause),(name,got,row)
    assert len(urls)==2,'no fallback endpoint or retry'
    assert 'SECRET' not in stored+err.getvalue() and '198.51.100.7' not in stored
    assert (doc(m['LOG'])['ok'] is None)==(want!=0)
`)
}

// npm overlaps the other host checks, never precedes the local gate, and failures keep their order.
func TestPreflightLocalOverlap(t *testing.T) {
	runPreflightPython(t, `
import contextlib,io
subprocess.run=subprocess.check_output=forbidden
socket.socket.connect=forbidden
def run(name,**updates):
    root=os.path.join(sys.argv[1],name); os.makedirs(root)
    m=load(root)
    seen=[]
    def stub(label,delay=0,fail=False):
        def check():
            seen.append(label)
            time.sleep(delay)
            if fail: m['block'](label)
        check.__name__=label
        return check
    for label in ('local','system','zone','git','npm'):
        m[label]=stub(label,*updates.get(label,()))
    probes=[]
    m['trace']=lambda family: probes.append(family)
    began=time.monotonic()
    with contextlib.redirect_stderr(io.StringIO()) as err:
        try: m['main'](); code=0
        except SystemExit as e: code=e.code
    return code,seen,probes,time.monotonic()-began,last(m['LOG']),err.getvalue()
code,seen,probes,took,row,_=run('overlap',system=(.3,),npm=(.3,))
assert code==0 and took<.55 and row['overlap'] is True,(took,row)
code,seen,probes,_,row,_=run('local_gate',local=(0,True))
assert code==2 and seen==['local'] and not probes
code,seen,probes,_,row,err=run('both_fail',system=(.2,True),npm=(0,True))
assert code==2 and not probes and 'zone' not in seen and 'git' not in seen
assert row['steps']['system'][0]==row['steps']['npm'][0]=='blocked' and row['status']=='blocked'
code,seen,probes,took,row,_=run('npm_slow_after_failure',system=(0,True),npm=(.3,))
assert code==2 and took>=.3 and row['steps']['npm'][0]=='passed' and not probes
def boom(): raise RuntimeError('SECRET')
root=os.path.join(sys.argv[1],'crash'); os.makedirs(root)
m=load(root); m['npm']=boom; m['npm'].__name__='npm'
with contextlib.redirect_stderr(io.StringIO()):
    try: m['main'](); raise AssertionError('passed')
    except SystemExit as e: assert e.code==2
row=last(m['LOG'])
assert row['steps']['npm']==['blocked','error'] and row['cause']=='error' and 'SECRET' not in json.dumps(row)
`)
}

func TestPreflightCauseValidation(t *testing.T) {
	r := submission{Version: 1, At: 1, Ms: 5, Status: "blocked", Cause: "ip", Note: "near_expiry", Overlap: true,
		Steps: map[string][2]string{"-4": {"blocked", "mismatch"}}}
	if !r.valid() {
		t.Fatal("new fields rejected")
	}
	r.Cause = "private text"
	if r.valid() {
		t.Fatal("unlisted cause accepted")
	}
	r.Cause, r.Note = "", "private text"
	if r.valid() {
		t.Fatal("unlisted note accepted")
	}
}
