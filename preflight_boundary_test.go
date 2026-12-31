package main

import "testing"

// A killed leader leaves a boundary that later arrivals cannot erase, whoever takes the lock first.
func TestPreflightOrphanedRound(t *testing.T) {
	runPreflightPython(t, `
import pathlib
root=pathlib.Path(sys.argv[1])
`+"WORKER='''"+preflightHarness+`
root,mode,name=sys.argv[1],sys.argv[2],sys.argv[3]
m=load(root)
if mode=='other': m['routes']=lambda:'elsewhere'
def trace(family):
    with open(root+'/calls','a') as f: f.write(name+' '+family+'\\n')
    if mode=='hang': time.sleep(30)
m['trace']=trace
real_try,real_pause=m['try_lock'],m['pause']
def gate(tag):
    open(root+'/'+name+'.'+tag,'w').close()
    end=time.monotonic()+8
    while not os.path.exists(root+'/'+name+'.go'):
        assert time.monotonic()<end
        time.sleep(.005)
if mode in ('old','oldex'):
    held=[False]
    def pause():
        if not held[0]:
            held[0]=True
            gate('held')
        real_pause()
    m['pause']=pause
if mode=='oldex':
    # Reads an empty document, then loses the exclusive lock to a leader that appears in between.
    def try_lock(cache,kind):
        if kind==fcntl.LOCK_EX and not os.path.exists(root+'/'+name+'.seen'):
            open(root+'/'+name+'.seen','w').close()
            gate('ex')
            os.unlink(root+'/'+name+'.go')
        return real_try(cache,kind)
    m['try_lock']=try_lock
m['main']()
'''
def start(case,mode,name):
    job=subprocess.Popen([sys.executable,'-I','-c',WORKER,str(case),mode,name],stderr=subprocess.PIPE,text=True)
    job.case=case
    return job
def end(job):
    _,err=job.communicate(timeout=20)
    assert job.returncode in (0,2,-9),err
    return job.returncode
def wait_for(path):
    stop=time.monotonic()+8
    while not path.exists():
        assert time.monotonic()<stop,path
        time.sleep(.005)
def calls(case):
    return [line.split()[0] for line in (case/'calls').read_text().splitlines()][::2]
def cause(case):
    rows=[json.loads(p.read_text()) for p in (case/'history').glob('*.json')]
    return sorted(r.get('cause','') for r in rows)

for first,waiter in (('ok','old'),('other','old'),('ok','oldex')):
    case=root/(first+'-'+waiter); (case/'history').mkdir(mode=0o700,parents=True)
    if waiter=='oldex':
        old=start(case,waiter,'old'); wait_for(case/'old.ex')
        leader=start(case,'hang','leader'); wait_for(case/'calls')
        (case/'old.go').touch(); wait_for(case/'old.held')
    else:
        leader=start(case,'hang','leader'); wait_for(case/'calls')
        old=start(case,waiter,'old'); wait_for(case/'old.held')
    leader.kill(); leader.communicate()
    newcomer=end(start(case,first,'newcomer'))
    (case/'old.go').touch()
    resumed=end(old)
    recovered=end(start(case,'ok','later'))
    print(first,waiter,'newcomer',newcomer,'old',resumed,'later',recovered,'rounds',calls(case),cause(case))
    assert (newcomer,resumed,recovered)==(0,2,0),(first,waiter,newcomer,resumed,recovered)
    assert cause(case).count('interrupted')==1 and 'old' not in calls(case)

# Fresh submissions arriving together after a crash are not treated as the dead round's waiters.
case=root/'fresh'; (case/'history').mkdir(mode=0o700,parents=True)
leader=start(case,'hang','leader'); wait_for(case/'calls')
leader.kill(); leader.communicate()
codes=[end(j) for j in [start(case,'ok','n%d'%i) for i in range(8)]]
print('after crash, 8 fresh',codes,'rounds',calls(case))
assert codes==[0]*8 and len(calls(case))==2
`)
}

// Later failures of other rounds never make an earlier failure disappear.
func TestPreflightFailureHistory(t *testing.T) {
	runPreflightPython(t, `
import contextlib,io
subprocess.run=subprocess.check_output=forbidden
m=load(sys.argv[1])
def blocked(doc,key,since=None,joined=None):
    m['joined']=joined if joined is not None else m['joined']
    with contextlib.redirect_stderr(io.StringIO()):
        try: m['reject_failed_round'](doc,key,since); return False
        except SystemExit: return True
def blank(): return {'v':2,'ok':None,'run':None,'fails':[]}
start=m['monotonic_ns']()
for label,keys in (('repeated',['B']*20),('distinct',['K%d'%i for i in range(40)])):
    doc=blank(); m['add_failure'](doc,'A','ip')
    for k in keys: m['add_failure'](doc,k,'ip')
    size=len(json.dumps(doc))
    print(label,len(doc['fails']),size)
    assert blocked(doc,'A',joined=start) and len(doc['fails'])<=10 and size<2048
    # A submission that begins afterwards is unaffected.
    assert not blocked(doc,'A',joined=m['monotonic_ns']())
doc=blank(); m['add_failure'](doc,'A','ip'); m['add_failure'](doc,'A','interrupted')
assert blocked(doc,'A',joined=start,since=None),'a real failure survives a later interruption'
doc=blank(); m['add_failure'](doc,'A','interrupted')
for i in range(40): m['add_failure'](doc,'K%d'%i,'interrupted')
assert blocked(doc,'A',joined=start,since=start) and not blocked(doc,'A',joined=start,since=None)
`)
}

// A leader that lacks time to probe leaves healthy waiters to do their own round.
func TestPreflightBudgetAndReplacement(t *testing.T) {
	runPreflightPython(t, `
import contextlib,io
subprocess.run=subprocess.check_output=forbidden
socket.socket.connect=forbidden
def run(name,prepare,**updates):
    root=os.path.join(sys.argv[1],name); os.makedirs(root)
    m=load(root); m.update(updates); prepare(m)
    with contextlib.redirect_stderr(io.StringIO()):
        try: m['main'](); code=0
        except SystemExit as e: code=e.code
    return code,last(m['LOG']).get('cause',''),m
code,why,m=run('budget',lambda m:None,SOFT_LIMIT=.5)
assert (code,why)==(2,'budget')
raw=(m['LOG']/'.exit-v1').read_bytes()
assert not raw or doc(m['LOG'])['fails']==[] and doc(m['LOG'])['run'] is None,raw

def swap(m):
    p=m['LOG']/'.exit-v1'
    p.rename(m['LOG']/('old%d'%time.monotonic_ns())); p.write_text(''); p.chmod(0o600)
def on_recheck(age):
    def prepare(m):
        if age is not None:
            m['LOG'].mkdir(mode=0o700); seed(m['LOG'],age)
        seen=[0]
        def routes():
            seen[0]+=1
            if seen[0]==2: swap(m)
            return 'identity'
        m['routes']=routes
    return prepare
def during_probe(m):
    m['trace']=lambda family: swap(m) if family=='-4' else None
def removed(m):
    m['trace']=lambda family: (m['LOG']/'.exit-v1').unlink() if family=='-4' else None
def unidentified(m):
    during_probe(m); m['routes']=lambda:None
for name,prepare in (('hit',on_recheck(100)),('live_recheck',on_recheck(None)),('live_probe',during_probe),
                     ('removed',removed),('unidentified',unidentified)):
    code,why,m=run(name,prepare)
    print(name,code,why)
    assert (code,why)==(2,'cache_unsafe'),(name,code,why)
`)
}
