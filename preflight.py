"""UserPromptSubmit only. Never reads prompt text or forwards user credentials."""
import concurrent.futures
import contextlib
import fcntl
import hashlib
import http.client
import ipaddress
import stat
import json
import os
from pathlib import Path
import re
import signal
import time
import tempfile
import threading
from urllib.parse import quote
import socket
import subprocess
import sys

TARGET = ""
ADDRESS = ""
ZONE = ""
TRACE = "https://ip-check-origin.leeguoo.com/cdn-cgi/trace"
ROOT = Path.home() / ".claude"
SOCK = "/var/run/clash-verge-service/users/%d/verge-mihomo.sock" % os.getuid()


LOG = Path.home() / "Library/Application Support/RouteCheck/preflight"
CACHE_NS = 30_000_000_000
# A success this close to expiry is refreshed instead of verified. It does not extend the TTL.
MARGIN_NS = 300_000_000
# Leaves room to record the decision before the hard 12 s alarm.
SOFT_LIMIT = 10.5
MIN_PROBE = 1.0
FAILURE_SLOTS = 8
# A failure entry under this key stands for every round: its own key was lost or evicted.
ANY = "*"
# These verdicts belong only to submissions that were already waiting when the round was lost.
LOST = ("interrupted", "cache_corrupt")
# Fixed, redacted vocabularies shared with preflight.go and scripts/preflight-stats.py.
CAUSES = {"dns", "connect", "tls", "cert", "http", "timeout", "curl", "format", "ip", "region", "warp",
          "no_route_unverified", "identity_changed", "expired", "budget", "lock_timeout", "round_failed",
          "interrupted", "cache_corrupt", "cache_io", "cache_unsafe", "error"}
NOTES = {"near_expiry", "expired_retry", "no_identity", "cache_unavailable"}
PROFILE = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"
state = {}
lock = threading.Lock()
printing = threading.Lock()
started = time.monotonic()
joined = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
worker = threading.local()


DETAIL_LIMIT = 20_000
DETAIL_MS = 48 * 3600 * 1000


def archive(name, row):
    # Only terminal, whitelisted telemetry enters the archive. Never forward command output.
    try:
        if not re.fullmatch(r"[0-9]{19}-[0-9]+[.]json", name) or row["status"] not in ("passed", "blocked"):
            return
        at = int(name.split("-")[0]) // 1_000_000
        cutoff = time.time_ns() // 1_000_000 - DETAIL_MS
        if row["at"] != at or at <= cutoff or at > cutoff + DETAIL_MS:
            return
        stages = {"local", "system", "zone", "git", "npm", "routes", "-4", "-6", "guard", "recheck", "decision"}
        reasons = {"", "mismatch", "command", "controller", "tun", "node", "asn", "domain", "setup", "error", "no_route"}
        steps = {k: v for k, v in row["steps"].items() if k in stages and len(v) == 2
                 and v[0] in ("running", "passed", "warning", "blocked") and v[1] in reasons}
        clean = dict(version=1, at=at, status=row["status"], steps=steps)
        for key in ("ms", "ageMs"):
            if type(row.get(key)) is int and row[key] >= 0 and (key == "ms" or row[key] < CACHE_NS // 1_000_000):
                clean[key] = row[key]
        for key, known in (("cause", CAUSES), ("note", NOTES)):
            if row.get(key) in known:
                clean[key] = row[key]
        if row.get("overlap") is True:
            clean["overlap"] = True
        if row.get("probe") in ("live", "cache", "shared"):
            clean["probe"] = row["probe"]
        clean["timings"] = {k: v for k, v in row.get("timings", {}).items()
                            if (k in stages or k == "wait") and type(v) is int}
        clean["curlCodes"] = {k: v for k, v in row.get("curlCodes", {}).items()
                              if k in ("-4", "-6") and type(v) is int and 0 < v < 256}
        payload = json.dumps(clean, separators=(",", ":"))
        if len(payload) > 2048:
            return
        info = LOG.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return
        import sqlite3
        path = LOG / ".details-v1.sqlite"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                return
        finally:
            os.close(fd)
        with contextlib.closing(sqlite3.connect(path, timeout=.05)) as db, db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, payload TEXT NOT NULL) WITHOUT ROWID")
            db.execute("DELETE FROM events WHERE id < ?", ("%019d-" % ((cutoff + 1) * 1_000_000),))
            db.execute("INSERT OR IGNORE INTO events VALUES (?, ?)", (name, payload))
            # Only seek to the cutoff row when capacity has been exceeded.
            if db.execute("SELECT count(*) FROM events").fetchone()[0] > DETAIL_LIMIT:
                db.execute("DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?)",
                           (DETAIL_LIMIT,))
    except Exception:
        pass


def summarize():
    # Count a terminal decision once, even if both probe workers fail.
    try:
        with lock:
            if "timings" not in state or state["status"] not in ("passed", "blocked"):
                return
            hour = int(time.time() // 3600)
            kind = state.get("probe", "other")
            allowed = state["status"] == "passed"
            warning = allowed and state["steps"].get("-6", [None])[0] == "warning"
            values = [1, int(not allowed), int(warning), int(kind == "live"),
                      int(kind == "cache"), int(kind == "shared"), state["ms"]]
        # Keep summary I/O separate from the exit-probe lock. Never stall a submission.
        fd = os.open(LOG / ".hours-lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                return
            for attempt in range(6):
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(.002)
            else:
                return
            path = LOG / ".hours-v1"
            data = {}
            if path.exists():
                if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > 8192:
                    return
                data = json.loads(path.read_bytes())
            data = {k: row for k, row in data.items() if hour - 23 <= int(k) <= hour}
            prev = data.get(str(hour), [0] * len(values))
            data[str(hour)] = [a + b for a, b in zip(prev, values)]
            with tempfile.NamedTemporaryFile(dir=LOG, delete=False) as f:
                try:
                    f.write(json.dumps(data).encode())
                    f.close()
                    os.replace(f.name, path)
                finally:
                    Path(f.name).unlink(missing_ok=True)
        finally:
            os.close(fd)
    except Exception:
        pass


def record(stage, status, reason=""):
    # Observability is optional. A failed write must never change the decision.
    try:
        with lock:
            if not state:
                return
            state["ms"] = int((time.monotonic() - started) * 1000)
            state["steps"][stage] = [status, reason]
            if status != "running" and getattr(worker, "timed_stage", None) == stage:
                state["timings"][stage] = int((time.monotonic() - worker.since) * 1000)
            if stage == "decision" or status == "blocked":
                state["status"] = status
            with tempfile.NamedTemporaryFile(dir=LOG, delete=False) as f:
                try:
                    f.write(json.dumps(state).encode())
                    f.close()
                    os.replace(f.name, destination)
                finally:
                    Path(f.name).unlink(missing_ok=True)
    except Exception:
        pass


def begin():
    global started, joined, destination
    started = time.monotonic()
    # CLOCK_MONOTONIC is comparable across processes; this submission shares any probe failure after it.
    joined = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    try:
        LOG.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = LOG.lstat()
        if LOG.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return
        stamp = time.time_ns()
        destination = LOG / ("%019d-%d.json" % (stamp, os.getpid()))
        for i, path in enumerate(sorted(LOG.glob("*.json"), reverse=True)):
            if (re.fullmatch(r"[0-9]{19}-[0-9]+[.]json", path.name)
                    and (i >= 49 or int(path.name[:19]) <= stamp - DETAIL_MS * 1_000_000)):
                path.unlink(missing_ok=True)
        state.update(version=1, at=stamp // 1000000, steps={}, timings={}, status="running")
    except Exception:
        pass


def step(stage, fn, *args):
    worker.stage = worker.timed_stage = stage
    worker.since = time.monotonic()
    record(stage, "running")
    try:
        result = fn(*args)
    except subprocess.TimeoutExpired:
        block("检查无法完成", "error", "budget" if remaining() <= .1 else "timeout")
    except Exception:
        block("检查无法完成", "error", "error")
    if stage == "-6" and result == "no_route":
        record(stage, "warning", "no_route")
        return result
    record(stage, "passed")
    return result


def block(message, reason="mismatch", cause=""):
    if cause:
        with lock:
            if "steps" in state:
                state.setdefault("cause", cause)
    record(getattr(worker, "stage", "decision"), "blocked", reason)
    with printing:
        print("Claude 网络预检未通过，已阻止本次提交：" + message, file=sys.stderr)
    raise SystemExit(2)


def note(value):
    with lock:
        if "steps" in state:
            state["note"] = value


def remaining():
    return SOFT_LIMIT - (time.monotonic() - started)


def monotonic_ns():
    # macOS system Python 3.9 monotonic_ns() has a per-process origin.
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def run(*args, missing_ok=False):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=min(7, max(.05, remaining())))
    if missing_ok and result.returncode == 1 and not result.stdout and not result.stderr:
        return ""
    if result.returncode and args[0] == "/usr/bin/curl":
        family = "IPv6" if "-6" in args else "IPv4"
        with lock:
            if "timings" in state:
                state.setdefault("curlCodes", {})[args[2]] = result.returncode
        if result.returncode == 7 and family == "IPv6":
            # A refused connection alone does not prove the TUN lacks IPv6.
            if ipv6_routes() == ():
                return None
            tun = get("/configs").get("tun", {})
            if not tun.get("inet6-address"):
                block("IPv6 连接失败，Clash TUN 未加载 IPv6 地址，请检查 IPv6 路由", "tun", "connect")
        detail, cause = {6: ("无法解析检测域名", "dns"), 7: ("无法连接检测站", "connect"),
                         22: ("检测站返回 HTTP 错误", "http"), 28: ("检测超时", "timeout"),
                         35: ("TLS 握手失败", "tls"), 51: ("证书验证失败", "cert"),
                         60: ("证书验证失败", "cert"), 63: ("检测响应过大", "format")}.get(
                             result.returncode, ("检测失败", "curl"))
        block(f"{family} {detail}（curl {result.returncode}）", "command", cause)
    if result.returncode:
        block(Path(args[0]).name + " 检查失败", "command")
    return result.stdout.strip()


class Controller(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(2)
        self.sock.connect(SOCK)


def get(path):
    client = Controller("localhost")
    try:
        client.request("GET", path)
        response = client.getresponse()
        if response.status != 200:
            block("无法核对 Clash", "controller")
        return json.load(response)
    except (OSError, http.client.HTTPException, ValueError):
        block("无法连接或读取 Clash 内核", "controller")
    finally:
        client.close()


def routes():
    cfg = get("/configs")
    tun = cfg.get("tun", {})
    if cfg.get("mode") != "rule" or not tun.get("enable") or "any:53" not in tun.get("dns-hijack", []):
        block("请检查 Clash 规则模式、TUN 和 DNS 劫持", "tun")
    node = get("/proxies/" + quote(TARGET, safe=""))
    if node.get("type", "").lower() != "vless":
        block("固定出口缺失或类型变化", "node")
    rules = [r for r in get("/rules")["rules"] if not (r.get("extra") or {}).get("disabled")]
    for host in ("api.anthropic.com", "anthropic.com", "claude.ai", "claude.com",
                 "claudeusercontent.com", "clau.de", "ip-check-origin.leeguoo.com"):
        covered = False
        for r in rules:
            kind, value = r["type"], r["payload"].lower()
            if kind == "Match":
                break
            if ((kind == "Domain" and host == value) or
                (kind == "DomainSuffix" and (host == value or host.endswith("." + value))) or
                (kind == "DomainKeyword" and value in host)):
                if r["proxy"] != TARGET:
                    block(host + " 分流异常", "domain")
                if kind != "DomainKeyword":
                    covered = True
                    break
        if not covered:
            block(host + " 缺少域名规则", "domain")
    for r in rules:
        if r["type"] in ("Match", "GeoIP"):
            break
        if r["type"] == "IPASN" and str(r["payload"]) == "399358" and r["proxy"] == TARGET:
            return route_key(cfg, node, rules)
    block("缺少 AS399358 规则", "asn")


def local():
    if not TARGET or not ADDRESS or not ZONE:
        block("请先填写固定节点、出口 IPv4 和时区", "setup")
    check_proxy_absent()


def check_proxy_absent():
    keys = {"http_proxy", "https_proxy", "no_proxy", "all_proxy", "anthropic_base_url", "anthropic_proxy",
            "claude_code_use_bedrock", "claude_code_use_vertex", "claude_code_use_foundry"}
    for env in (os.environ, *(json.loads(p.read_text()).get("env", {}) for p in
                           (ROOT/"settings.json", ROOT/"settings.local.json") if p.exists())):
        if any(k.lower() in keys and v for k, v in env.items()):
            block("检测到代理或 API 入口覆盖")


def system():
    flags = dict(re.findall(r"(\w+Enable)\s*:\s*(\d+)", run("/usr/sbin/scutil", "--proxy")))
    if any(flags.get(k) != "0" for k in ("HTTPEnable", "HTTPSEnable")) or "1" in flags.values():
        block("系统代理开启或状态未知")


def zone():
    if not str(Path("/etc/localtime").resolve()).endswith("/" + ZONE) or os.getenv("TZ", ZONE) != ZONE:
        block("时区不匹配")


def git():
    if run("/usr/bin/git", "config", "--get-regexp", r"^(http|https)(\..+)?\.proxy$", missing_ok=True):
        block("Git 存在代理配置")


def npm():
    raw = run("/usr/local/bin/node", "/usr/local/bin/npm", "--workspaces=false",
              "config", "get", "proxy", "https-proxy")
    rows = raw.splitlines()
    if len(rows) != 2 or not all(any(row in (key + "=null", key + "=undefined") for row in rows)
                                 for key in ("proxy", "https-proxy")):
        block("npm 存在代理配置或无法核对两项代理设置")


def trace(family):
    limit = remaining() - .3
    raw = run("/usr/bin/curl", "-q", family, "--noproxy", "*", "-fsS", "--max-time",
              "5" if limit >= 5 else "%.2f" % max(.1, limit), "--max-filesize", "8192", TRACE)
    if family == "-6" and raw is None:
        return "no_route"
    rows = [line.split("=", 1) for line in raw.splitlines() if "=" in line]
    fields = dict(rows)
    cause = ""
    if any([k for k, _ in rows].count(name) != 1 for name in ("ip", "loc", "warp")):
        cause = "format"
    else:
        try:
            ipaddress.ip_address(fields["ip"])
        except ValueError:
            # The fixed address is compared verbatim below; this only classifies the rejection.
            cause = "format" if fields["ip"] != ADDRESS else ""
        for name, want, label in (("ip", ADDRESS, "ip"), ("loc", "US", "region"), ("warp", "off", "warp")):
            if not cause and fields[name] != want:
                cause = label
    if cause:
        block(family + " 出口 IP、地区或 WARP 不匹配", cause=cause)


def route_key(cfg, node, rules):
    # Exclude volatile Mihomo hit counters, latency samples and probe timestamps.
    chain = []
    while True:
        chain.append([node.get(k) for k in ("name", "id", "type", "now", "dialer-proxy", "interface", "alive")])
        hop = node.get("now") or node.get("dialer-proxy")
        if not hop:
            break
        if len(chain) >= 8 or any(part[0] == hop for part in chain):
            block("无法确认中转链路", "node")
        node = get("/proxies/" + quote(hop, safe=""))
    try:
        network = subprocess.check_output(["/usr/sbin/scutil", "--nwi"], timeout=1, stdin=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL).decode()
        default = subprocess.check_output(["/sbin/route", "-n", "get", "default"], timeout=1,
                                          stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL).decode()
        gateways = re.findall(r"^\s*(?:gateway|interface):\s*(\S+)", default, re.M)
        if not gateways or not network.strip():
            return None
        index = socket.if_nametoindex(cfg["tun"]["device"])
        files = [(f.st_ino, f.st_mtime_ns, f.st_size) for f in (os.stat(SOCK), PROFILE.stat())]
    except (OSError, KeyError, subprocess.SubprocessError, UnicodeError):
        # Missing network identity disables reuse, never the live checks.
        return None
    snapshot = [TARGET, ADDRESS, ZONE, TRACE, network, gateways, index, files, cfg, chain,
                [(r["type"], r["payload"], r["proxy"]) for r in rules]]
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()


@contextlib.contextmanager
def exit_cache():
    # Lock one stable inode across CLI processes. A partial write is a cache miss.
    fd = None
    try:
        info = LOG.lstat()
        if stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077:
            fd = os.open(LOG / ".exit-v1", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    info.st_uid != os.getuid() or info.st_mode & 0o077):
                os.close(fd)
                fd = None
    except OSError:
        if fd is not None:
            os.close(fd)
        fd = None
    if fd is None:
        yield None
        return
    with os.fdopen(fd, "r+b", buffering=0) as cache:
        yield cache


def try_lock(cache, mode):
    try:
        fcntl.flock(cache, mode | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def pause():
    if remaining() <= 0:
        worker.stage = "routes"
        block("等待并发出口检测超出时间预算，请重试", "error", "lock_timeout")
    began = time.monotonic()
    time.sleep(.005 + os.getpid() % 7 / 1000)
    with lock:
        if "timings" in state:
            state["timings"]["wait"] += int((time.monotonic() - began) * 1000)


# The shared document is {"v": 2, "ok": [key, wall, mono], "run": [key, start], "fails": [[key, end, cause]]}.
# It never has three members, so an older hook cannot unpack it as a success ticket.
def check_path(cache):
    """The locked file must still be the one the path names, or mutual exclusion is gone."""
    try:
        held, named = os.fstat(cache.fileno()), os.stat(LOG / ".exit-v1", follow_symlinks=False)
    except OSError:
        block("出口缓存文件已被替换，请重试", "error", "cache_unsafe")
    if (held.st_dev, held.st_ino, 1) != (named.st_dev, named.st_ino, named.st_nlink):
        block("出口缓存文件已被替换，请重试", "error", "cache_unsafe")


def blank_ticket():
    return {"v": 2, "ok": None, "run": None, "fails": []}


def load_ticket(cache):
    """Return the shared verdicts, or None when the content is unreadable."""
    check_path(cache)
    try:
        cache.seek(0)
        raw = cache.read(8193)
    except OSError:
        block("无法读取出口缓存，请重试", "error", "cache_io")
    empty = blank_ticket()
    if not raw:
        return empty
    try:
        doc = json.loads(raw) if len(raw) <= 8192 else None
    except ValueError:
        return None
    if type(doc) is list:  # A ticket written by an older hook is never a success here.
        return empty

    def row(value, *kinds):
        return type(value) is list and [type(v) for v in value] == list(kinds)

    if (type(doc) is not dict or set(doc) != set(empty) or doc["v"] != 2
            or not (doc["ok"] is None or row(doc["ok"], str, int, int))
            or not (doc["run"] is None or row(doc["run"], str, int))
            or type(doc["fails"]) is not list or not all(row(f, str, int, str) for f in doc["fails"])):
        return None
    return doc


def store_ticket(cache, doc):
    check_path(cache)
    try:
        data = memoryview(json.dumps(doc, separators=(",", ":")).encode())
        cache.seek(0)
        cache.truncate(0)
        while data:
            written = cache.write(data)
            if not written:
                raise OSError("short write")
            data = data[written:]
    except OSError:
        block("无法写入出口缓存，请重试", "error", "cache_io")
    check_path(cache)


def add_failure(doc, key, cause, at=None):
    # Failures survive later rounds so a submission that was waiting can still see its own.
    now = monotonic_ns()
    latest = {}
    for saved, finished, why in doc["fails"] + [[key, now if at is None else at, cause]]:
        slot = (saved, why in LOST)
        if 0 <= now - finished <= CACHE_NS and (slot not in latest or finished >= latest[slot][1]):
            latest[slot] = [saved, finished, why]
    rows = sorted((row for row in latest.values() if row[0] != ANY), key=lambda row: row[1])
    kept, spilled = rows[-FAILURE_SLOTS:], rows[:-FAILURE_SLOTS]
    # Evicted and unattributed failures collapse into one later cut-off per class, never into nothing.
    spilled += [row for row in latest.values() if row[0] == ANY]
    for lost in (False, True):
        group = [row for row in spilled if (row[2] in LOST) == lost]
        if group:
            last_row = max(group, key=lambda row: row[1])
            kept.append([ANY, last_row[1], last_row[2] if lost else "error"])
    doc.update(run=None, ok=None, fails=kept)


def reject_failed_round(doc, key, since):
    """Block on a failure of this round. A lost round counts only from when this process began waiting."""
    now = monotonic_ns()
    for saved, finished, cause in doc["fails"]:
        lost = cause in LOST
        began = since if lost else joined
        if saved in (key, ANY) and began is not None and began <= finished <= now:
            worker.stage = "routes"
            block("同一轮并发出口检测未通过，请稍后重试", "error", cause if lost else "round_failed")


def load_exclusive(cache, boundary):
    """Under the exclusive lock, turn an abandoned or damaged round into a durable cut-off first.

    Nobody else can hold a round now, so a running mark means its process died. Recording it here,
    whoever arrives first, keeps earlier waiters from reusing a success published afterwards.
    """
    doc = load_ticket(cache)
    if doc is None:
        doc = blank_ticket()
        add_failure(doc, ANY, "cache_corrupt", boundary)
        store_ticket(cache, doc)
    elif doc["run"]:
        add_failure(doc, doc["run"][0], "interrupted", boundary)
        store_ticket(cache, doc)
    return doc


def age_ms(wall, mono, limit=CACHE_NS):
    """Age on both clocks, or None when either is negative or has reached the limit."""
    ages = (time.time_ns() - wall, monotonic_ns() - mono)
    if min(ages) >= 0 and max(ages) < limit:
        return max(ages) // 1_000_000
    return None


def usable(doc, key, rejected):
    ticket = doc and doc["ok"]
    if not ticket or ticket[0] != key or ticket[1:] == rejected:
        return None
    if age_ms(*ticket[1:], limit=CACHE_NS - MARGIN_NS) is None:
        if age_ms(*ticket[1:]) is not None:
            note("near_expiry")
        return None
    return ticket[1:]


def verify(anchor):
    step("guard", check_proxy_absent)
    if step("recheck", snapshot) != anchor:
        block("探测期间网络或分流已变化，请重试", "tun", "identity_changed")


def probe(anchor):
    """One live dual-stack round followed by the final checks. Returns its completion stamp."""
    if remaining() < MIN_PROBE:
        worker.stage = "routes"
        block("剩余时间不足以重新检测出口，请重试", "error", "budget")
    with lock:
        if "steps" in state:
            state.update(probe="live")
            state.pop("ageMs", None)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(step, family, trace, family) for family in ("-4", "-6")]
        jobs[0].result()
        if jobs[1].result() == "no_route" and anchor[1] != ():
            worker.stage = "-6"
            block("无法确认 IPv6 持续无路由", "tun", "no_route_unverified")
    stamp = [time.time_ns(), monotonic_ns()]
    verify(anchor)
    if age_ms(*stamp) is None:
        block("出口检测结果已过期，请重试", "error", "expired")
    return stamp


def forget_success(cache, required):
    """Drop a shared success around a round that cannot publish its own verdict."""
    while True:
        boundary = monotonic_ns()
        if try_lock(cache, fcntl.LOCK_EX):
            break
        if not required and remaining() <= 0:
            return
        pause()
    try:
        doc = load_exclusive(cache, boundary)
        if doc["ok"]:
            doc["ok"] = None
            store_ticket(cache, doc)
    finally:
        fcntl.flock(cache, fcntl.LOCK_UN)


def probe_alone(cache, anchor):
    if cache is None:
        note("cache_unavailable")
        probe(anchor)
        return
    note("no_identity")
    forget_success(cache, True)
    try:
        probe(anchor)
        check_path(cache)
    except BaseException:
        try:
            forget_success(cache, False)
        except SystemExit:
            pass
        raise


def public_routes(table):
    # Scoped utun defaults cannot route an ordinary unbound socket on macOS.
    rows = table.split("Internet6:", 1)[1].strip().splitlines()
    if rows[0].split()[:4] != ["Destination", "Gateway", "Flags", "Netif"]:
        return None
    public = ipaddress.IPv6Network("2000::/3")
    found = []
    loopback = False
    for line in rows[1:]:
        dest, gateway, flags, device = line.split()[:4]
        loopback |= dest == "::1" and device == "lo0"
        if dest == "default":
            if "I" in flags and device.startswith("utun"):
                continue
        else:
            prefix = re.sub(r"%[^/]+", "", dest)
            if not ipaddress.IPv6Network(prefix, strict=False).overlaps(public):
                continue
        found.append((dest, gateway, flags, device))
    return tuple(sorted(found)) if loopback else None


def ipv6_routes():
    # Empty means verified absent. Unknown must never authorize fallback or reuse.
    try:
        opts = dict(stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=1, env={"LC_ALL": "C"})
        table = subprocess.run(["/usr/sbin/netstat", "-rn", "-f", "inet6"], **opts)
        if table.returncode or table.stderr:
            return None
        paths = public_routes(table.stdout)
        if paths == ():
            for addr in ("2607:6bc0::10", "2606:4700:3034::6815:91"):
                lookup = subprocess.run(["/sbin/route", "-n", "get", "-inet6", addr], **opts)
                # Darwin route(8) can exit zero on a failed routing socket lookup.
                if (lookup.returncode not in (0, 1) or lookup.stdout or
                        lookup.stderr.strip() != "route: writing to routing socket: not in table"):
                    return None
        return paths
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


def snapshot():
    return routes(), ipv6_routes()


def exits(cache):
    # The identity taken here anchors every later comparison; a changed environment never replaces it.
    anchor = step("routes", snapshot)
    identity, paths = anchor
    # Recheck degraded submissions live, even when the previous IPv4 probe passed.
    key = hashlib.sha256(json.dumps(["v2", identity, paths]).encode()).hexdigest() if paths and identity else None
    with lock:
        if "timings" in state:
            state["timings"]["wait"] = 0
    if cache is None or key is None:
        probe_alone(cache, anchor)
        return
    # since marks when this process first saw another one holding the round.
    since, retried, rejected = None, False, None
    while True:
        # Readers verify a success together; a refresh or a failure needs the exclusive lock.
        if not try_lock(cache, fcntl.LOCK_SH):
            since = since or monotonic_ns()
            pause()
            continue
        doc = load_ticket(cache)
        if doc:
            reject_failed_round(doc, key, since)
        ticket = usable(doc, key, rejected)
        if ticket:
            with lock:
                if "steps" in state:
                    state.update(probe="shared" if since else "cache", ageMs=age_ms(*ticket) or 0)
            for family in ("-4", "-6"):
                record(family, "passed")
            verify(anchor)
            check_path(cache)
            fcntl.flock(cache, fcntl.LOCK_UN)
            if age_ms(*ticket) is not None:
                return
            if retried:
                block("出口检测结果已过期，请重试", "error", "expired")
            retried, rejected = True, ticket
            note("expired_retry")
            continue
        fcntl.flock(cache, fcntl.LOCK_UN)  # Never upgrade in place: release, then read again.
        boundary = monotonic_ns()
        if not try_lock(cache, fcntl.LOCK_EX):
            # Readers also refuse this lock; only an exclusive holder counts as waiting.
            if try_lock(cache, fcntl.LOCK_SH):
                fcntl.flock(cache, fcntl.LOCK_UN)
            else:
                since = since or monotonic_ns()
            pause()
            continue
        doc = load_exclusive(cache, boundary)
        reject_failed_round(doc, key, since)
        if usable(doc, key, rejected):
            fcntl.flock(cache, fcntl.LOCK_UN)
            continue
        # Running out of local time before a round starts says nothing about the exit; leave no verdict.
        if remaining() < MIN_PROBE:
            worker.stage = "routes"
            block("剩余时间不足以重新检测出口，请重试", "error", "budget")
        lead(cache, doc, key, anchor)
        return


def lead(cache, doc, key, anchor):
    doc.update(ok=None, run=[key, monotonic_ns()])
    store_ticket(cache, doc)
    try:
        stamp = probe(anchor)
    except BaseException:
        add_failure(doc, key, state.get("cause", "error"))
        try:
            store_ticket(cache, doc)
        except SystemExit:
            pass
        raise
    doc.update(run=None, ok=[key, *stamp])
    store_ticket(cache, doc)


def main():
    begin()
    try:
        check_submission()
    finally:
        summarize()
        if "timings" in state and time.monotonic() - started < 11:
            archive(destination.name, state)


def check_submission():
    step("local", local)
    if state:
        state["overlap"] = True

    def host_checks():
        for check in (system, zone, git):
            step(check.__name__, check)

    # npm start-up dominates the local checks, so only it overlaps the other host checks.
    # Both branches finish before any external probe; the first failure in order is reported.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(host_checks), pool.submit(step, "npm", npm)]
    for job in jobs:
        job.result()
    with exit_cache() as cache:
        exits(cache)
    record("decision", "passed")


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, lambda *_: os._exit(2))
    signal.alarm(12)
    try:
        main()
    except Exception as exc:
        block("检查无法完成（" + type(exc).__name__ + "）")
