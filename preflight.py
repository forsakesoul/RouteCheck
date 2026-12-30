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
PROFILE = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"
state = {}
lock = threading.Lock()
worker = threading.local()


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
    global started, destination
    started = time.monotonic()
    try:
        LOG.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = LOG.lstat()
        if LOG.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return
        stamp = time.time_ns()
        destination = LOG / ("%019d-%d.json" % (stamp, os.getpid()))
        for path in sorted(LOG.glob("*.json"), reverse=True)[49:]:
            if re.fullmatch(r"[0-9]{19}-[0-9]+\.json", path.name):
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
    except Exception:
        block("检查无法完成", "error")
    if stage == "-6" and result == "no_route":
        record(stage, "warning", "no_route")
        return result
    record(stage, "passed")
    return result


def block(message, reason="mismatch"):
    record(getattr(worker, "stage", "decision"), "blocked", reason)
    print("Claude 网络预检未通过，已阻止本次提交：" + message, file=sys.stderr)
    raise SystemExit(2)


def run(*args, missing_ok=False):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=7)
    if missing_ok and result.returncode == 1 and not result.stdout and not result.stderr:
        return ""
    if result.returncode and args[0] == "/usr/bin/curl":
        family = "IPv6" if "-6" in args else "IPv4"
        if result.returncode == 7 and family == "IPv6":
            # A refused connection alone does not prove the TUN lacks IPv6.
            if ipv6_routes() == ():
                return None
            tun = get("/configs").get("tun", {})
            if not tun.get("inet6-address"):
                block("IPv6 连接失败，Clash TUN 未加载 IPv6 地址，请检查 IPv6 路由", "tun")
        detail = {6: "无法解析检测域名", 7: "无法连接检测站", 22: "检测站返回 HTTP 错误",
                  28: "检测超时", 35: "TLS 握手失败", 60: "证书验证失败"}.get(result.returncode, "检测失败")
        block(f"{family} {detail}（curl {result.returncode}）", "command")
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
    raw = run("/usr/bin/curl", "-q", family, "--noproxy", "*", "-fsS", "--max-time", "5",
              "--max-filesize", "8192", TRACE)
    if family == "-6" and raw is None:
        return "no_route"
    fields = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    if any(fields.get(k) != v for k, v in {"ip": ADDRESS, "loc": "US", "warp": "off"}.items()):
        block(family + " 出口 IP、地区或 WARP 不匹配")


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
        yield None, False
        return
    with os.fdopen(fd, "r+b", buffering=0) as cache:
        waited = False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            waited = True
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield cache, waited


def cache_age(cache, key):
    if cache is None or not key:
        return None
    try:
        cache.seek(0)
        saved, wall, mono = json.loads(cache.read(513))
        if saved != key or type(wall) is not int or type(mono) is not int:
            return None
        # macOS system Python 3.9 monotonic_ns() has a per-process origin.
        ages = (time.time_ns() - wall, time.clock_gettime_ns(time.CLOCK_MONOTONIC) - mono)
        if min(ages) >= 0 and max(ages) < CACHE_NS:
            return max(ages) // 1_000_000
    except (ValueError, TypeError, OSError):
        pass
    return None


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


def exits(cache, waited):
    identity, paths = step("routes", snapshot)
    # Recheck degraded submissions live, even when the previous IPv4 probe passed.
    key = hashlib.sha256(json.dumps([identity, paths]).encode()).hexdigest() if paths and identity else None
    age = cache_age(cache, key)
    if age is None:
        if cache is not None:
            cache.seek(0)
            cache.truncate()
        if waited and key:
            # A failed leader leaves no success. Do not make every waiter retry in series.
            worker.stage = "routes"
            block("并发探测未取得可复用结果，请重试", "error")
        state.update(probe="live")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(step, family, trace, family) for family in ("-4", "-6")]
            jobs[0].result()
            if jobs[1].result() == "no_route" and paths != ():
                worker.stage = "-6"
                block("无法确认 IPv6 持续无路由", "tun")
        stamp = (time.time_ns(), time.clock_gettime_ns(time.CLOCK_MONOTONIC))
    else:
        state.update(probe="shared" if waited else "cache", ageMs=age)
        for family in ("-4", "-6"):
            record(family, "passed")
    step("guard", check_proxy_absent)
    if step("recheck", snapshot) != (identity, paths):
        block("探测期间网络或分流已变化，请重试", "tun")
    if age is not None and cache_age(cache, key) is None:
        block("出口检测结果已过期，请重试", "error")
    if cache is not None and key and age is None:
        cache.write(json.dumps([key, *stamp]).encode())


def main():
    begin()
    try:
        check_submission()
    finally:
        summarize()


def check_submission():
    for check in (local, system, zone, git, npm):
        step(check.__name__, check)
    queued = time.monotonic()
    with exit_cache() as (cache, waited):
        if state:
            state["timings"]["wait"] = int((time.monotonic() - queued) * 1000)
        try:
            exits(cache, waited)
        except BaseException:
            if cache is not None:
                cache.truncate(0)
            raise
    record("decision", "passed")


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, lambda *_: os._exit(2))
    signal.alarm(12)
    try:
        main()
    except Exception as exc:
        block("检查无法完成（" + type(exc).__name__ + "）")
