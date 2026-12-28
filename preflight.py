"""UserPromptSubmit only. Never reads prompt text or forwards user credentials."""
import concurrent.futures
import http.client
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

GUARD = "http://127.0.0.1:18763"
LOCAL_ONLY = "localhost,127.0.0.1,::1"
TARGET = ""
ADDRESS = ""
ZONE = ""
TRACE = "https://ip-check-origin.leeguoo.com/cdn-cgi/trace"
ROOT = Path.home() / ".claude"
SOCK = "/var/run/clash-verge-service/users/%d/verge-mihomo.sock" % os.getuid()


LOG = Path.home() / "Library/Application Support/RouteCheck/preflight"
state = {}
lock = threading.Lock()
worker = threading.local()


def record(stage, status, reason=""):
    # Observability is optional. A failed write must never change the decision.
    try:
        with lock:
            if not state:
                return
            state["ms"] = int((time.monotonic() - started) * 1000)
            state["steps"][stage] = [status, reason]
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
        state.update(version=1, at=stamp // 1000000, steps={}, status="running")
    except Exception:
        pass


def step(stage, fn, *args):
    worker.stage = stage
    record(stage, "running")
    try:
        fn(*args)
    except Exception:
        block("检查无法完成", "error")
    record(stage, "passed")


def block(message, reason="mismatch"):
    record(getattr(worker, "stage", "decision"), "blocked", reason)
    print("Claude 网络预检未通过，已阻止本次提交：" + message, file=sys.stderr)
    raise SystemExit(2)


def run(*args, missing_ok=False):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=7)
    if missing_ok and result.returncode == 1 and not result.stdout and not result.stderr:
        return ""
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
    finally:
        client.close()


def routes():
    cfg = get("/configs")
    tun = cfg.get("tun", {})
    if cfg.get("mode") != "rule" or not tun.get("enable") or "any:53" not in tun.get("dns-hijack", []):
        block("请检查 Clash 规则模式、TUN 和 DNS 劫持", "tun")
    if get("/proxies/" + quote(TARGET, safe="")).get("type", "").lower() != "vless":
        block("固定出口缺失或类型变化", "node")
    rules = get("/rules")["rules"]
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
            return
    block("缺少 AS399358 规则", "asn")


def local():
    if not TARGET or not ADDRESS or not ZONE:
        block("请先填写固定节点、出口 IPv4 和时区", "setup")
    # 只允许当前 Claude 进程和用户设置中出现这个回环入口。其他代理或绕行配置均拦截。
    expected = {"HTTPS_PROXY": GUARD, "https_proxy": GUARD, "NO_PROXY": LOCAL_ONLY, "no_proxy": LOCAL_ONLY}
    for env in (os.environ, json.loads((ROOT / "settings.json").read_text())["env"]):
        if any(env.get(k) != value for k, value in expected.items()):
            block("专用代理未加载或被覆盖，请重启 Claude Code")
    keys = {"http_proxy", "https_proxy", "no_proxy", "all_proxy", "anthropic_base_url", "anthropic_proxy",
            "claude_code_use_bedrock", "claude_code_use_vertex", "claude_code_use_foundry"}
    for env in (os.environ, *(json.loads(p.read_text()).get("env", {}) for p in
                           (ROOT/"settings.json", ROOT/"settings.local.json") if p.exists())):
        if any(k.lower() in keys and v and expected.get(k) != v for k, v in env.items()):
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
    for key in ("proxy", "https-proxy"):
        if run("/usr/local/bin/node", "/usr/local/bin/npm", "--workspaces=false", "config", "get", key) not in ("null", "undefined"):
            block("npm 存在代理配置")


def trace(family):
    # 原有两条 TUN 出口检查保留，第三条通过 Claude 实际使用的 CONNECT 入口。
    path = ["--proxy", GUARD, "--noproxy", ""] if family == "guard" else [family, "--noproxy", "*"]
    raw = run("/usr/bin/curl", "-q", *path, "-fsS", "--max-time", "5",
              "--max-filesize", "8192", TRACE)
    fields = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    if any(fields.get(k) != v for k, v in {"ip": ADDRESS, "loc": "US", "warp": "off"}.items()):
        block(family + " 出口 IP、地区或 WARP 不匹配")


def main():
    begin()
    for check in (local, system, zone, git, npm, routes):
        step(check.__name__, check)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(step, family, trace, family) for family in ("-4", "-6", "guard")]
        for job in jobs:
            job.result()
    step("recheck", routes)
    record("decision", "passed")


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, lambda *_: os._exit(2))
    signal.alarm(12)
    try:
        main()
    except Exception as exc:
        block("检查无法完成（" + type(exc).__name__ + "）")
