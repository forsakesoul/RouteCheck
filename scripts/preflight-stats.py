"""Read only the local, redacted RouteCheck archive. No network requests."""
import argparse
import collections
import datetime
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import time

# This file is also embedded in the app, so its output carries only counts and fixed labels.
LIMIT = 20_000
STAGES = ("local", "system", "zone", "git", "npm", "routes", "-4", "-6", "guard", "recheck", "decision")
REASONS = ("", "mismatch", "command", "controller", "tun", "node", "asn", "domain", "setup", "error", "no_route")
CAUSES = ("dns", "connect", "tls", "cert", "http", "timeout", "curl", "format", "ip", "region", "warp",
          "no_route_unverified", "identity_changed", "expired", "budget", "lock_timeout", "round_failed",
          "interrupted", "cache_corrupt", "cache_io", "cache_unsafe", "error", "unknown")
NOTES = ("near_expiry", "expired_retry", "no_identity", "cache_unavailable")
KINDS = ("all", "live", "cache", "shared", "unknown")


def private(info, kind):
    return kind(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077


def number(value):
    return value if type(value) is int and 0 <= value < 10**9 else None


def parse(payload):
    """Return one validated row, or None for a damaged record."""
    try:
        if type(payload) is not str or len(payload) > 4096:
            return None
        row = json.loads(payload)
        if type(row["at"]) is not int or row["status"] not in ("passed", "blocked"):
            return None
        steps = {k: (v[0], v[1] if v[1] in REASONS else "unknown")
                 for k, v in row["steps"].items() if k in STAGES}
        timings = row.get("timings")
        timings = {k: v for k, v in timings.items() if number(v) is not None} if type(timings) is dict else {}
        codes = row.get("curlCodes")
        codes = codes if type(codes) is dict else {}
        return dict(at=row["at"], status=row["status"], steps=steps, timings=timings, codes=codes,
                    ms=number(row.get("ms")),
                    probe=row.get("probe") if row.get("probe") in KINDS[1:4] else "unknown",
                    cause=row.get("cause") if row.get("cause") in CAUSES else "unknown",
                    note=row.get("note") if row.get("note") in NOTES else None)
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
        return None


def load(path, hours, now_ns):
    """Return (rows newest last, damaged count, truncated, oldest retained record in ms)."""
    info = path.lstat()
    if not private(path.parent.lstat(), stat.S_ISDIR) or not private(info, stat.S_ISREG) or info.st_nlink != 1:
        raise PermissionError("archive is not a private regular file")
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        found = db.execute("SELECT payload FROM events WHERE id BETWEEN ? AND ? ORDER BY id DESC LIMIT ?",
                           ("%019d-" % (now_ns - hours * 3600 * 10**9), "%019d~" % now_ns, LIMIT)).fetchall()
        count, first = db.execute("SELECT count(*), min(id) FROM events").fetchone()
    finally:
        db.close()
    rows = [parse(payload) for payload, in reversed(found)]
    damaged = sum(row is None for row in rows)
    oldest = int(first[:19]) // 10**6 if type(first) is str and first[:19].isdigit() else 0
    # A full table may have evicted records that belong to this window.
    truncated = count >= LIMIT and oldest > (now_ns - hours * 3600 * 10**9) // 10**6
    return [row for row in rows if row], damaged, truncated, oldest


def distribution(values):
    """Nearest-rank percentiles."""
    values = sorted(values)
    if not values:
        return dict(n=0, p50=0, p95=0, p99=0)
    return dict(n=len(values), **{"p%d" % p: values[math.ceil(len(values) * p / 100) - 1] for p in (50, 95, 99)})


def aggregate(rows):
    blocked = [r for r in rows if r["status"] == "blocked"]
    kinds = []
    for kind in KINDS:
        group = [r for r in rows if kind == "all" or r["probe"] == kind]
        kinds.append(dict(kind=kind, count=len(group),
                          ms=distribution([r["ms"] for r in group if r["ms"] is not None])))
    timed = [r for r in rows if "wait" in r["timings"] and r["ms"] is not None]
    stages = [dict(stage=key, ms=distribution([r["timings"][key] for r in rows if key in r["timings"]]))
              for key in ("wait",) + STAGES[:-1]]
    # The two families run in parallel; only the slower one costs time.
    slow = [max(r["timings"]["-4"], r["timings"]["-6"])
            for r in rows if r["probe"] == "live" and "-4" in r["timings"] and "-6" in r["timings"]]
    stages.append(dict(stage="slow", ms=distribution(slow)))
    failures = collections.Counter()
    for r in blocked:
        for stage, (status, reason) in r["steps"].items():
            if status == "blocked":
                code = number(r["codes"].get(stage))
                failures[(stage, reason, code if code and code < 256 else 0)] += 1
    causes = collections.Counter(r["cause"] for r in blocked)
    notes = collections.Counter(r["note"] for r in rows if r["note"])
    return dict(
        total=len(rows), passed=len(rows) - len(blocked), blocked=len(blocked),
        warnings=sum(r["status"] == "passed" and r["steps"].get("-6") == ("warning", "no_route") for r in rows),
        first=rows[0]["at"] if rows else 0, last=rows[-1]["at"] if rows else 0,
        unknown=dict(ms=sum(r["ms"] is None for r in rows), probe=sum(r["probe"] == "unknown" for r in rows),
                     wait=sum("wait" not in r["timings"] for r in rows)),
        kinds=kinds,
        wait=dict(n=len(timed), waitMs=sum(r["timings"]["wait"] for r in timed), totalMs=sum(r["ms"] for r in timed)),
        stages=stages,
        failures=[dict(stage=s, reason=r, curl=c, count=n) for (s, r, c), n in failures.most_common()],
        causes=[dict(cause=c, count=n) for c, n in causes.most_common()],
        notes=[dict(note=c, count=n) for c, n in notes.most_common()])


def collect(path, hours):
    now_ns = time.time_ns()
    base = dict(version=1, hours=hours, now=now_ns // 10**6, **{"from": now_ns // 10**6 - hours * 3600 * 1000})
    try:
        rows, damaged, truncated, oldest = load(path, hours, now_ns)
    except FileNotFoundError:
        return dict(base, state="empty")
    except (OSError, sqlite3.Error, ValueError):
        return dict(base, state="unavailable")
    return dict(base, state="ok", bad=damaged, truncated=truncated, oldest=oldest, **aggregate(rows))


def report(data):
    def clock(ms):
        return datetime.datetime.fromtimestamp(ms / 1000).astimezone().isoformat(timespec="seconds")

    def spread(d):
        return "P50 %(p50)d P95 %(p95)d P99 %(p99)d ms（%(n)d 个样本）" % d if d["n"] else "无样本"

    print("查询时间 %s，范围 %d 小时" % (clock(data["now"]), data["hours"]))
    print("已完成 %d 次，拦截 %d 次，IPv6 警告放行 %d 次" % (data["total"], data["blocked"], data["warnings"]))
    if data["oldest"] > data["from"]:
        print("归档最早记录 %s，未覆盖完整时间范围" % clock(data["oldest"]))
    if data["truncated"]:
        print("归档已达 %d 条上限，本范围内较早记录可能已淘汰" % LIMIT)
    if data["bad"]:
        print("跳过损坏记录 %d 条" % data["bad"])
    if not data["total"]:
        return
    print("首末记录（本机时间）", clock(data["first"]), clock(data["last"]))
    print("缺字段（按未知计，不当作零）：总耗时 %(ms)d，探测方式 %(probe)d，等待计时 %(wait)d" % data["unknown"])
    for row, label in zip(data["kinds"], ("全部", "实时", "缓存", "并发复用", "方式未知")):
        print("%s %d 次" % (label, row["count"]), spread(row["ms"]))
    if data["wait"]["totalMs"]:
        print("锁等待占总耗时 %.2f%%（%d 条有等待计时）" %
              (100 * data["wait"]["waitMs"] / data["wait"]["totalMs"], data["wait"]["n"]))
    for row in data["stages"]:
        print("双栈较慢一路" if row["stage"] == "slow" else row["stage"], spread(row["ms"]))
    print("一次提交可有多个拦截阶段；按提交计 %d 次" % data["blocked"])
    for row in data["failures"]:
        print("拦截阶段", row["stage"], row["reason"], "curl %d" % row["curl"] if row["curl"] else "",
              row["count"], "次")
    for row in data["causes"]:
        print("拦截细因", row["cause"], row["count"], "次")
    for row in data["notes"]:
        print("缓存处理", row["note"], row["count"], "次")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hours", type=int, default=24, choices=range(1, 49), metavar="1..48")
    parser.add_argument("--json", action="store_true", help="print one redacted aggregate as JSON")
    parser.add_argument("--db", help="archive path (defaults to the current user's archive)")
    args = parser.parse_args()
    path = Path(args.db) if args.db else (
        Path.home() / "Library/Application Support/RouteCheck/preflight/.details-v1.sqlite")
    data = collect(path, args.hours)
    if args.json:
        print(json.dumps(data, separators=(",", ":")))
    elif data["state"] != "ok":
        raise SystemExit("本机尚无可读取的预检归档" if data["state"] == "empty" else "预检归档不可读或权限过宽")
    else:
        report(data)


if __name__ == "__main__":
    main()
