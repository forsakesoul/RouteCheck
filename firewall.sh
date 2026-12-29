# Embedded by RouteCheck. action and device are set by firewallCommand.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C
umask 077
anchor=com.apple/000.RouteCheck
state=/var/run/routecheck-claude-pf
pf=/sbin/pfctl
stop() { echo "$1"; exit 0; }
[ "$(id -u)" = 0 ] || exit 1
lock="$state.lock"
mkdir "$lock" || exit 1
trap 'rmdir "$lock"' EXIT
if [ -e "$state" ] || [ -L "$state" ]; then
  [ ! -L "$state" ] && [ "$(stat -f '%u:%Lp' "$state")" = 0:700 ] || exit 1
fi
active() { "$pf" -s info 2>/dev/null | grep -q '^Status: Enabled'; }
parent() { "$pf" -sr 2>/dev/null | grep -Fq 'anchor "com.apple/*"'; }
current() { "$pf" -a "$anchor" -sr 2>/dev/null; }
rules() {
  echo "block drop out quick on ! $device inet from any to 160.79.104.0/23"
  echo "block drop out quick on ! $device inet6 from any to 2607:6bc0::/32"
}
release() {
  token=$(cat "$state/token")
  case "$token" in ''|*[!0-9]*) exit 1;; esac
  "$pf" -X "$token" >/dev/null 2>&1 || exit 1
  unlink "$state/token"
  unlink "$state/device"
  rmdir "$state"
}
case "$action" in
  enable)
    parent || stop "未找到系统 PF 锚点，未启用"
    [ ! -d "$state" ] || stop "已存在防护记录，请先核对，接口变化时先移除再启用"
    old=$(current)
    [ -z "$old" ] || stop "锚点已有规则，拒绝覆盖"
    ifconfig "$device" >/dev/null || exit 1
    # Validate the route locally. No packet is sent to the destination.
    route -n get 160.79.104.10 | grep -Eq "interface: $device$" || stop "目标路由未指向当前 TUN，未启用"
    rules | "$pf" -n -a "$anchor" -f - 2>/dev/null
    mkdir "$state"
    echo "$device" > "$state/device"
    if ! result=$("$pf" -E 2>&1); then
      unlink "$state/device"; rmdir "$state"; exit 1
    fi
    token=$(printf '%s\n' "$result" | awk '/Token[[:space:]]*:/ {print $NF}')
    case "$token" in ''|*[!0-9]*) stop "未能保存 PF 引用，未加载规则，请检查系统 PF";; esac
    echo "$token" > "$state/token"
    if ! rules | "$pf" -a "$anchor" -f - 2>/dev/null; then
      release; stop "规则加载失败，已释放本次 PF 引用"
    fi
    ;;
  disable)
    [ -f "$state/token" ] || stop "没有可撤销的本机防护记录，未修改系统规则"
    device=$(cat "$state/device")
    old=$(current)
    if [ -n "$old" ]; then
      [ "$old" = "$(rules)" ] || stop "规则与记录不符，拒绝删除未知规则"
      "$pf" -a "$anchor" -F rules >/dev/null 2>&1
      left=$(current)
      [ -z "$left" ] || exit 1
    fi
    release
    stop "已移除 RouteCheck 网段防护"
    ;;
  status)
    [ -f "$state/token" ] || stop "未找到本次开机后的防护记录，不能确认已保护"
    device=$(cat "$state/device")
    ;;
  *) exit 1;;
esac
active && parent || stop "系统 PF 或锚点不可用，防护未确认"
loaded=$(current)
[ "$loaded" = "$(rules)" ] || stop "未核实两条防护规则，请检查系统 PF"
ifconfig "$device" >/dev/null 2>&1 || stop "规则仍在，原 TUN 已离线，其他接口的新连接将被拦截"
echo "已核实两条 PF 规则，仅放行 $device 方向。未验证实际流量"
