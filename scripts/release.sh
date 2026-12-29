#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

DO_NOTARIZE=0
DO_PUBLISH=0
DO_INSTALL_LOCAL=0

for arg in "$@"; do
  case "$arg" in
    --notarize) DO_NOTARIZE=1 ;;
    --publish) DO_PUBLISH=1 ;;
    --install-local) DO_INSTALL_LOCAL=1 ;;
    -h|--help)
      echo "Usage: $0 [--notarize] [--publish] [--install-local]"
      exit 0
      ;;
    *)
      echo "未知参数: $arg" >&2
      exit 1
      ;;
  esac
done

readonly DO_NOTARIZE DO_PUBLISH DO_INSTALL_LOCAL

if [[ -n "${RELEASE_ENV_FILE:-}" ]]; then
  [[ -f "$RELEASE_ENV_FILE" ]] || { echo "RELEASE_ENV_FILE 不存在: $RELEASE_ENV_FILE" >&2; exit 1; }
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#export }"
    key="${key//[[:space:]]/}"
    case "$key" in
      ASC_KEY_PATH|ASC_KEY_ID|ASC_ISSUER_ID|NOTARY_KEYCHAIN_PROFILE|NOTARY_PROFILE|APPLE_ID|APPLE_TEAM_ID|APPLE_APP_PASSWORD|MACOS_SIGN_IDENTITY|MYGO_UPDATER_PRIVATE_KEY)
        val="${val%\"}"
        val="${val#\"}"
        val="${val%\'}"
        val="${val#\'}"
        export "$key=$val"
        ;;
    esac
  done < "$RELEASE_ENV_FILE"
fi

if (( DO_INSTALL_LOCAL == 1 && DO_NOTARIZE == 0 )); then
  echo "--install-local 必须配合 --notarize 使用，禁止安装未经公证的包" >&2
  exit 1
fi
if (( DO_PUBLISH == 1 && DO_NOTARIZE == 0 )); then
  echo "--publish 必须配合 --notarize 使用" >&2
  exit 1
fi

require_clean_worktree() {
  local st
  st="$(git status --porcelain)"
  [[ -z "$st" ]] || { echo "工作区存在未提交改动，拒绝继续" >&2; exit 1; }
}

require_clean_worktree

FROZEN_HEAD=$(git rev-parse HEAD)
FROZEN_VERSION=$(python3 -c 'import json; print(json.load(open("mygo.json"))["version"])')
[[ -n "$FROZEN_VERSION" ]] || { echo "mygo.json 缺少 version" >&2; exit 1; }
readonly FROZEN_HEAD FROZEN_VERSION

go test -race ./...
go vet ./...

# Check CHANGELOG.md has unique ## <ver> and all published tags.
count=$(grep -Fxc "## $FROZEN_VERSION" CHANGELOG.md || true)
[[ "$count" -eq 1 ]] || { echo "CHANGELOG.md 必须包含唯一的 ## $FROZEN_VERSION" >&2; exit 1; }

remote_tags=$(git ls-remote --refs --tags origin 'refs/tags/v[0-9]*')
tags=$(git tag --list 'v[0-9]*')
if [[ -n "$remote_tags" ]]; then
  tags+=$'\n'$(printf '%s\n' "$remote_tags" | cut -f2 | sed 's|^refs/tags/||')
fi
while read -r tag; do
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
  if ! grep -Fxq "### ${tag#v}" CHANGELOG.md && ! grep -Fxq "## ${tag#v}" CHANGELOG.md; then
    echo "CHANGELOG.md 缺少已发布版本 $tag" >&2
    exit 1
  fi
done <<< "$tags"

: "${MYGO_UPDATER_PRIVATE_KEY:?缺少 MYGO_UPDATER_PRIVATE_KEY 环境变量}"
export MYGO_UPDATER_PRIVATE_KEY

ACTIVE_MOUNT=""
STAGE_CLEANUP=""
cleanup() {
  if [[ -n "$ACTIVE_MOUNT" ]]; then
    hdiutil detach "$ACTIVE_MOUNT" >/dev/null 2>&1 || true
    rmdir "$ACTIVE_MOUNT" >/dev/null 2>&1 || true
  fi
  if [[ -n "$STAGE_CLEANUP" ]]; then
    rm -rf "$STAGE_CLEANUP" >/dev/null 2>&1 || true
  fi
  unset MYGO_UPDATER_PRIVATE_KEY || true
}
trap cleanup EXIT

retry_cmd() {
  local tries=$1
  shift
  local n=1
  until "$@"; do
    if (( n >= tries )); then
      return 1
    fi
    sleep $((n * 2))
    n=$((n + 1))
  done
}

NOTARY_ARGS=()
init_notary_args() {
  if [[ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
    NOTARY_ARGS=(--keychain-profile "$NOTARY_KEYCHAIN_PROFILE")
  elif [[ -n "${NOTARY_PROFILE:-}" ]]; then
    NOTARY_ARGS=(--keychain-profile "$NOTARY_PROFILE")
  elif [[ -n "${ASC_KEY_PATH:-}" && -n "${ASC_KEY_ID:-}" && -n "${ASC_ISSUER_ID:-}" ]]; then
    NOTARY_ARGS=(--key "$ASC_KEY_PATH" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER_ID")
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" ]]; then
    NOTARY_ARGS=(--apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD")
  else
    echo "缺少公证凭据（请设置 NOTARY_KEYCHAIN_PROFILE/NOTARY_PROFILE、ASC_KEY_* 或 APPLE_ID/APPLE_TEAM_ID/APPLE_APP_PASSWORD）" >&2
    return 1
  fi
}

submit_notary_pair() {
  local p1=$1 p2=$2
  local out1 out2 pid1 pid2 rc1=0 rc2=0
  out1=$(mktemp)
  out2=$(mktemp)
  xcrun notarytool submit "$p1" "${NOTARY_ARGS[@]}" --output-format json --wait >"$out1" &
  pid1=$!
  xcrun notarytool submit "$p2" "${NOTARY_ARGS[@]}" --output-format json --wait >"$out2" &
  pid2=$!
  wait "$pid1" || rc1=$?
  wait "$pid2" || rc2=$?
  local ok=1
  if (( rc1 != 0 || rc2 != 0 )); then
    ok=0
  fi
  for f in "$out1" "$out2"; do
    if ! python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("status")=="Accepted" else 1)' "$f" 2>/dev/null; then
      cat "$f" >&2 || true
      ok=0
    fi
  done
  rm -f "$out1" "$out2"
  if (( ok == 0 )); then
    echo "公证失败或状态非 Accepted (rc1=$rc1, rc2=$rc2)" >&2
    return 1
  fi
}

sign_app_inside_out() {
  local app=$1 sign_id=$2
  local files bundles
  files=$(find "$app/Contents" -depth -type f ! -path '*/_CodeSignature/*' ! -name 'CodeResources')
  while IFS= read -r item; do
    [[ -n "$item" ]] || continue
    if file -b "$item" | grep -q "Mach-O"; then
      retry_cmd 3 codesign --force --options runtime --timestamp --sign "$sign_id" "$item"
    fi
  done <<< "$files"
  bundles=$(find "$app/Contents" -depth \( -name "*.framework" -o -name "*.app" \))
  while IFS= read -r bundle; do
    [[ -n "$bundle" ]] || continue
    retry_cmd 3 codesign --force --options runtime --timestamp --sign "$sign_id" "$bundle"
  done <<< "$bundles"
  retry_cmd 3 codesign --force --options runtime --timestamp --sign "$sign_id" "$app"
  codesign --verify --deep --strict "$app"
}

verify_dmg_contents() {
  local dmg=$1
  local mnt
  mnt=$(mktemp -d)
  ACTIVE_MOUNT="$mnt"
  hdiutil attach "$dmg" -nobrowse -readonly -mountpoint "$mnt" >/dev/null
  test -d "$mnt/RouteCheck.app"
  codesign --verify --deep --strict "$mnt/RouteCheck.app"
  hdiutil detach "$mnt" >/dev/null
  rmdir "$mnt"
  ACTIVE_MOUNT=""
}

verify_archive_entries() {
  local tgz=$1
  python3 - "$tgz" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as tf:
    for m in tf.getmembers():
        if not m.name.startswith("RouteCheck.app/") and m.name != "RouteCheck.app":
            raise SystemExit(f"invalid entry root: {m.name}")
        if ".." in m.name.split("/"):
            raise SystemExit(f"path traversal entry: {m.name}")
        if not (m.isdir() or m.isreg()):
            raise SystemExit(f"unsupported tar entry type {m.type!r}: {m.name}")
PY
}

rename_swap() {
  python3 - "$1" "$2" <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
rc = libc.renamex_np(os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2]), 2)
if rc != 0:
    err = ctypes.get_errno()
    raise OSError(err, os.strerror(err))
PY
}

sign_identity="-"
if (( DO_NOTARIZE == 1 )); then
  : "${MACOS_SIGN_IDENTITY:?--notarize 模式必须设置 MACOS_SIGN_IDENTITY}"
  [[ "$MACOS_SIGN_IDENTITY" != "-" ]] || { echo "公证模式禁止 ad-hoc 签名 (-)" >&2; exit 1; }
  sign_identity="$MACOS_SIGN_IDENTITY"
  init_notary_args
fi

go tool mygo build -o build/updates -platform darwin/arm64,darwin/amd64 -sign -

if (( DO_NOTARIZE == 1 )); then
  for arch in arm64 amd64; do
    app="build/updates/darwin-$arch/RouteCheck.app"
    sign_app_inside_out "$app" "$sign_identity"
    ditto -c -k --keepParent "$app" "build/updates/darwin-$arch/RouteCheck-$arch.zip"
  done
  submit_notary_pair "build/updates/darwin-arm64/RouteCheck-arm64.zip" "build/updates/darwin-amd64/RouteCheck-amd64.zip"
  for arch in arm64 amd64; do
    app="build/updates/darwin-$arch/RouteCheck.app"
    retry_cmd 3 xcrun stapler staple "$app"
    xcrun stapler validate "$app"
    rm -f "build/updates/darwin-$arch/RouteCheck-$arch.zip"
  done

  for arch in arm64 amd64; do
    dir="build/updates/darwin-$arch"
    app="$dir/RouteCheck.app"
    dmg="$dir/RouteCheck-$arch.dmg"
    rm -f "$dir"/routecheck-"$FROZEN_VERSION"-"$arch".dmg "$dmg"
    dmg_stage=$(mktemp -d)
    STAGE_CLEANUP="$dmg_stage"
    ditto "$app" "$dmg_stage/RouteCheck.app"
    ln -s /Applications "$dmg_stage/Applications"
    hdiutil create -volname "RouteCheck" -srcfolder "$dmg_stage" -ov -format UDZO "$dmg" >/dev/null
    rm -rf "$dmg_stage"
    STAGE_CLEANUP=""
    retry_cmd 3 codesign --force --timestamp --sign "$sign_identity" "$dmg"
    hdiutil verify "$dmg" >/dev/null
  done
  submit_notary_pair "build/updates/darwin-arm64/RouteCheck-arm64.dmg" "build/updates/darwin-amd64/RouteCheck-amd64.dmg"
  for arch in arm64 amd64; do
    dmg="build/updates/darwin-$arch/RouteCheck-$arch.dmg"
    retry_cmd 3 xcrun stapler staple "$dmg"
    xcrun stapler validate "$dmg"
    verify_dmg_contents "$dmg"
  done

  for arch in arm64 amd64; do
    dir="build/updates/darwin-$arch"
    tgz="$dir/routecheck-$FROZEN_VERSION-darwin-$arch.tar.gz"
    rm -f "$tgz"
    COPYFILE_DISABLE=1 tar -czf "$tgz" -C "$dir" RouteCheck.app
    verify_archive_entries "$tgz"
  done

  go run ./scripts/sign.go -rehash
else
  go run ./scripts/sign.go
  for arch in arm64 amd64; do
    dir="build/updates/darwin-$arch"
    mv "$dir/routecheck-$FROZEN_VERSION-$arch.dmg" "$dir/RouteCheck-$arch.dmg"
    codesign --verify --deep --strict "$dir/RouteCheck.app"
    hdiutil verify "$dir/RouteCheck-$arch.dmg" >/dev/null
  done
fi

out_dir="build/updates/v$FROZEN_VERSION"
mkdir -p "$out_dir"
assets=()
for arch in arm64 amd64; do
  dir="build/updates/darwin-$arch"
  app="$dir/RouteCheck.app"
  test -s "$app/Contents/Resources/LICENSE"
  test -s "$app/Contents/Resources/THIRD-PARTY-NOTICES.txt"
  cp "$dir/RouteCheck-$arch.dmg" "$out_dir/"
  cp "$dir/routecheck-$FROZEN_VERSION-darwin-$arch.tar.gz" "$out_dir/"
  cp "$dir/update-darwin-$arch.json" "$out_dir/"
  assets+=(
    "$out_dir/RouteCheck-$arch.dmg"
    "$out_dir/routecheck-$FROZEN_VERSION-darwin-$arch.tar.gz"
    "$out_dir/update-darwin-$arch.json"
  )
done

(cd "$out_dir" && shasum -a 256 RouteCheck-arm64.dmg RouteCheck-amd64.dmg "routecheck-$FROZEN_VERSION-darwin-arm64.tar.gz" "routecheck-$FROZEN_VERSION-darwin-amd64.tar.gz" update-darwin-arm64.json update-darwin-amd64.json > SHA256SUMS.txt)
assets+=("$out_dir/SHA256SUMS.txt")

if (( DO_PUBLISH == 1 )); then
  require_clean_worktree
  [[ "$(git rev-parse HEAD)" == "$FROZEN_HEAD" ]] || { echo "HEAD 已漂移，拒绝发布" >&2; exit 1; }
  cur_ver=$(python3 -c 'import json; print(json.load(open("mygo.json"))["version"])')
  [[ "$cur_ver" == "$FROZEN_VERSION" ]] || { echo "mygo.json 版本已漂移，拒绝发布" >&2; exit 1; }
  [[ "$(grep -Fxc "## $FROZEN_VERSION" CHANGELOG.md || true)" -eq 1 ]] || { echo "CHANGELOG.md 版本已漂移，拒绝发布" >&2; exit 1; }

  if git rev-parse "v$FROZEN_VERSION" >/dev/null 2>&1; then
    echo "本地 tag v$FROZEN_VERSION 已存在，拒绝覆盖" >&2
    exit 1
  fi
  ls_rc=0
  git ls-remote --exit-code --tags origin "refs/tags/v$FROZEN_VERSION" >/dev/null 2>&1 || ls_rc=$?
  if (( ls_rc == 0 )); then
    echo "远端 tag v$FROZEN_VERSION 已存在，拒绝覆盖" >&2
    exit 1
  elif (( ls_rc != 2 )); then
    echo "远端 tag 检查失败 (exit=$ls_rc)" >&2
    exit 1
  fi

  gh_rc=0
  gh_out=$(gh release view "v$FROZEN_VERSION" 2>&1) || gh_rc=$?
  if (( gh_rc == 0 )); then
    echo "GitHub Release v$FROZEN_VERSION 已存在，拒绝覆盖" >&2
    exit 1
  elif ! grep -qi "release not found" <<<"$gh_out"; then
    echo "GitHub Release 检查失败: $gh_out" >&2
    exit 1
  fi

  notes_file=$(mktemp)
  awk -v ver="$FROZEN_VERSION" '
    $0 == "## " ver { found=1; next }
    found && /^##+ / { exit }
    found { print }
  ' CHANGELOG.md > "$notes_file"
  git tag "v$FROZEN_VERSION" "$FROZEN_HEAD"
  git push origin "v$FROZEN_VERSION"
  gh release create "v$FROZEN_VERSION" "${assets[@]}" --title "RouteCheck v$FROZEN_VERSION" --notes-file "$notes_file"
  rm -f "$notes_file"
fi

if (( DO_INSTALL_LOCAL == 1 )); then
  host_arch=$(uname -m)
  case "$host_arch" in
    arm64) target_arch="arm64" ;;
    x86_64) target_arch="amd64" ;;
    *) echo "不支持的本机架构: $host_arch" >&2; exit 1 ;;
  esac
  src_app="build/updates/darwin-$target_arch/RouteCheck.app"
  codesign --verify --deep --strict "$src_app"
  xcrun stapler validate "$src_app"
  spctl -a -vvv -t exec "$src_app"

  stage_dir=$(mktemp -d /Applications/.RouteCheck.install.XXXXXX)
  STAGE_CLEANUP="$stage_dir"
  ditto "$src_app" "$stage_dir/RouteCheck.app"
  codesign --verify --deep --strict "$stage_dir/RouteCheck.app"
  xcrun stapler validate "$stage_dir/RouteCheck.app"
  spctl -a -vvv -t exec "$stage_dir/RouteCheck.app"

  dst_app="/Applications/RouteCheck.app"
  if [[ -e "$dst_app" ]]; then
    # Disarm EXIT cleanup before RENAME_SWAP so the backup is never removed on interrupt/failure.
    STAGE_CLEANUP=""
    rename_swap "$stage_dir/RouteCheck.app" "$dst_app"
    if ! codesign --verify --deep --strict "$dst_app" || \
       ! xcrun stapler validate "$dst_app" || \
       ! spctl -a -vvv -t exec "$dst_app"; then
      set +e
      rename_swap "$stage_dir/RouteCheck.app" "$dst_app"
      swap_rc=$?
      set -e
      if (( swap_rc == 0 )); then
        rm -rf "$stage_dir"
        echo "安装校验失败，已原子换回原 /Applications/RouteCheck.app" >&2
      else
        echo "安装校验失败且换回失败，旧版本保留在: $stage_dir/RouteCheck.app" >&2
      fi
      exit 1
    fi
    rm -rf "$stage_dir"
  else
    mv "$stage_dir/RouteCheck.app" "$dst_app"
    if ! codesign --verify --deep --strict "$dst_app" || \
       ! xcrun stapler validate "$dst_app" || \
       ! spctl -a -vvv -t exec "$dst_app"; then
      rm -rf "$dst_app" "$stage_dir"
      STAGE_CLEANUP=""
      echo "首次安装校验失败，已清理" >&2
      exit 1
    fi
    rm -rf "$stage_dir"
    STAGE_CLEANUP=""
  fi
fi
