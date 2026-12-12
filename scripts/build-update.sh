#!/bin/bash
# Build locally. Publishing the versioned GitHub release is a separate step.
set -euo pipefail
cd "$(dirname "$0")/.."

go test -race ./...
go vet ./...

# Check against the tags as well as the document: a missing middle section
# cannot be detected from the latest manifest alone.
remote_tags=$(git ls-remote --refs --tags origin 'refs/tags/v[0-9]*')
tags=$(git tag --list 'v[0-9]*')
tags+=$'\n'$(printf '%s\n' "$remote_tags" | cut -f2 | sed 's|^refs/tags/||')
while read -r tag; do
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
  if ! grep -Fxq "### ${tag#v}" CHANGELOG.md && ! grep -Fxq "## ${tag#v}" CHANGELOG.md; then
    echo "CHANGELOG.md 缺少已发布版本 $tag" >&2
    exit 1
  fi
done <<< "$tags"

if [[ -z "${MYGO_UPDATER_PRIVATE_KEY:-}" ]]; then
  key="$HOME/Library/Application Support/mygo/update-keys/RouteCheck/mygo-update.key"
  [[ -s "$key" ]] || { echo "缺少 RouteCheck 更新签名密钥" >&2; exit 1; }
  MYGO_UPDATER_PRIVATE_KEY="$(cat "$key")"
fi
: "${MYGO_UPDATER_PRIVATE_KEY:?缺少签名密钥}"
export MYGO_UPDATER_PRIVATE_KEY
go tool mygo build -o build/updates -platform darwin/arm64,darwin/amd64 -sign "${MACOS_SIGN_IDENTITY:--}"
go run ./scripts/sign.go
unset MYGO_UPDATER_PRIVATE_KEY

cd build/updates
assets=()
for arch in arm64 amd64; do
  dir="darwin-$arch"
  app="$dir/RouteCheck.app"
  version=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
  dmg="$dir/RouteCheck-$arch.dmg"
  mv "$dir/RouteCheck $version $arch.dmg" "$dmg"
  codesign --verify --deep --strict "$app"
  hdiutil verify "$dmg" >/dev/null
  test -s "$app/Contents/Resources/LICENSE"
  test -s "$app/Contents/Resources/THIRD-PARTY-NOTICES.txt"
  test -s "$dir/routecheck-$version-$dir.tar.gz"
  test -s "$dir/update-$dir.json"
  assets+=("$dmg" "$dir/routecheck-$version-$dir.tar.gz" "$dir/update-$dir.json")
done
# GitHub serves assets by basename, without the local platform directory.
shasum -a 256 "${assets[@]}" | sed -E 's|  darwin-[^/]+/|  |' > SHA256SUMS.txt
