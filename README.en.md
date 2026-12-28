<h1><img src="assets/title.png" alt="" width="36" align="absmiddle"> RouteCheck</h1>

[简体中文](README.md) · English

Reuse routing preferences for Claude, Codex and AGY across Macs. Transfer plans manually as YAML, then verify the exit and timing on each Mac.

[Example YAML](docs/example.yaml) · [User guide in Chinese](docs/guide.md) · [Changelog](CHANGELOG.md)

![Claude route from Hangzhou via Seoul to a US exit](docs/route-preview.png)

[Home](https://forsakesoul.github.io/RouteCheck/) · [52-second video](https://forsakesoul.github.io/RouteCheck/#film) · [Downloads and checksums](https://github.com/forsakesoul/RouteCheck/releases/latest)

## Quick start

Requires macOS 13 or later and Verge Rev running in Rule mode.

1. Grant read-only access, pick an app and compare routes offline.
2. Review the [check endpoints](docs/guide.md#数据与网络访问) before authorizing a Check. Expand any row to see the result.
3. Once all checks pass, confirm a recheck within two minutes to save your local copy.

Use your proxy client to switch live traffic. Exported plans omit subscriptions, passwords and previous results.

The Claude panel shows local preflight decisions and live connections. The [optional hook](preflight.py) requires local setup and is never installed automatically.

<details>
<summary>Installation and source build</summary>

Use macOS 13 or later and Verge Rev in Applications, running in Rule mode. Choose `RouteCheck-arm64.dmg` for Apple silicon or `RouteCheck-amd64.dmg` for Intel. In Downloads, run `shasum -a 256 RouteCheck-arm64.dmg` with your filename. Compare the result with the matching entry in that release’s `SHA256SUMS.txt`. Stop if the source is untrusted or the digest differs.

Open the disk image and drag RouteCheck into Applications. Local preview builds are ad hoc signed and have no Apple notarization. If macOS blocks a build, keep your security settings intact and build from source.

Install Go 1.27.3 or later. From the source directory run

```sh
go test -race ./...
go vet ./...
go tool mygo build -skip-dmg
open "build/darwin-$(go env GOARCH)/RouteCheck.app"
```

Tests use fixtures and temporary directories. When Mihomo is available, one test starts an isolated loopback listener. See the [Chinese guide](docs/guide.md) for troubleshooting and packaging.

</details>

## Acknowledgments

Thanks to the [Go](https://go.dev/) and [MyGo](https://github.com/egoist/mygo) communities for the desktop development tools, and to [go-yaml](https://github.com/go-yaml/yaml) for YAML import and export.

Thanks to [Mihomo](https://github.com/MetaCubeX/mihomo) for the routing engine and to [Natural Earth](https://www.naturalearthdata.com/) for the public domain map data.

We used [motion-use](https://github.com/leeguooooo/motion-use) to storyboard and animate the [52-second introduction](https://forsakesoul.github.io/RouteCheck/#film). Thanks to its creators and contributors.

[MIT license](LICENSE) · [Third-party notices](resources/THIRD-PARTY-NOTICES.txt)
