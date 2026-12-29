<div align="center">

<img src="assets/title.png" width="64" alt="RouteCheck route icon">

# RouteCheck

[![Latest release](https://img.shields.io/github/v/release/forsakesoul/RouteCheck)](https://github.com/forsakesoul/RouteCheck/releases/latest)
[![MIT](https://img.shields.io/badge/license-MIT-2ea48d)](LICENSE)

[简体中文](README.md) · **English**

**See how Claude, Codex and AGY are routed on your Mac. Check the exit before switching nodes.**

[Install](#install) · [Quick start](#quick-start) · [Guide in Chinese](docs/guide.md) · [52-second video](https://forsakesoul.github.io/RouteCheck/#film)

</div>

[![Claude route from Hangzhou through a Seoul relay to a US exit, shown in the Chinese interface](docs/route-preview.png)](docs/guide.md#看懂地图)

*Example from v0.0.1. The map infers locations from node names. Run a Check to verify the exit.*

## What can I check?

| Question | Where to look |
| --- | --- |
| Do the Codex CLI and desktop app take the same route? | Select each app and look up the same domain. Compare the matched rules and DNS policies, then check process names in live connections. |
| If I relay through Seoul, where does my traffic exit? | Select a candidate and authorize a Check. Expand the first row to see the public IP and region reported by the test site. Compare the first TLS handshake time with the total duration. |
| Why was my Claude Code prompt blocked? | Set up the [optional hook](preflight.py), then open **预检与连接** to review the steps, timing and reasons for the last 50 manual submissions. A pass only confirms that the hook allowed the submission. |

Moving to another Mac? Export the apps, node names and conditions as YAML and import them manually. Subscriptions, passwords and past results stay on the original Mac. Verify the exit again because groups with identical names can select different nodes.

## Supported setup

- macOS 13 or later on Apple silicon or Intel. Keep Clash Verge Rev in Applications under its original name, start the core and select Rule mode.
- Read-only import and preview leave live traffic unchanged. Check uses an isolated core to contact [two test endpoints](docs/guide.md#数据与网络访问) without sending model requests. Switch routes in your proxy client.
- Claude preflight requires [manual setup](docs/guide.md#claude-提交预检). RouteCheck never installs the hook automatically.
- Optional [macOS PF rules](docs/guide.md#系统防护) restrict new connections to two Anthropic networks to the selected TUN interface, including automatic retries. Enabling them requires administrator approval and affects all apps.

## Install

> [!WARNING]
> Local builds use ad hoc signatures and lack Apple notarization. Stop if the source is untrusted or the checksum differs. If macOS blocks the app, keep your security settings intact and [build from source](docs/guide.md#从源码构建).

1. From the [latest release](https://github.com/forsakesoul/RouteCheck/releases/latest), download `SHA256SUMS.txt` and either `RouteCheck-arm64.dmg` for Apple silicon or `RouteCheck-amd64.dmg` for Intel.
2. In Downloads, run `shasum -a 256 RouteCheck-arm64.dmg`, substituting the Intel filename if needed. Compare the digest with the matching entry for that release. Open the disk image and drag RouteCheck into Applications.

## Quick start

1. Open RouteCheck, click **允许本次只读导入** to allow read-only access for this session, then select **Claude**. Compare the current and candidate routes on the map.
2. Pick a candidate node and click **预览并检查**. Review the endpoints, then click **允许本次 Check**.
3. Expand **基础检查** to see the exit region and IP. If only the timing check fails, compare the measured duration with your limit.

Once all conditions pass, click **应用到副本** within two minutes and confirm the recheck to save a local copy.

## Documentation

| Task | Links |
| --- | --- |
| Get started | [Installation](docs/guide.md#安装与启动) · [User guide in Chinese](docs/guide.md) |
| Diagnose routing and timing | [Trace traffic](docs/guide.md#如何判断流量去了哪里) · [Check conditions](docs/guide.md#设置通过条件) |
| Move a plan | [Transfer between Macs](docs/guide.md#在另一台-mac-上继续编辑) · [Example YAML](docs/example.yaml) |
| Explore the project | [Home](https://forsakesoul.github.io/RouteCheck/) · [Changelog](CHANGELOG.md) · [Report an issue](https://github.com/forsakesoul/RouteCheck/issues) |

[MIT license](LICENSE) · [Third-party notices](resources/THIRD-PARTY-NOTICES.txt)

## Acknowledgments

Thanks to the maintainers of [Go](https://go.dev/), [MyGo](https://github.com/egoist/mygo), [go-yaml](https://github.com/go-yaml/yaml) and [Mihomo](https://github.com/MetaCubeX/mihomo). The map uses public domain data from [Natural Earth](https://www.naturalearthdata.com/). The video was made with [motion-use](https://github.com/leeguooooo/motion-use).
