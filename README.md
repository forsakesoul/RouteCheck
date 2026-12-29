<div align="center">

<img src="assets/title.png" width="64" alt="RouteCheck 路线图标">

# RouteCheck

[![最新版本](https://img.shields.io/github/v/release/forsakesoul/RouteCheck)](https://github.com/forsakesoul/RouteCheck/releases/latest)
[![MIT](https://img.shields.io/badge/license-MIT-2ea48d)](LICENSE)

**简体中文** · [English](README.en.md)

**在 Mac 上看清 Claude、Codex 和 AGY 走哪条线路，换节点前先验证出口。**

[安装](#安装) · [快速上手](#快速上手) · [使用指南](docs/guide.md) · [52 秒演示](https://forsakesoul.github.io/RouteCheck/#film)

</div>

[![Claude 线路示例，从杭州经首尔中转，在美国出站](docs/route-preview.png)](docs/guide.md#看懂地图)

*图为 v0.0.1 的示例配置。地图按节点名称标出中转和出口，实际出口以检查结果为准。*

## 能查什么

| 你想知道 | 在 RouteCheck 里看 |
| --- | --- |
| Codex 终端和桌面端走的是同一条线路吗？ | 分别选中两个应用，用同一个域名查看命中的分流规则和 DNS 策略，再对照已有连接的进程名。 |
| 经首尔中转，网站看到的出口在哪？ | 选中候选线路，单独授权 Check。展开「基础检查」查看检测站看到的公网 IP 和地区，对照首个 TLS 连接和总耗时。 |
| Claude Code 为什么拦下了这次提交？ | 接入[可选 Hook](preflight.py) 后，在「预检与连接」回看最近 50 次手动提交的检查步骤、耗时和原因。通过只代表预检放行。 |

换一台 Mac 时，用 YAML 手动带走应用、节点名称和通过条件。订阅、密码和检查结果留在本机。导入后重新核对出口，同名策略组可能选中了不同节点。

## 支持范围

- macOS 13 及以上，支持 Apple 芯片和 Intel。将 Clash Verge Rev 保留原名放在「应用程序」，启动内核并选择规则模式。
- 只读导入和预览不会切换线路。Check 通过隔离内核访问[两个检测地址](docs/guide.md#数据与网络访问)，不向模型发送请求。实际切换仍在代理客户端操作。
- Claude 提交预检需[手动配置](docs/guide.md#claude-提交预检)，应用不会自动安装 Hook。
- 可在 **预检与连接** 中单独启用[系统防护](docs/guide.md#系统防护)。Clash 离线时，macOS PF 可限制两个已知 Anthropic 网段的新连接。需要管理员授权，影响全机。

## 安装

> [!WARNING]
> 本地构建包使用临时签名，未经 Apple 公证。来源不明或校验值不符时请停止安装。若 macOS 拦截，请保留安全设置，改用[源码构建](docs/guide.md#从源码构建)。

1. 打开[最新版本](https://github.com/forsakesoul/RouteCheck/releases/latest)，下载 `SHA256SUMS.txt` 和对应安装包。Apple 芯片选 `RouteCheck-arm64.dmg`，Intel 选 `RouteCheck-amd64.dmg`。
2. 在下载目录运行 `shasum -a 256 RouteCheck-arm64.dmg`，Intel 请替换文件名。与同一版本的校验值核对后，打开磁盘映像，将 RouteCheck 拖入「应用程序」。

## 快速上手

1. 打开 RouteCheck，点 **允许本次只读导入**，选择 **Claude**。先在地图上对照当前路径和候选路径。
2. 选一个候选节点，点 **预览并检查**。核对检测地址后，点 **允许本次 Check**。
3. 展开 **基础检查** 看出口地区和 IP。若只有耗时未通过，先比较实测值和自定义上限。

全部通过后，可在两分钟内点 **应用到副本**，确认复查后保存到本机。

## 文档

| 任务 | 入口 |
| --- | --- |
| 首次运行 | [安装与启动](docs/guide.md#安装与启动) · [使用指南](docs/guide.md) |
| 排查分流和耗时 | [如何判断流量去了哪里](docs/guide.md#如何判断流量去了哪里) · [设置通过条件](docs/guide.md#设置通过条件) |
| 迁移方案 | [跨设备迁移](docs/guide.md#在另一台-mac-上继续编辑) · [示例 YAML](docs/example.yaml) |
| 了解项目 | [项目主页](https://forsakesoul.github.io/RouteCheck/) · [更新记录](CHANGELOG.md) · [反馈问题](https://github.com/forsakesoul/RouteCheck/issues) |

[MIT](LICENSE) · [第三方许可](resources/THIRD-PARTY-NOTICES.txt)

## 致谢

感谢 [Go](https://go.dev/)、[MyGo](https://github.com/egoist/mygo)、[go-yaml](https://github.com/go-yaml/yaml) 和 [Mihomo](https://github.com/MetaCubeX/mihomo) 的维护者。地图使用 [Natural Earth](https://www.naturalearthdata.com/) 公共领域数据，介绍短片使用 [motion-use](https://github.com/leeguooooo/motion-use) 制作。
