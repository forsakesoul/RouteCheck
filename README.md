<h1><img src="assets/title.png" alt="" width="36" align="absmiddle"> RouteCheck</h1>

简体中文 · [English](README.en.md)

在多台 Mac 上复用 Claude、Codex 和 AGY 的线路偏好。通过 YAML 手动迁移方案，在每台 Mac 上重新验证出口和耗时。

[安装与启动](docs/guide.md#安装与启动) · [跨设备迁移](docs/guide.md#在另一台-mac-上继续编辑) · [示例 YAML](docs/example.yaml) · [更新记录](CHANGELOG.md)

![Claude 线路示例：杭州 → 首尔中转 → 美国出口](docs/route-preview.png)

[项目主页](https://forsakesoul.github.io/RouteCheck/) · [52 秒介绍短片](https://forsakesoul.github.io/RouteCheck/#film) · [下载与校验值](https://github.com/forsakesoul/RouteCheck/releases/latest)

## 快速上手

需要 macOS 13 或更高版本，并在 Verge Rev 中开启规则模式。

1. **看线路**　允许本次只读导入，选择应用，对比当前路径和候选路径。
2. **查出口**　预览不会联网。确认检查地址后，点 **允许本次 Check**，展开任意一行查看结果。
3. **存方案**　全部通过后，两分钟内点 **应用到副本**，确认复查后保存。

RouteCheck 只保存个人副本。要切换实际线路，请在代理客户端中操作。

Claude 页的 **预检与连接** 可查看本机提交记录和实时线路。[内置规则和接入说明](docs/guide.md#claude-提交预检)

## 致谢

感谢 [Go](https://go.dev/) 和 [MyGo](https://github.com/egoist/mygo) 社区提供开发工具，也感谢 [go-yaml](https://github.com/go-yaml/yaml) 为线路方案的导入和导出提供 YAML 支持。

感谢 [Mihomo](https://github.com/MetaCubeX/mihomo) 的维护者提供线路检查内核，也感谢 [Natural Earth](https://www.naturalearthdata.com/) 提供公共领域地图数据。

[52 秒介绍短片](https://forsakesoul.github.io/RouteCheck/#film) 使用 [motion-use](https://github.com/leeguooooo/motion-use) 编排分镜和制作动效，感谢项目作者与贡献者。

[使用指南](docs/guide.md) · [从源码构建](docs/guide.md#从源码构建) · [数据与网络访问](docs/guide.md#数据与网络访问) · [MIT](LICENSE) · [第三方许可](resources/THIRD-PARTY-NOTICES.txt)
