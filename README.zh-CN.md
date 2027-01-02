# ClashNext

[English](README.md) · 简体中文 · [开发路线图](docs/ROADMAP.md) · [目标架构](docs/ARCHITECTURE.md)

[![main 的 Rust 持续集成](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml/badge.svg?branch=main)](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml)
[![main 的 Apple 持续集成](https://github.com/routeforge-dev/ClashNext/actions/workflows/apple.yml/badge.svg?branch=main)](https://github.com/routeforge-dev/ClashNext/actions/workflows/apple.yml)

ClashNext 的 macOS、Windows、Linux、iOS、Android 和 HarmonyOS NEXT 原生客户端共用 Rust 路由核心。目前可以检查与互转静态 Clash/Surge/Sing-box 配置、编译并内存映射 `CNRB` 二进制规则索引、解释规则命中原因、运行分流 DNS 解析器（支持 `tls://` DoT 加密上游）、通过 `CNS1` 零知识加密容器同步配置，以及在回环 Mixed（`SOCKS5` + `SOCKS5 UDP ASSOCIATE` + `HTTP CONNECT` + 明文 HTTP）同端口监听器上通过 `SOCKS5`（TCP/UDP）、`HTTP(S) CONNECT`、`Trojan`（TLS/WSS TCP 与 UDP）、`Shadowsocks AEAD`（TCP/UDP，`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`）、`VLESS`（TCP/TLS/WS/HTTPUpgrade）出站、`dialer-proxy`（`detour`）多跳代理链及 `Select` / `Fallback` / `UrlTest` 策略组转发会话，具备 Fake-IP 域名还原、逐跳实时遥测、不断流原子热重载与回环 Clash 兼容 HTTP REST 控制面。Apple 宿主可运行回环 Mixed 监听器，并通过内嵌的分组隧道扩展将 IPv4 和 IPv6 流量交给 `UserspaceTunEngine`。**尚未在已签名的 Mac 或 iPhone 上验证系统 VPN 转发。** 能导入某种未实现协议或传输层的节点，不等于已经能用该节点转发流量。

## Endfield v6 · 原生客户端

以下为 GitHub Actions 桌面会话和移动模拟器中的实际运行截图。流量来自本地测试连接。「未采样」表示没有读数，「出口未确认」表示尚未测得出口地区。点击图片查看 PNG 原图。

### 桌面端

<table>
  <tr>
    <td width="50%" align="center"><b>macOS · 总览</b><br><a href="docs/screenshots/native-macos.png"><img src="docs/screenshots/native-macos.png" alt="macOS 总览中的连接开关和实时速率" width="100%"></a></td>
    <td width="50%" align="center"><b>Windows · 总览</b><br><a href="docs/screenshots/native-windows.png"><img src="docs/screenshots/native-windows.png" alt="WinUI 深色总览中的出口仪表与路由控制" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>Linux · 总览</b><br><a href="docs/screenshots/native-linux.png"><img src="docs/screenshots/native-linux.png" alt="Linux 完成八组回环传输后的总览，出口地区尚未核验" width="100%"></a></td>
    <td align="center"><b>Linux · 规则命中</b><br><a href="docs/screenshots/native-linux-rules.png"><img src="docs/screenshots/native-linux-rules.png" alt="Linux 原生客户端按策略展示规则命中次数" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>macOS · 今日流量</b><br><a href="docs/screenshots/native-macos-traffic.png"><img src="docs/screenshots/native-macos-traffic.png" alt="macOS 按实际采样时段展示今日上传和下载流量" width="100%"></a></td>
    <td align="center"><b>Linux · 选中时段</b><br><a href="docs/screenshots/native-linux-traffic.png"><img src="docs/screenshots/native-linux-traffic.png" alt="Linux 小时图中选中一个时段，显示合计、上传和下载" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>macOS · 近 7 天</b><br><a href="docs/screenshots/native-macos-week.png"><img src="docs/screenshots/native-macos-week.png" alt="macOS 深色周图，所选日期有采样，上传和下载均为 0 B" width="100%"></a></td>
    <td align="center"><b>Linux · 近 7 天</b><br><a href="docs/screenshots/native-linux-week.png"><img src="docs/screenshots/native-linux-week.png" alt="Linux 深色周图中用键盘选中有记录的一天，显示两路实际流量" width="100%"></a></td>
  </tr>
</table>

### 手机与平板

<table>
  <tr>
    <td width="27%" align="center"><b>iPhone</b><br><a href="docs/screenshots/native-ios.png"><img src="docs/screenshots/native-ios.png" alt="iPhone 首页的策略流量分布和当前路由" width="100%"></a></td>
    <td width="33%" align="center"><b>Android</b><br><a href="docs/screenshots/native-android.png"><img src="docs/screenshots/native-android.png" alt="Android VPN 连接中的实时计数与当前策略" width="100%"></a></td>
    <td width="40%" align="center"><b>iPad</b><br><a href="docs/screenshots/native-ipad.png"><img src="docs/screenshots/native-ipad.png" alt="iPad 总览中的策略流量、快捷入口与路由模式" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>iPhone · 按地区搜索</b><br><a href="docs/screenshots/native-ios-nodes.png"><img src="docs/screenshots/native-ios-nodes.png" alt="输入 HK 后匹配 5 个节点中的 1 个，格子和列表切换按钮在摘要下方换行" width="100%"></a></td>
    <td align="center"><b>Android · 按协议搜索</b><br><a href="docs/screenshots/native-android-nodes.png"><img src="docs/screenshots/native-android-nodes.png" alt="深色模式下按 HTTP 匹配到 1 个节点，出口未核验、延迟未采样" width="100%"></a></td>
    <td align="center"><b>iPad · 按地区搜索</b><br><a href="docs/screenshots/native-ipad-nodes.png"><img src="docs/screenshots/native-ipad-nodes.png" alt="输入 HK 匹配到香港 SOCKS5 节点，布局切换按钮靠阅读列右侧显示" width="100%"></a></td>
  </tr>
</table>

[iPhone 和 iPad](https://github.com/routeforge-dev/ClashNext/actions/runs/52605056442/job/162780525198) 按示例节点的标称地区匹配，[Android](https://github.com/routeforge-dev/ClashNext/actions/runs/52605056496/job/162780525032) 按测试节点的协议匹配。两种搜索结果都不代表已核验出口地区。

### 终端

<table>
  <tr>
    <td width="50%" align="center"><b>CLI · <code>cn status</code></b><br><a href="docs/screenshots/cli-status.png"><img src="docs/screenshots/cli-status.png" alt="命令行显示监听范围、路由模式与实测流量" width="100%"></a></td>
    <td width="50%" align="center"><b>CUI · <code>cn cui</code></b><br><a href="docs/screenshots/cui-nodes.png"><img src="docs/screenshots/cui-nodes.png" alt="策略选择器中的当前成员和延迟读数" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>TUI · <code>cn tui</code></b><br><a href="docs/screenshots/tui-home.png"><img src="docs/screenshots/tui-home.png" alt="实时连接、今日按策略流量与出口核验" width="100%"></a></td>
    <td align="center"><b>TUI · 路由说明</b><br><a href="docs/screenshots/tui-route.png"><img src="docs/screenshots/tui-route.png" alt="连接列表和已观测路由详情均从策略组指向出站节点" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>TUI · 今日每小时（<kbd>v</kbd>）</b><br><a href="docs/screenshots/tui-hours.png"><img src="docs/screenshots/tui-hours.png" alt="按小时显示流量，区分实测为零和未采样时段" width="100%"></a></td>
    <td align="center"><b>TUI · 近 7 天（<kbd>w</kbd>）</b><br><a href="docs/screenshots/tui-week.png"><img src="docs/screenshots/tui-week.png" alt="近七天仅汇总有记录的日期，并显示实际记录天数" width="100%"></a></td>
  </tr>
</table>

<details>
<summary>菜单栏、系统托盘、控制中心、桌面小组件、快捷设置与 VPN 通知</summary>

| macOS · 菜单栏 | Windows · 托盘 | Linux · LXQt 托盘 |
|:---:|:---:|:---:|
| [![菜单栏中的当前路由模式](docs/screenshots/macos-menu.png)](docs/screenshots/macos-menu.png) | [![WinUI 托盘中的实时速率与连接开关](docs/screenshots/windows-tray.png)](docs/screenshots/windows-tray.png) | [![Linux 托盘中的接管方式与路由模式](docs/screenshots/linux-tray.png)](docs/screenshots/linux-tray.png) |

| iPhone · 桌面小组件 | iPhone · 点按后打开首页 |
|:---:|:---:|
| [![系统隧道未授权，小组件只提供打开 App 操作](docs/screenshots/ios-widget.png)](docs/screenshots/ios-widget.png) | [![从小组件冷启动后仍未连接，未采样的流量没有填零](docs/screenshots/ios-widget-home.png)](docs/screenshots/ios-widget-home.png) |

| iPhone · 控制中心 | iPhone · 返回应用 |
|:---:|:---:|
| [![控制中心的 ClashNext 开关显示「未授权，打开 App」](docs/screenshots/ios-control.png)](docs/screenshots/ios-control.png) | [![未授权时使用开关后回到首页，仍未连接](docs/screenshots/ios-control-home.png)](docs/screenshots/ios-control-home.png) |

在 [iOS 26.2 模拟器](https://github.com/routeforge-dev/ClashNext/actions/runs/52252689658/job/161595955256)上，未授权时点按桌面小组件只打开应用。点按控制中心开关会拒绝启动 VPN。首次使用请打开 ClashNext 完成授权。

| Android · 桌面小组件 | Android · 快捷设置磁贴 |
|:---:|:---:|
| [![Launcher3 桌面小组件显示增强模式 · 直连](docs/screenshots/android-widget.png)](docs/screenshots/android-widget.png) | [![系统快捷设置中的 ClashNext 磁贴显示增强模式 · 规则](docs/screenshots/android-tile.png)](docs/screenshots/android-tile.png) |

**Android · 展开的 VPN 通知**

[![系统 VPN 已连接，当前为规则模式。通知中可打开路由模式或断开连接。](docs/screenshots/android-notification.png)](docs/screenshots/android-notification.png)

Android 三张图来自不同操作时刻。桌面小组件显示切换前的「直连」，磁贴和通知显示切换后的「规则」。在断开确认页选择取消，VPN 会继续运行。

</details>

<details>
<summary>macOS · 脚本设置</summary>

[![macOS 实验构建的本地定时脚本设置](docs/screenshots/native-macos-script-settings.png)](docs/screenshots/native-macos-script-settings.png)

此实验构建仅在设置页处于前台时运行本地脚本，不代表默认发行版已启用，也不证明系统通知已在真机展示。

</details>

[排版与模式说明](docs/INFORMATION-ARCHITECTURE.md#endfield-v6-text-and-readings) · 截图来源：[iPhone 与 iPad](https://github.com/routeforge-dev/ClashNext/actions/runs/52243980104/job/161567114724) · [Android](https://github.com/routeforge-dev/ClashNext/actions/runs/52232564631/job/161523565295) · [Windows](https://github.com/routeforge-dev/ClashNext/actions/runs/52258746788/job/161607152971) · [Linux](https://github.com/routeforge-dev/ClashNext/actions/runs/52250786492/job/161581338517) · [macOS](https://github.com/routeforge-dev/ClashNext/actions/runs/52250785372/job/161581337045) · [VTE 终端](https://github.com/routeforge-dev/ClashNext/actions/runs/52221901038)。节点搜索截图：[iPhone 与 iPad](https://github.com/routeforge-dev/ClashNext/actions/runs/52605056442/job/162780525198) · [Android](https://github.com/routeforge-dev/ClashNext/actions/runs/52605056496/job/162780525032)。HarmonyOS NEXT 已有[未签名调试包](https://github.com/routeforge-dev/ClashNext/actions/runs/52249858727/job/161578365733)，暂无经核验的真机截图。

## 配置诊断与签名规则更新

运行 `cn doctor --profile profile.yaml --cnrb rules.cnrb` 解析配置并校验规则文件。若代理启动时指定了 `--control 127.0.0.1:9091`，给 `doctor` 传入相同地址即可读取 Fake-IP 池使用量与当前激活的执行引擎。`--dns-name` 向分流选定的解析器查询，`--probe-url` 通过 `--node` 指定的出站测量完整 HTTP(S) 请求耗时。直装版默认使用 `--engine rust-native`，并支持在 `cn proxy serve` 与 `cn doctor` 中通过 `--engine <mihomo|sing-box|xray> --engine-bin /path/to/engine` 显式指定可信外部引擎程序。

使用 `cn rules update --manifest manifest.json --public-key "$PUBLIC_KEY_HEX" --state-dir rules-state` 安装签名规则。通过独立渠道获取发布者的 32 字节 Ed25519 公钥。远程 HTTPS 清单使用 `--manifest-url`。请使用仅允许可信进程写入的应用私有目录 `rules-state`。更新器验证签名，随后对已安装的规则槽进行十秒的磁盘健康检查，再提交更新。

首次安装成功后，运行 `cn proxy serve --profile profile.yaml --rule-state-dir rules-state`。后续 `rules update` 命令继续使用同一目录。代理每秒轮询一次，校验已提交规则的 CNRB 摘要，并逐条检查目标是否存在于配置编译出的出站表中。通过检查后，新连接使用新规则，已建立的 TCP 连接继续沿原路径传输。更新失败时，代理保留内存中最后一份可用规则，并将加载错误写入标准错误。若激活中断，事务日志指向上一次已提交的规则槽，下次运行更新器时会修复活动槽标记。启动代理时必须有可读且与配置兼容的已提交规则，且能获取更新锁。

热更新模式支持通过控制器查看状态和选择策略组。为保留签名规则来源，运行时拒绝配置重载请求。`--rule-state-dir` 与 `--cnrb` 以及直装版的桥接或 `--tail-control` 辅助程序互斥。`--cnrb` 适用于独立的只读规则文件；更新器会循环使用两个规则槽。

使用独立 `--cnrb` 时，JSON `reload` 和 HTTP `PUT /configs` 沿用启动时的规则映射，并检查新配置是否包含规则所需的出站目标。缺少目标时保留原策略。更换规则文件需重启，不要原地覆盖正在映射的文件。

## 找到常用操作

- **连接与观测**：总览、请求和流量。**路由**：策略、规则和节点。**配置与订阅**：配置文件、来源、转换、备份和同步。
- **网络增强**：接管、DNS、嗅探及扩展。Fake-IP、Redir-Host 只控制 DNS 如何返回地址；选中它们不会启动系统 VPN。
- **工具**下的**测试**、**抓包**、**诊断**是三个同级入口。测试检查连通性、延迟、路径或解析，不启动抓包。抓包需要明确授权，诊断用于查看和导出脱敏的运行信息。外观、启动和通知等放在**偏好**。

```bash
cn test dns --mode redir-host
cn test dns --mode fake-ip
cn capture sample --mode fake-ip --output example.pcap
```

前两条在临时引擎中自测，不联网、不写出数据包。第三条单独生成隔离样例，文件必须是新文件。实际 TUN 抓包另用 `cn capture live --help`，只限已获授权的本地会话。CUI/TUI 的测试、抓包与诊断分别使用 F11、F1、Ctrl+D。详见[导航与操作边界](docs/INFORMATION-ARCHITECTURE.md#primary-destinations)。

## 转换本地节点列表

从订阅或配置页打开「节点转换」，也可以运行 `cn cui --convert` 或 `cn tui --convert`，已连接时按 F9。选「逐文件自动识别」可按文件顺序合并明文或 Base64 编码的 URI 列表、Surge 节点行、Clash `proxies` 和 sing-box `outbounds`。这里只转换节点列表，不拉取订阅、不连接，也不应用结果。完整配置请用 `cn profile convert`。

CLI 还支持 QX 和 Loon 节点行。第一条命令检查 14 个目标能否无损转换，不写文件；第二条预览指定格式。

```bash
cn sub convert --from auto --input nodes.txt --input proxies.yaml --target-report
cn sub convert --from auto --input nodes.txt --input proxies.yaml --to singbox --preview
```

预览返回统计和私有的 `revision`。确认时把 `--preview` 换成 `--expect-revision REV --output new-nodes.json`，用刚才的 `revision` 替换 `REV`。文件内容、顺序或转换选项变化时会拒绝导出。单独用 `--output` 仍按当前输入直接转换，不核对之前的预览。结果可能包含明文凭据，请在私有目录新建文件。详见[格式、筛选与大小限制](docs/FEATURE-PARITY.md)。

## 使用命令行

有 `cn` 可执行文件后，可用本地配置运行以下命令：

```bash
cn profile inspect --profile profile.yaml
cn rules explain example.org --profile profile.yaml
cn rules compile --profile profile.yaml --output rules.cnrb
cn rules explain example.org --cnrb rules.cnrb
cn profile convert --profile profile.yaml --from clash --to singbox --preview
```

`profile inspect` 以 JSON 输出配置标识、来源及规则、策略组和节点数量。`rules explain --profile` 在同一对象内增加 `decision` 字段。两条命令均支持 `--format clash`、`surge` 或 `singbox`。契约错误以 JSON 写入标准输出，退出码非零。规则解释在本地进行，遇到需要地址的 IP 规则时可传 `--ip`。使用 `--cnrb` 时，结果只包含通过 SHA-256 校验的规则表命中信息。`profile convert` 可输出 Clash YAML 或 Sing-box JSON。

```bash
cn dns serve --profile profile.yaml
```

`dns serve` 需要受支持的 `dns` 配置，`nameserver` 与 `direct-nameserver` 各指定一个数字 IP 上游。以下示例假定你已有一个监听 `127.0.0.1:5353` 的解析器：

```yaml
dns:
  enable: true
  listen: '127.0.0.1:1053'
  enhanced-mode: redir-host
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
```

在另一终端运行 `cn dns query example.org --resolver 127.0.0.1:1053` 即可向该监听器查询地址。查询使用指定的数字 IP 解析器，先查询 A 记录，必要时再查询 AAAA 记录，每次查询限时两秒。

命令只监听回环地址，不改设备 DNS。UDP 应答截断时向同一上游通过 TCP 重试；`tls://ip[:port][#sni]` 加密上游严格校验服务端证书且绝不降级为明文。

```bash
cn proxy serve --profile profile.yaml --cnrb rules.cnrb --listen 127.0.0.1:1080 --enable-dns --http-controller 127.0.0.1:9090
cn latency --profile profile.yaml --proxy MyNode --url https://example.org/
```

[手动同步到 WebDAV 或 S3](docs/SYNC.md) 时，请选择不含内联凭据的 Clash YAML。使用 WebDAV 时，由密码管理器注入 `CN_SYNC_PASSWORD` 和 `CN_WEBDAV_PASSWORD`，保险库密码与存储密码分开设置。在第一台设备上传，在第二台设备拉取到新文件：

```bash
cn sync webdav push --profile work.yaml --username alice --target https://dav.example.org/backups/work.cns
cn sync webdav pull --profile laptop.yaml --username alice --target https://dav.example.org/backups/work.cns
```

`proxy serve` 仅监听回环地址，同端口自动识别 `SOCKS5`（TCP/UDP）、`HTTP CONNECT` 与明文 HTTP 代理请求，并使用配置规则或 `--cnrb` 内存映射规则路由流量。当前支持 `socks5`（TCP/UDP）、`http`（明文或 TLS）、`trojan`（TLS 或 `ws` 下的 TCP/UDP）、`ss`（TCP/UDP `aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`）、`vless`（TCP、TLS、`ws` 或 `httpupgrade`）节点、`dialer-proxy`（`detour`）无环多跳代理链、`select` / `fallback` / `url-test` 策略组、`DIRECT` 与 `REJECT`。监听地址在回环上，不代表 `DIRECT` 只能访问回环。隔离测试可用 `--sandbox-loopback` 将 `DIRECT` 限于回环，并禁止引导解析回退到系统 DNS。显式配置的代理上游不受这一回环限制。`--http-controller` 在回环地址提供常量时间 Bearer `secret` 鉴权的 Clash 兼容 REST 接口（`/version`、`/proxies`、`/rules`、`/traffic`、`/configs`、`/memory-warning`）。

`sync webdav` 和 `sync s3` 在本地加密选定文件，写入时必须核对远端版本。上传中断后先用 `status` 确认状态，再决定是否重试。

## 代码仓库与验证

[Rust 工作区](Cargo.toml)包括 `cn-ir`（Clash/Surge/Sing-box 导入、双向互转及覆写）、`cn-rules`（有序规则匹配与内存映射的 `CNRB` 索引）、`cn-dns`（支持内存压力回收的 Fake-IP 与 UDP/TCP/DoT/DoH 分流解析）、`cn-mesh`（WireGuard、AmneziaWG 1.5、WARP 与 Tailscale）、`cn-dataplane`（回环 Mixed TCP/UDP 监听、`UserspaceTunEngine` 用户态 L3 TCP/UDP 栈、`dialer-proxy` 多跳链、策略组、遥测、热重载、HTTP REST 控制器、全代际原生出站与 `direct_edition` 进程外兼容桥）、`cn-updater`（Ed25519 验签双槽规则热更新与自动回滚）、`cn-client`（跨端共享[客户端契约](docs/CLIENT-CONTRACT.md)：离线检查 v1、运行时 v3）、`cn-ffi`（跨平台 JSON/运行时/TUN C ABI）、`cn-sync`（`CNS1` 零知识加密、原子 CAS 存储与 HTTPS 同步）和 [`bins/cn`](bins/cn)。原生工程：[Apple](apps/apple)、[Windows](apps/windows)、[Linux](apps/linux)、[Android](apps/android)、[HarmonyOS NEXT](apps/harmonyos)。

| 工作流 | 验证内容 | 运行记录 |
|---|---|---|
| [Rust](.github/workflows/cn-ir.yml) | 工作区测试、Rust 1.82 兼容性 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml) |
| [Apple](.github/workflows/apple.yml) | Swift ABI、Apple 构建、扩展嵌入及宿主启动 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/apple.yml) |
| [桌面命令行](.github/workflows/desktop-cli.yml) | 在 Windows/Linux 启动真实 `cn` 进程 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/desktop-cli.yml) |
| [Android](.github/workflows/android.yml) | 调试签名、模拟器 VPN、桌面小组件与快捷设置 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/android.yml) |
| [Windows](.github/workflows/windows-client.yml) | WinUI 控制台、托盘、路由与进程监督 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/windows-client.yml) |
| [Linux](.github/workflows/linux-client.yml) | X11 实窗、LXQt 托盘与隔离网络测试 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/linux-client.yml) |
| [HarmonyOS NEXT](.github/workflows/harmonyos.yml) | 离线测试、ArkTS 绑定及 ARM64 原生库 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/harmonyos.yml) |
| [WireGuard 互通](.github/workflows/wireguard-interop.yml) | 与独立 Linux 内核对端完成认证回显 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/wireguard-interop.yml) |

编译、测试和打包均在 GitHub Actions 上执行。截图不代表已发布可安装的正式版本。[路线图](docs/ROADMAP.md)区分已验证功能、协议和界面规划，以及最终发布条件。

[Apple 发行工作流](.github/workflows/apple-distribution.yml)与日常验证分开。手动运行默认同时启用 macOS 签名、公证和 iOS 归档、验证，不会默认上传 TestFlight。macOS 默认并行使用两种策略，其中一种可能注册运行器设备。推送 `v*` 标签还会触发 TestFlight 上传。请先核对[云签名要求与设备名额](apps/apple/DEVELOPER-ID.md)，不要把发行工作流当作普通构建检查。

ClashNext 代码采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可。第三方依赖和随包字体遵循各自的许可。
