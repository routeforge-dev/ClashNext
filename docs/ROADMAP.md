# 开发路线图 / Delivery roadmap

`1246aea` 是 #1–#75 的历史基线，不是当前发行候选。下表区分已实现的功能和仍需单独验证的条件。当前版本的实跑范围以[平台 CI 规则](PLATFORM-CI.md)和对应提交的检查结果为准。

## 一、当前能力边界

| 领域 | 已实现 | 仍须区分 |
|---|---|---|
| 配置、规则与契约 | [配置检查 v1、运行快照、跟踪与差异 v3](CLIENT-CONTRACT.md)。`RULE-SET`、`GEOIP`、`GEOSITE` 可用本地资源编译进 [CNRB](ARCHITECTURE.md#3-binary-format-cnrb-clashnext-rule-blob)。 | 离线预测不是实际连接记录。文件格式与 JSON 契约独立版本化。 |
| 节点与订阅 | 六端客户端和 CLI、CUI、TUI 提供[离线节点转换](CLIENT-CONTRACT.md#offline-node-lists)，支持逐文件识别、过滤、排序、精确去重和 Clash、sing-box 列表输出。 | 列表与完整配置分开处理。更多协议和输出、可重排处理链、订阅调度与分享权限仍须逐端对齐。 |
| 路由与组网 | `rust-native` 默认启用，支持规则、全局、直连。直装版可显式选择 Mihomo、Sing-box 或 Xray。见[协议覆盖](PROTOCOL-COVERAGE.md)与[回归矩阵](PROTOCOL-REGRESSION.md)。 | 回环监听不等于回环出站限制。兼容进程退出时，不得把受影响的路由改为直连；重新启动原生引擎不等于自动回退。 |
| DNS、诊断与同步 | 分流 DNS、Fake-IP、`cn doctor` 与[手动 WebDAV/S3 同步](SYNC.md)。 | 应用内查询不代表系统 DNS 接管。双目录冲突恢复不代表全部设备与用户存储联调完成。 |
| 终端与原生应用 | `cn`、`cn cui`、`cn tui` 和六端原生应用，界面按 [Endfield v6](INFORMATION-ARCHITECTURE.md#endfield-v6-text-and-readings) 实现。各端入口及限制见[功能矩阵](FEATURE-PARITY.md)。 | 模拟器、SDK、临时签名的 CI 检查均不代替已授权设备上的 VPN、桌面组件、安装、升级和卸载验收。 |

---

### 功能分组与工具入口

新增任务按依赖插入原计划，编号不表示执行顺序。第 50–56 项收口全端菜单；第 57–60、76 项完善测试与探测授权；第 61–63 项实现独立抓包；第 64–66 项分开验桌面、移动和终端。第 67–75、77 项交付转换和配置操作，第 78 项复核跨端等价性。以上先于设备、冻结、签名和发布门禁。

- **普通功能**：导入配置与订阅、连接或断开、选择节点与策略组、切换规则/全局/直连、查看流量与诊断。正常使用不要求授予抓包、脚本或证书权限。
- **增强功能**：DNS 解析方式（Fake-IP 或 Redir-Host）、分流、Hosts、IPv6、缓存和反查，以及嗅探、TUN/VPN 和故障断网。解析方式决定应用如何回答 DNS，路由模式决定流量去向，系统接管决定哪些流量进入内核。改变其中一项不自动授权另外两项。
- **生效状态**：区分本机保存值、从配置继承的值和运行中的解析模式。更改后以当前内核回读为准，不能从 Fake-IP 缓存或隔离自测推断。故障阻断只保护经过运行中内核的流量，不代替系统防火墙。故障后先确认恢复，保护仍待命。
- **测试**：独立入口，提供隔离自测和目标明确的连通性、延迟、路径、出口与规则检查。区分未测、超时、失败和实测零值。测试不自动抓包。自动组定期测速须单独授权，访问配置内的测试地址，每轮结束 300 秒后再测，可随时停止；换订阅、切网、故障或断开后不沿用授权。
- **抓包**：独立入口，当前 TUN 抓包与隔离样例分开，默认关闭。按次授权，逐项验证来源、过滤、时长、内存上限、停止、清除和私有导出。不从系统网卡旁路采集。请求摘要不等于抓包。
- **诊断**：收集现有状态、异常原因与脱敏报告，不代替主动测试或抓包。DNS 只管理解析设置与相关状态。菜单归属与返回路径见[信息架构](INFORMATION-ARCHITECTURE.md#primary-destinations)。

六端与 CLI、CUI、TUI 按上述操作分别验收；平台限制须说明实际可用的替代路径。宿主测试不代替真机 VPN 生命周期、权限和卡片入口验证。

## 二、S1–S6 阶段目标与验收条件

S1–S5 记录制定时的交付目标，原型、契约版本和工作流数量不作为当前状态说明。S6 需在同一候选提交上单独核对。

| 阶段 | 核心目标与交付物 | 退出验收条件 |
|---|---|---|
| **S1 契约 v1 与 CLI 正名收口** | 新增 `cn-client` 与共享四例回放样本；CLI 统一为任务导向命令树（移除 `why`/`compile-rules`/`update-rules`/`convert`/`delay` 及裸 `dns`/`proxy`）；FFI 切换无截断 JSON 契约；刷新架构与路线图文档。 | PR 8 项检查与合并后主线 4 项工作流通过；macOS Swift ABI 与 Linux/Windows `cn` 输出逐字段一致。 |
| **S2 自研 Plan A 内核真实日用闭环** | **S2.1** 引入 `NetworkScope::{Standard, LoopbackSandbox}` 解锁生产公网 `DIRECT` 并支持代理节点域名 Bootstrap DNS 解析；**S2.2** 支持 `Rule/Global/Direct` 动态切换并解除控制器与桥接/Tailscale 互斥；**S2.3** 支持 `RULE-SET`、`GEOIP`、`GEOSITE` 编译进确定性 `CNRB`；**S2.4** 统一 `--engine rust-native\|mihomo\|sing-box\|xray`（默认 `rust-native` 自研 Plan A 内核），补齐 `Sing-box` 兼容桥与原生 `Snell`。 | 真实订阅结构（域名节点、`GEOIP,LAN/CN`、`RULE-SET`、三模式热切、多引擎切换与异常回切）在跨平台 CI 完成转发、拒绝与进程回收验证，同时全部回环沙盒测试保持零公网访问。 |
| **S3 实时契约 v2 与终端三件套** | **S3.1** 扩展实时运行快照契约、`cn trace`（区分配置预计与运行时已观测）及本地真实测速（入口 RTT、端到端 HTTP(S)、EWMA 稳定性、出口 IP/ASN）；**S3.2** 交付 `cn cui` 速选器与 `cn tui` 全屏实时面板。 | Ubuntu 与 Windows 伪终端（PTY/ConPTY）通过按键交互、带宽峰值定位、节点切换出口验证、窄屏缩放与终端恢复测试。 |
| **S4 原型定型与 Apple / Android 主力客户端** | **S4.1** 基于“精密信号路由仪器”规范产出状态首页型与连接工作区型两套可操作原型；**S4.2** 清退 Apple 旧单主机 `/32` WireGuard 烟囱，全面接通 `UserspaceTunEngine`、macOS 主窗+状态栏微面板与 iOS/iPadOS 视图；**S4.3** 升级 Android Compose 完整契约界面与 `VpnService` 隧道桥接。 | 原型完成浅/深色可复现走查；Apple 免签三目标构建与 XCUITest、Android API 35 模拟器任务与权限边界检查全绿。 |
| **S5 Windows / Linux / HarmonyOS NEXT** | **S5.1** Windows WinUI 3 主窗与托盘；**S5.2** 通过 Rust 1.82 门禁的 Linux 原生桌面端与 `systemd` 服务；**S5.3** OpenHarmony NDK 原生库交叉编译、符号核验与 ArkUI 工程规范校验。 | Windows/Ubuntu CI 产出可启动桌面程序并通过冒烟测试；HarmonyOS 明确区分开源 NDK 已验项与需真机签名项。 |
| **S6 默认发行验收与回退演练** | 核对商店版无外部代理内核入口与桥接符号，直装版默认 `rust-native`；分别验证显式切换、异常恢复与回退限制。按平台核对第三方许可，区分独立内核 10 万规则 `<32 MB` 目标、宿主和系统扩展内存。 | 同一候选提交的全平台检查、版本边界、回退演练、设备及签名验收均有证据；未验项不得视为发行放行。 |
