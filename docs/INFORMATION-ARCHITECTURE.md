# Information architecture

The tables group tasks, not kernel internals. A client may place a task under a different page or omit it in a particular edition. **Capability** identifies the [runtime signal](CLIENT-CONTRACT.md#5-runtime-route-trace--profile-diff-contract-schema_version--3) for a live feature. Offline review does not require an active session and does not enable a live feature. The terminal column lists related commands, not guarantees of identical controls on every platform.

## One connect switch

Use the switch below the dial to connect or disconnect. The tray, menu bar or mobile system control acts on the same connection. **Takeover** determines how traffic reaches the kernel:

| Takeover | Platforms | Kernel | Capability |
| --- | --- | --- | --- |
| Enhanced | iOS, iPadOS, macOS, Android, HarmonyOS NEXT, Windows, Linux | System VPN, Wintun or the Linux per-user TUN worker | `takeover.tun` |
| System proxy | macOS Direct, Windows, Linux | mixed listener + OS proxy lease | `takeover.system_proxy` |
| Local port only | All desktops, Android debug | mixed listener | `takeover.local_port` |

A preference is not OS authorization. Check the active session, not just the request to start it. A local listener by itself does not capture system traffic.

On Apple, **本机覆写 → 预览并校验** separates the next launch parameters from the merged profile. Without explicit local overrides, the system assigns the local listener port and the VPN starts with MTU 1500 and sniffing enabled. An inherited port or MTU in **合成配置** is not the launch setting. Neither section reports a live session.

## Endfield v6: text and readings

### Typography and terminology

| Where | What appears |
| --- | --- |
| Home heading | **便携** over **终端**, or **工业** over **控制台**. [ClashNext Display](../tools/render-wordmarks.py) contains just these nine characters. The lower row is hollow in the font. Fill once at regular weight, without an extra stroke, shadow or negative tracking. Expose one heading to assistive technology. |
| Headings, descriptions, controls and names | 汉仪唐美人 55W (HYTangMeiRen) for Chinese and ordinary Latin text. Keep names such as `Office-3` in their original case. A privacy alias still takes precedence over a raw name. |
| Section labels and measurements | Saira for uppercase Latin labels, tabular numerals and units. Prefer width 125 for short labels and 112 for readings where supported. Use ordinary text for **未采样**, not a numeric font or placeholder zero. |
| Traffic and rates | In apps and their widgets, 1,000 B = 1 KB and 1,000,000 B = 1 MB. Show rates per second, e.g. **1.50 KB/s**. Keep exact byte counts for diagnostics. The terminal’s **KiB / MiB** and binary file limits use powers of 1,024. |
| Chinese controls | The route is **规则 / 全局 / 直连**. The takeover method is **增强模式** (system VPN on mobile), **系统代理** or **仅本地端口**. A tile showing **增强模式 · 规则** reports both, in that order. **增强** is a tools tab, not the VPN switch. |
| Technical text | **增强模式（TUN）** in desktop confirmation, **TUN** in interface details, **TUN MTU** for the setting. Keep **DNS**, **TCP**, **SOCKS5**, **VMess**, **VLESS**, **Trojan**, **WireGuard**, **RTT** and **EWMA** in their conventional case. |
| DNS and log settings | **DNS 解析模式** selects **Fake-IP** or **Redir-Host**. It does not enable traffic takeover. Log levels appear as **静默 / 错误 / 警告 / 信息 / 调试**. The editor writes `silent`, `error`, `warning`, `info` or `debug`; source and diffs retain the original spelling. |
| Terminal and source | English mode indicators use **RULE / GLOBAL / DIRECT**. Preserve `mode: rule`, `tun.mtu`, command arguments, JSON and the redirected output of `cn mode`. Use monospace for source and addresses. The user’s terminal controls the font. Android Quick Settings uses the system typeface; HarmonyOS API 12 service cards use HarmonyOS Sans. |

### Layout and accessibility

- **Mobile.** Below 380 logical units, use 76 per character, at 380 use 84, and at 414 use 92. Cap the two-character row at the space available beside the dial. Use 16-unit margins, an 8-unit gutter and a dial up to 172 wide. The two columns are independent: the diameter does not set the type size. Under the dial, keep one connection switch. The six shortcuts pair policies with requests, rules with DNS, and nodes with subscriptions. Their 20-unit icons use the same 24-unit paths as navigation.
- **Desktop.** Use 44-unit heading cells, separate upload and download readings and a 116-unit navigation rail. Measure the remaining content, not the screen. At 1100 or less, reduce spacing and icons from 32 to 24. At 940 or less, move both shortcut columns below the dial; at 580 or less, stack them. The list/detail breakpoint is independent: at 900 content units the panes can scroll separately. Keep headings above the scroll area and focus visible when opening a page from a shortcut.
- **Interaction.** Support system, light and dark appearances. Keep focus and selection distinguishable without color. Allow text to wrap or move to a new row before it covers a reading, the switch or a navigation item. Minimum touch targets: 44 pt on Apple, 48 dp on Android. Use short feedback on interaction, no looping decoration, and honor reduced motion. Check the light and dark desktop layouts at 1440, 1280, 1180, 1024 and 900; check mobile at 360, 390 and 430, with enlarged text and a change of orientation. A package check cannot verify these layouts.

### Color and data

On light / dark backgrounds (`#F6F5F0` / `#15161C`), use `#1E2027` / `#ECEDEF` for primary text and opaque `#5E5A60` / `#A9ADB8` for secondary text. Keep supporting readings and instructions at a contrast ratio of at least 4.5:1 against the actual surface. Yellow (`#E5DF19` / `#D6D119`) marks a selection, primary action or notice. Use dark lettering on it, a dark edge and a restrained hatch or contour, not a glow. Red is reserved for deletion. High-contrast and system-tinted surfaces use system colors.

| Role | Text and icon · light / dark | Data series · light / dark |
| --- | --- | --- |
| Policies · steel | `#2256AE` / `#90B5FF` | `#3E7BFA` / `#5A8CFF` |
| Requests and download · teal | `#006C71` / `#56D5D8` | `#1A9A9F` / `#2EC4C9` |
| Rules and upload · orange | `#954409` / `#FFAA65` | `#D9701A` / `#FF8A2A` |
| DNS · magenta | `#9E2058` / `#FF85B7` | `#D2367A` / `#E64A8C` |
| Nodes · mint | `#176843` / `#78DEAD` | `#2E9E68` / `#5BD69A` |
| Profiles and subscriptions · violet | `#633DA9` / `#BEA3FF` | `#8457F0` / `#9B6BFF` |
| Trace · sand | `#795818` / `#E0BE82` | `#A88540` / `#C9A86A` |
| Diagnostics and settings · slate | `#445668` / `#B0C0D0` | `#6E7A88` / `#7D8A99` |

Navigation colors identify destinations even with no profile. The series palette is separate: the six mobile underlines use steel, teal, sand, magenta, orange and violet in reading order. Traffic charts use steel for uploads and teal for downloads, regardless of the label color. Always include the time window, unit, total and a text legend. Today's bytes include closed connections; the current node's latest exit is not evidence of where a past request went.

In **今日**, a dashed outline indicates an hour with no measurement, a thin line an upcoming hour, and a thick baseline an observed zero. A restart must not turn gaps into zeroes. If the clock moves back, keep readings already recorded, including observed zeroes. A current-time label and the outline around the selected bar have different meanings. **近 7 天** shows only recorded dates: keep a single day at week scale and track the selected date when earlier history returns. Use cut-corner range buttons on desktop and the two-part switch on phones. In the terminal, `-` means no observation and `·` means zero bytes. Press `v` to inspect traffic, then `w` to switch between hours and recorded days.

**Design references.** The v4/v5 application layouts and final color overrides take precedence over examples. The [Chinese](https://endfield.hypergryph.com/) and [English](https://endfield.gryphline.com/en-us) sites informed bilingual hierarchy; [Warfarin](https://warfarin.wiki/cn/facilities) and [Playcraft](https://playcraft.space/gallery/arknights-endfield/) illustrate dense records and navigation. No game assets are included. For accessibility see [Apple](https://developer.apple.com/design/human-interface-guidelines/accessibility), [Android](https://developer.android.com/guide/topics/ui/accessibility/apps), [Windows contrast themes](https://learn.microsoft.com/en-us/windows/apps/design/accessibility/high-contrast-themes) and WCAG guidance on [contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html), [non-color cues](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html), [reflow](https://www.w3.org/WAI/WCAG22/Understanding/reflow.html) and [visible focus](https://www.w3.org/WAI/WCAG22/Understanding/focus-not-obscured-minimum.html).

## Ordinary, enhanced and test actions

Group ordinary connection, subscription, policy and traffic actions separately from enhanced DNS, sniffing and system takeover. Keep the existing route, DNS and takeover settings independent. Testing either DNS mode never writes a preference or starts the system VPN.

**测试与抓包** is available disconnected. The isolated test runs an A query for `dns-lab.test` in a disposable userspace TUN. Redir-Host checks a local Hosts answer (`203.0.113.7`); Fake-IP allocates and reverse-checks a fresh mapping (`198.18.0.1`). Show the measured local round trip, not network latency. Never label either value a test of the configured resolver, subscription or actual exit.

`cn dns test --mode redir-host` returns a report without capture. `cn dns test --mode fake-ip --capture test.pcap` explicitly saves that single exchange in a new file. In `cn cui --dns-test` or `cn tui --dns-test` (F11 while connected), Enter runs without recording; `c` asks to capture once, `s` reviews a new destination and `x` clears. Keep export separate from enabling capture. Exiting or dismissing during a test must not publish a late reply.

## Desktop: industrial console

| Group | Page | Data source | Main actions | Terminal | Capability |
| --- | --- | --- | --- | --- | --- |
| **Run** | Overview | `status`, `takeover`, `traffic`, `counts`, `groups` | Connect, switch Rule / Global / Direct, switch profile | `cn status`, `cn mode`, `cn tui` | always |
| | Requests | `connections`, optional request summaries | Filter, inspect an observed route, close a connection | `cn connections`, `cn requests`, `cn tui` | `requests` for summaries |
| | Traffic | `traffic.history`, `traffic.daily` | Inspect rates and daily bytes by policy, node and exit | `cn traffic`, `cn tui` | `traffic_history` for the rate history |
| **Routing** | Policies | `groups`, `nodes`, probe metrics | Select node, test group | `cn groups`, `cn cui` | always |
| | Rules | compiled rule list + hit counters | Search, test a host (`cn rules explain`) | `cn rules explain` | always |
| | DNS | resolver config, cache, fake-ip pool | Flush cache, test query | `cn dns query` | always |
| **Enhance** | Modules | local library with enabled flags and arguments | Review, add, enable, set arguments, roll back | `cn module inspect`, `cn module apply`, `cn module library` | offline library |
| | Rewrite | URL / header / body / map-local rules | Inspect, test offline; authorize the current local session, pause, resume, read hits | `cn rewrite inspect`, `cn rewrite test`, `cn rewrite status`, `cn rewrite set` | `rewrite` (F4) |
| | Scripts | local scripts, triggers, last run | Run local scripts in supported builds | `cn script` | build and host dependent |
| | MITM | local CA and separate session authorization | Create, verify and revoke a CA. Creating it does not install or trust it. | `cn mitm init`, `cn mitm status`, `cn mitm revoke` | `mitm` for an active session |
| **Profiles** | Profiles | local profile files | Import, preview, activate, edit source | `cn profile` | always |
| | Subscriptions | remote sources, last update, node count | Check health and update | `cn sub list`, `cn sub update` | host or local cache |
| | Nodes | all nodes + engine tier | Search by displayed name, region or protocol; sort by latency; test, view details | `cn nodes` | always |
| **Tools** | Trace | `cn trace` output | Trace a host and port (1–65535 on Apple) or inspect a live connection by ID | `cn trace` | always |
| | Speed test | probe results | Run | `cn latency` | always |
| | Diagnostics | `cn doctor` report | Run, export | `cn doctor` | always |
| **Settings** | — | appearance, takeover, startup, updates, about | | — | always |

## Mobile: portable terminal

The bottom bar has four or five items. Open Settings from the top right of Home or use the tools in Profiles. With enlarged text, distribute tabs across the width when they fit and allow scrolling when they do not.

| Tab | Contains | Capability |
| --- | --- | --- |
| **Home** | Connect, takeover mode, live traffic, current policy, mode switch | always |
| **Policies** | Groups and nodes; rules and DNS behind a segmented control | always |
| **Requests** | Current connections and separately authorized request summaries | always |
| **Enhance** | Modules, Rewrite, Scripts, MITM sections. The tab is hidden when none of them is available, and the bar drops to four items. | any of `modules`, `rewrite`, `scripts`, `mitm` |
| **Profiles** | Profiles, subscriptions, import and tools | always |

## Empty states and sample profile

- Without an imported profile, keep navigation and the import action visible. Show **未采样** for unmeasured traffic or latency, not a zero or a filled chart. [Linux](../apps/linux/README.md) starts a loopback listener with a built-in reject policy; the listener’s zero readings are measurements, not an authorized system proxy.
- **打开示例配置** opens the [built-in teaching profile](CLIENT-CONTRACT.md#31-teaching-sample-profile) separately. The nodes are fictional. Opening the example does not connect, enable a VPN or system proxy, or replace the active profile without confirmation.
- Read traffic, latency, requests and exit addresses from the running session, never from example data. Local overrides do not rewrite the source subscription.

## Platform surfaces (F7)

- **Desktop:** the macOS menu bar and Windows and Linux trays show the connection, current routing and traffic. A temporary switch must not change the saved preference. Browsing a group in the policy editor must not redirect a tray action.
- **Node search:** A two-letter region code matches a single unambiguous region stated in a name or a current verified exit. A declared region does not verify the exit. Windows searches the displayed alias rather than private profile names. A measured zero sorts before positive latency; a timeout must not reuse an older latency.
- **Policy summaries:** in Rule mode, show `节点选择` when available, otherwise the first group in profile order other than the synthetic `GLOBAL`. A user group named `global` is distinct. Global mode shows `GLOBAL`; Direct shows `DIRECT` without a group picker. The selected member is not proof of the route a request took. Inspect the recorded request for that.
- **Apple:** WidgetKit, Shortcuts and the iOS 18 Control Center toggle use an authorized system tunnel. A local listener is not a VPN. The widget accepts a timestamped sample only when it is less than 30 seconds old and the tunnel has not changed during the read. The next timeline entry drops the rates after five minutes; WidgetKit controls when the screen refreshes.
- **Android:** tapping **首页**, the notification or the widget status returns to the connection switch, even when Home was scrolled down. Tap the policy row or long-press the Quick Settings tile to review routing.
- **HarmonyOS NEXT:** the service card refreshes the last sample and opens routing controls. A sample older than seven seconds expires. Refreshing the card does not authorize a connection.
