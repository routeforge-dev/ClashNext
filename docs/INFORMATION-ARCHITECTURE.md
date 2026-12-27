# Information architecture

Pages are organized around user tasks, not kernel internals. A page appears only when the snapshot's `capabilities` contains its key (contract v3, roadmap F2). Unavailable pages are hidden. They never show placeholders or fabricated runtime data. **Capability** names that key. Terminal commands marked *new* do not exist yet; they ship in the same phase as the capability.

## One connect switch

Every client has a single **Connect / Disconnect** control: on the overview, in the tray or menu bar, and in the mobile header. **Settings → Takeover** chooses how traffic reaches the kernel:

| Takeover | Platforms | Kernel | Capability |
| --- | --- | --- | --- |
| Enhanced (TUN) | iOS, iPadOS, macOS (store & Direct), Android, HarmonyOS, Windows/Linux (later) | `cn-dataplane::tun` via the platform VPN host | `takeover.tun` |
| System proxy | macOS Direct, Windows, Linux | mixed listener + OS proxy lease | `takeover.system_proxy` |
| Local port only | All desktops, Android debug | mixed listener | `takeover.local_port` |

The previous separate "system tunnel" and "local proxy" buttons are removed. The overview shows the active takeover mode and its listen address as read-only information.

## Endfield v6: text and readings

- **便携终端** and **工业控制台** are single, two-line headings. The upper row is solid and the lower row is hollow. Both are filled once with ClashNext Display, not overprinted with a second stroke. Ordinary Chinese and English use HYTangMeiRen 55W. Saira distinguishes section labels and measurements from prose. Addresses, source and commands use monospace. The OS draws native menu items and system tiles; terminal clients use the user's terminal font.
- **规则 / 全局 / 直连** describe routing. **增强模式** describes how traffic reaches ClashNext, not how a route is chosen. The full mobile setting names the system VPN. **TUN** identifies a virtual interface, its addresses or technical options. A Quick Settings tile reading **增强模式 · 规则** reports both choices from the running session.
- Instrument and terminal mode labels use **RULE / GLOBAL / DIRECT**. Protocol names keep their customary spelling, such as **TCP**, **SOCKS5**, **VMess**, **VLESS**, **Trojan** and **WireGuard**. Source keys such as `tun.mtu`, mode values such as `rule`, user-supplied group and node names, JSON, and `cn mode` output sent to a pipe are not display labels.
- Unmeasured values say **未采样**, not zero. The icon and title colors still identify each section before a profile is imported. Measurements use their own legend, not selection colors.

## Desktop: industrial console

| Group | Page | Data source | Main actions | Terminal | Capability |
| --- | --- | --- | --- | --- | --- |
| **Run** | Overview | `status`, `takeover`, `traffic`, `counts`, `groups` | Connect, switch Rule / Global / Direct, switch profile | `cn status`, `cn mode`, `cn tui` | always |
| | Requests | v3 `requests` ring (HTTP: method, host, path, status, policy, timing). Until F3, `connections` + `events`. | Filter, inspect, copy as cURL, close connection | `cn connections`, `cn tui` | `requests` (F3); `connections` before |
| | Traffic | `traffic`, per-policy / per-node byte counters | Time range | `cn traffic` | `traffic.history` |
| **Routing** | Policies | `groups`, `nodes`, probe metrics | Select node, test group | `cn groups`, `cn cui` | always |
| | Rules | compiled rule list + hit counters | Search, test a host (`cn rules explain`) | `cn rules explain` | always |
| | DNS | resolver config, cache, fake-ip pool | Flush cache, test query | `cn dns query` | always |
| **Enhance** | Modules | module list with enabled flags and arguments | Add by URL, enable, set arguments | new `cn module` | `modules` (F1) |
| | Rewrite | URL / header / body / map-local rules | Inspect, test offline; authorize the current local session, pause, resume, read hits | `cn rewrite inspect`, `cn rewrite test`, `cn rewrite status`, `cn rewrite set` | `rewrite` (F4) |
| | Scripts | scripts, triggers, last run, logs | Run, enable, view log | new `cn script` | `scripts` (F5) |
| | MITM | CA state, host list | Generate / install CA, edit hosts | new `cn mitm` | `mitm` (F3) |
| **Profiles** | Profiles | local profile files | Import (URL / file / clipboard), activate, edit source | `cn profile` | always |
| | Subscriptions | remote sources, last update, node count | Update now, set interval | new `cn sub` | `subscriptions` (F1) |
| | Nodes | all nodes + engine tier | Test, view details | `cn nodes` | always |
| **Tools** | Trace | `cn trace` output | Run trace to host | `cn trace` | always |
| | Speed test | probe results | Run | `cn latency` | always |
| | Diagnostics | `cn doctor` report | Run, export | `cn doctor` | always |
| **Settings** | — | appearance, takeover, startup, updates, about | | — | always |

## Mobile: portable terminal

The bottom bar has five items. Tools and Settings are reached from Overview (top-right) and from Profiles.

| Tab | Contains | Capability |
| --- | --- | --- |
| **Home** | Connect, takeover mode, live traffic, current policy, mode switch | always |
| **Policies** | Groups and nodes; rules and DNS behind a segmented control | always |
| **Requests** | Request log (falls back to connections before F3) | always |
| **Enhance** | Modules, Rewrite, Scripts, MITM sections. The tab is hidden when none of them is available, and the bar drops to four items. | any of `modules`, `rewrite`, `scripts`, `mitm` |
| **Profiles** | Profiles, subscriptions, nodes, import (QR included) | always |

## Empty states and sample profile

- With no profile loaded, the app shows the empty state "Import a profile or subscription to start." with import actions, and offers **Open sample profile**.
- The **sample profile** teaches how the app maps to configuration. It uses fictional nodes on reserved names and addresses (`*.example`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), holds no credentials, and is labelled "Sample" everywhere it appears. Every section carries a comment naming the page or setting it drives (policy groups → Policies, rules → Rules, `dns` → DNS, takeover → Settings). Changing a setting in the app updates the matching line, so users can see the link both ways.
- Opening the sample never connects, never enables a VPN or system proxy, and never overwrites an existing profile. Connecting with it shows that its nodes are unreachable instead of fabricating latency or traffic.
- Live data (latency, traffic, requests, exit IP) always comes from the runtime and is never pre-filled from the sample.
- Test fixtures stay under test directories and are never bundled.

## Platform surfaces (F7)

- **Desktop:** the tray or menu bar panel shows Connect, takeover mode, current policy, and traffic.
- **iOS / Android / HarmonyOS:** widgets, a Control Center control or quick-settings tile, and Shortcuts / App Intents ("Connect", "Switch policy").
