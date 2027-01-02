# ClashNext

English · [简体中文](README.zh-CN.md) · [Roadmap](docs/ROADMAP.md) · [Target architecture](docs/ARCHITECTURE.md)

[![Rust CI on main](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml/badge.svg?branch=main)](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml)
[![Apple CI on main](https://github.com/routeforge-dev/ClashNext/actions/workflows/apple.yml/badge.svg?branch=main)](https://github.com/routeforge-dev/ClashNext/actions/workflows/apple.yml)

ClashNext shares a Rust routing core across native macOS, Windows, Linux, iOS, Android and HarmonyOS NEXT clients. Today you can inspect and convert static Clash/Surge/Sing-box profiles, compile and memory-map `CNRB` binary rule indexes, explain routes, run a split DNS resolver (including `tls://` DNS-over-TLS), synchronize zero-knowledge `CNS1` encrypted vaults, and relay matched TCP/UDP sessions over a loopback Mixed (`SOCKS5` + `SOCKS5 UDP ASSOCIATE` + `HTTP CONNECT` + plain HTTP) listener through `SOCKS5` (TCP/UDP), `HTTP(S) CONNECT`, `Trojan` (TCP/UDP over TLS or WSS), `Shadowsocks AEAD` (TCP/UDP, `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`), and `VLESS` (TCP/TLS/WS/HTTPUpgrade) outbounds with `dialer-proxy` (`detour`) multi-hop chaining, `Select` / `Fallback` / `UrlTest` policy groups, Fake-IP domain recovery, live telemetry, atomic hot-reload, and a loopback Clash-compatible HTTP REST controller. The Apple hosts run a loopback Mixed listener and embed a packet tunnel that feeds IPv4 and IPv6 traffic to `UserspaceTunEngine`. **Forwarding through the signed system VPN has not been verified on a Mac or iPhone.** Importing a node for an unimplemented protocol or transport is not evidence that it can carry traffic.

## Endfield v6 · Native clients

These are running applications on GitHub Actions desktops, simulators and an Android emulator. Traffic comes from local test connections. **未采样** means no measurement; **出口未确认** means the exit region is unknown. Select an image for the full PNG.

### Desktop

<table>
  <tr>
    <td width="50%" align="center"><b>macOS · Overview</b><br><a href="docs/screenshots/native-macos.png"><img src="docs/screenshots/native-macos.png" alt="macOS overview with connection controls and live rates" width="100%"></a></td>
    <td width="50%" align="center"><b>Windows · Overview</b><br><a href="docs/screenshots/native-windows.png"><img src="docs/screenshots/native-windows.png" alt="WinUI dashboard in dark mode with the exit dial and routing controls" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>Linux · Overview</b><br><a href="docs/screenshots/native-linux.png"><img src="docs/screenshots/native-linux.png" alt="Linux overview after eight loopback transfers, with no verified exit region" width="100%"></a></td>
    <td align="center"><b>Linux · Rule hits</b><br><a href="docs/screenshots/native-linux-rules.png"><img src="docs/screenshots/native-linux-rules.png" alt="Rule hits by policy in the native Linux client" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>macOS · Traffic</b><br><a href="docs/screenshots/native-macos-traffic.png"><img src="docs/screenshots/native-macos-traffic.png" alt="Measured uploads and downloads over the current day on macOS" width="100%"></a></td>
    <td align="center"><b>Linux · Selected hour</b><br><a href="docs/screenshots/native-linux-traffic.png"><img src="docs/screenshots/native-linux-traffic.png" alt="Linux traffic chart with a selected hour, its total and both transfer directions" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>macOS · Last 7 days</b><br><a href="docs/screenshots/native-macos-week.png"><img src="docs/screenshots/native-macos-week.png" alt="Dark macOS week view showing a recorded day with 0 B in both directions" width="100%"></a></td>
    <td align="center"><b>Linux · Last 7 days</b><br><a href="docs/screenshots/native-linux-week.png"><img src="docs/screenshots/native-linux-week.png" alt="Dark Linux week view with keyboard selection and both measured directions for the recorded day" width="100%"></a></td>
  </tr>
</table>

### Phones and tablets

<table>
  <tr>
    <td width="27%" align="center"><b>iPhone</b><br><a href="docs/screenshots/native-ios.png"><img src="docs/screenshots/native-ios.png" alt="iPhone showing traffic by policy and the selected route" width="100%"></a></td>
    <td width="33%" align="center"><b>Android</b><br><a href="docs/screenshots/native-android.png"><img src="docs/screenshots/native-android.png" alt="Android VPN session with live counters and the current policy" width="100%"></a></td>
    <td width="40%" align="center"><b>iPad</b><br><a href="docs/screenshots/native-ipad.png"><img src="docs/screenshots/native-ipad.png" alt="iPad overview showing policy traffic, shortcuts and routing mode" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>iPhone · Region search</b><br><a href="docs/screenshots/native-ios-nodes.png"><img src="docs/screenshots/native-ios-nodes.png" alt="One of five nodes matches HK. The grid and list controls wrap below the summary." width="100%"></a></td>
    <td align="center"><b>Android · Protocol search</b><br><a href="docs/screenshots/native-android-nodes.png"><img src="docs/screenshots/native-android-nodes.png" alt="Dark mode: the HTTP search matches one node with no verified exit or latency sample" width="100%"></a></td>
    <td align="center"><b>iPad · Region search</b><br><a href="docs/screenshots/native-ipad-nodes.png"><img src="docs/screenshots/native-ipad-nodes.png" alt="The Hong Kong SOCKS5 node matches HK, with the layout controls at the right edge of the reading column" width="100%"></a></td>
  </tr>
</table>

The [iPhone and iPad](https://github.com/routeforge-dev/ClashNext/actions/runs/52605056442/job/162780525198) search matches the sample node’s declared region. [Android](https://github.com/routeforge-dev/ClashNext/actions/runs/52605056496/job/162780525032) matches its test node by protocol. Neither result verifies the exit location.

### Terminal

<table>
  <tr>
    <td width="50%" align="center"><b>CLI · <code>cn status</code></b><br><a href="docs/screenshots/cli-status.png"><img src="docs/screenshots/cli-status.png" alt="Listener scope, routing mode and measured traffic" width="100%"></a></td>
    <td width="50%" align="center"><b>CUI · <code>cn cui</code></b><br><a href="docs/screenshots/cui-nodes.png"><img src="docs/screenshots/cui-nodes.png" alt="Policy group selector with the active member and latency readings" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>TUI · <code>cn tui</code></b><br><a href="docs/screenshots/tui-home.png"><img src="docs/screenshots/tui-home.png" alt="Live connections, daily bytes by policy and exit verification" width="100%"></a></td>
    <td align="center"><b>TUI · Route inspector</b><br><a href="docs/screenshots/tui-route.png"><img src="docs/screenshots/tui-route.png" alt="The connection list and inspector show the same route from policy to node" width="100%"></a></td>
  </tr>
  <tr>
    <td align="center"><b>TUI · Hourly traffic (<kbd>v</kbd>)</b><br><a href="docs/screenshots/tui-hours.png"><img src="docs/screenshots/tui-hours.png" alt="Hourly bytes with separate marks for zero traffic and unobserved hours" width="100%"></a></td>
    <td align="center"><b>TUI · Last 7 days (<kbd>w</kbd>)</b><br><a href="docs/screenshots/tui-week.png"><img src="docs/screenshots/tui-week.png" alt="The seven-day view totals only the days with recorded traffic" width="100%"></a></td>
  </tr>
</table>

<details>
<summary>Menu bar, trays, Control Center, Home Screen, Quick Settings and VPN notification</summary>

| macOS · Menu bar | Windows · Tray | Linux · LXQt |
|:---:|:---:|:---:|
| [![Menu bar with live routing mode](docs/screenshots/macos-menu.png)](docs/screenshots/macos-menu.png) | [![WinUI quick controls with rates and connection switch](docs/screenshots/windows-tray.png)](docs/screenshots/windows-tray.png) | [![Linux tray with takeover and routing controls](docs/screenshots/linux-tray.png)](docs/screenshots/linux-tray.png) |

| iPhone · Home Screen widget | iPhone · After tapping the widget |
|:---:|:---:|
| [![Without VPN authorization the widget offers only Open App](docs/screenshots/ios-widget.png)](docs/screenshots/ios-widget.png) | [![A cold launch from the widget leaves the app disconnected with no traffic samples](docs/screenshots/ios-widget-home.png)](docs/screenshots/ios-widget-home.png) |

| iPhone · Control Center | iPhone · Back in the app |
|:---:|:---:|
| [![Control Center shows that VPN authorization is missing and directs you to the app](docs/screenshots/ios-control.png)](docs/screenshots/ios-control.png) | [![The app remains disconnected after the unauthorized start request](docs/screenshots/ios-control-home.png)](docs/screenshots/ios-control-home.png) |

On the [iOS 26.2 simulator](https://github.com/routeforge-dev/ClashNext/actions/runs/52252689658/job/161595955256), tapping the Home Screen widget without VPN authorization opens the app. The Control Center toggle refuses to start the VPN. Open ClashNext to authorize it first.

| Android · Home widget | Android · Quick Settings |
|:---:|:---:|
| [![Launcher3 widget showing enhanced mode and direct routing](docs/screenshots/android-widget.png)](docs/screenshots/android-widget.png) | [![Quick Settings tile showing enhanced mode and rule-based routing](docs/screenshots/android-tile.png)](docs/screenshots/android-tile.png) |

**Android · Expanded VPN notification**

[![The system VPN is connected in rule mode. The notification offers Routing mode and Disconnect.](docs/screenshots/android-notification.png)](docs/screenshots/android-notification.png)

The three Android screens were captured at different steps. The widget shows **Direct** before the switch to **Rule**. The notification and tile show the new mode. Cancelling a disconnect keeps the VPN running.

</details>

<details>
<summary>macOS · Script settings</summary>

[![macOS local script settings in an experimental build](docs/screenshots/native-macos-script-settings.png)](docs/screenshots/native-macos-script-settings.png)

Local scripts run only while the settings page is active in this experimental build. This does not verify release availability or notification delivery on a physical device.

</details>

[Typography and controls](docs/INFORMATION-ARCHITECTURE.md#endfield-v6-text-and-readings) · Capture runs: [iPhone and iPad](https://github.com/routeforge-dev/ClashNext/actions/runs/52243980104/job/161567114724) · [Android](https://github.com/routeforge-dev/ClashNext/actions/runs/52232564631/job/161523565295) · [Windows](https://github.com/routeforge-dev/ClashNext/actions/runs/52258746788/job/161607152971) · [Linux](https://github.com/routeforge-dev/ClashNext/actions/runs/52250786492/job/161581338517) · [macOS](https://github.com/routeforge-dev/ClashNext/actions/runs/52250785372/job/161581337045) · [VTE](https://github.com/routeforge-dev/ClashNext/actions/runs/52221901038). Node search captures: [iPhone and iPad](https://github.com/routeforge-dev/ClashNext/actions/runs/52605056442/job/162780525198) · [Android](https://github.com/routeforge-dev/ClashNext/actions/runs/52605056496/job/162780525032). HarmonyOS NEXT has an [unsigned debug build](https://github.com/routeforge-dev/ClashNext/actions/runs/52249858727/job/161578365733), but no verified device screenshot yet.

## Find a task

**Connection and observation** covers overview, requests and traffic. **Routing** owns policies, rules and nodes. **Configuration and sources** owns profiles, subscriptions, conversion, backup and sync. **Network enhancements** separates system takeover from DNS, sniffing and extensions. Application preferences cover appearance, launch and notifications.

**Test**, **Capture** and **Diagnostics** are peers in Tools, not DNS settings. Tests never start a recording. Diagnostics inspects and exports redacted runtime information.

```bash
cn test dns --mode redir-host
cn test dns --mode fake-ip
cn capture sample --mode fake-ip --output example.pcap
```

The two tests use a disposable engine with no external network I/O or saved packets. The third command explicitly saves an isolated example to a new file. For a separately authorized local tunnel, see `cn capture live --help`. In CUI/TUI use F11 for tests, F1 for capture and Ctrl+D for diagnostics. See [navigation and action boundaries](docs/INFORMATION-ARCHITECTURE.md#primary-destinations).

## Convert local node lists

Choose **节点转换** under subscriptions or profiles, or open `cn cui --convert` or `cn tui --convert` (F9 while connected). Choose **逐文件自动识别** to combine URI lists (plain or Base64), Surge proxy lines, Clash `proxies` and sing-box `outbounds` in file order. These are node lists, not full profiles. This offline example does not fetch subscriptions, connect or apply the result.

The CLI also accepts QX and Loon lines. The first command checks all 14 targets for loss without writing files; the second previews one export.

```bash
cn sub convert --from auto --input nodes.txt --input proxies.yaml --target-report
cn sub convert --from auto --input nodes.txt --input proxies.yaml --to singbox --preview
```

Preview returns counts and a private `revision`. Replace `--preview` with `--expect-revision REV --output new-nodes.json`, using that revision, to reject changed files or options. `--output` alone converts the current inputs without checking a previous review. Choose a new file in a private directory: the result may contain plaintext credentials. See [formats, filters and limits](docs/FEATURE-PARITY.md).

## Try the CLI

With a built `cn` binary, run these commands against a local profile:

```bash
cn profile inspect --profile profile.yaml
cn rules explain example.org --profile profile.yaml
cn rules compile --profile profile.yaml --output rules.cnrb
cn rules explain example.org --cnrb rules.cnrb
cn profile convert --profile profile.yaml --from clash --to singbox --preview
```

`profile inspect` prints the profile ID, origin, and rule, group, and node counts. `rules explain --profile` adds a `decision` to the same JSON object. Both commands accept `--format clash`, `surge`, or `singbox` and emit contract errors as JSON on stdout with a nonzero exit status. Explanation is offline. Use `--ip` when an IP rule needs a resolved address. With `--cnrb`, the result contains just the decision from the SHA-256-verified rule table. `profile convert` writes Clash YAML or Sing-box JSON.

```bash
cn dns serve --profile profile.yaml
```

For `dns serve`, supply a supported `dns` section with one numeric `nameserver` and one `direct-nameserver`. For example, with a resolver you control at `127.0.0.1:5353`:

```yaml
dns:
  enable: true
  listen: '127.0.0.1:1053'
  enhanced-mode: redir-host
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
```

In another terminal, `cn dns query example.org --resolver 127.0.0.1:1053` looks up an address through that listener. The query uses the specified numeric resolver for A, then AAAA if needed, with a two-second timeout per lookup.

The listener is loopback-only and does not change system DNS. Truncated UDP replies retry over TCP at the same upstream; `tls://ip[:port][#sni]` upstreams verify server certificates and never downgrade to plaintext.

```bash
cn proxy serve --profile profile.yaml --cnrb rules.cnrb --listen 127.0.0.1:1080 --enable-dns --http-controller 127.0.0.1:9090
cn latency --profile profile.yaml --proxy MyNode --url https://example.org/
```

For [manual WebDAV or S3 sync](docs/SYNC.md), choose a Clash YAML file without inline credentials. For WebDAV, inject `CN_SYNC_PASSWORD` and `CN_WEBDAV_PASSWORD` from a password manager. Use a separate vault password. Push on the first device, then pull to a new file on the second:

```bash
cn sync webdav push --profile work.yaml --username alice --target https://dav.example.org/backups/work.cns
cn sync webdav pull --profile laptop.yaml --username alice --target https://dav.example.org/backups/work.cns
```

`proxy serve` binds a loopback Mixed listener (auto-detecting `SOCKS5` TCP/UDP, `HTTP CONNECT`, and plain HTTP proxy requests on the same port) and routes sessions using `profile.rules` or a memory-mapped `--cnrb` blob. Supported targets are `socks5` (TCP/UDP), `http` (plain or TLS), `trojan` (TCP/UDP over TLS or `ws`), `ss` (TCP/UDP `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`), `vless` (TCP, TLS, `ws`, or `httpupgrade`), multi-hop `dialer-proxy` (`detour`) chains, `select` / `fallback` / `url-test` policy groups, `DIRECT`, and `REJECT`. The loopback listener does not restrict `DIRECT` destinations to loopback. For isolated tests, `--sandbox-loopback` limits `DIRECT` and disables system DNS fallback during bootstrap. Explicit proxy upstreams are separate. `--http-controller` serves loopback Clash-compatible REST endpoints (`/version`, `/proxies`, `/rules`, `/traffic`, `/configs`, `/memory-warning`) protected by constant-time Bearer `secret` verification.

`sync webdav` and `sync s3` encrypt the selected file locally and require conditional writes. Check `status` before retrying an interrupted upload.

## Diagnose a profile and update its rules

Run `cn doctor --profile profile.yaml --cnrb rules.cnrb` to parse the profile and verify the compiled rules. Pass `--control 127.0.0.1:9091` to read Fake-IP usage and active engine backend from a proxy started with the same `--control` address. `--dns-name` queries the selected resolver. `--probe-url` measures a complete HTTP(S) probe through the selected `--node`. Direct-edition builds default to `--engine rust-native` and accept a trusted external engine executable with `--engine <mihomo|sing-box|xray> --engine-bin /path/to/engine` on both `cn proxy serve` and `cn doctor`.

Install a publisher's signed CNRB with `cn rules update --manifest manifest.json --public-key "$PUBLIC_KEY_HEX" --state-dir rules-state`. Obtain the 32-byte Ed25519 public key separately from the publisher. For HTTPS, replace `--manifest` with `--manifest-url`. Use an app-private `rules-state` directory writable only by trusted processes. The updater verifies the signature and observes the installed slot for ten seconds before committing it.

After the first successful install, run `cn proxy serve --profile profile.yaml --rule-state-dir rules-state`. Use the same directory for subsequent `rules update` calls. The proxy polls once per second and applies a committed table to new connections after checking its CNRB digest and every target against the profile’s compiled outbounds. Established TCP streams keep their routes. A failed update leaves the last healthy table in memory. The proxy reports load errors on stderr. After an interrupted activation, the journal identifies the previous committed slot and the next updater repairs the selector. Startup requires a readable, compatible committed slot and an available updater lock.

Both controllers support diagnostics and group selection with live rules. Profile reload requests are rejected to preserve the signed rule source. Live rules are exclusive with `--cnrb` and direct-edition bridge or tail-control helpers. Reserve `--cnrb` for immutable standalone files. Updater slots are reused.

With standalone `--cnrb`, a JSON `reload` or HTTP `PUT /configs` keeps the original mapping and checks its targets against the new profile. A missing target leaves the previous policy active. Restart to change the rule file; never overwrite a mapped file in place.


## Repository and verification

The [workspace](Cargo.toml) contains `cn-ir` (Clash/Surge/Sing-box import, bidirectional conversion, and overrides), `cn-rules` (ordered matching and memory-mapped `CNRB` rule index), `cn-dns` (Fake-IP with memory-pressure eviction, split UDP/TCP/DoT/DoH DNS), `cn-mesh` (WireGuard, AmneziaWG 1.5, WARP, and Tailscale), `cn-dataplane` (Mixed SOCKS5+HTTP+UDP listener, `UserspaceTunEngine` L3 TCP/UDP stack, `dialer-proxy` chaining, policy groups, telemetry, atomic reload, loopback HTTP REST controller, native multi-generation outbound connectors, and `direct_edition` compatibility bridges), `cn-updater` (Ed25519-verified dual-slot `CNRB` rule updates with automatic rollback), `cn-client` (shared [client contracts](docs/CLIENT-CONTRACT.md): offline inspection v1, runtime v3), `cn-ffi` (cross-platform JSON/runtime/TUN C ABI), `cn-sync` (`CNS1` zero-knowledge vault encryption, atomic CAS store, and HTTPS sync), and [`bins/cn`](bins/cn). Native clients: [Apple](apps/apple), [Windows](apps/windows), [Linux](apps/linux), [Android](apps/android) and [HarmonyOS NEXT](apps/harmonyos).

| Workflow | What it verifies | Run history |
|---|---|---|
| [Rust](.github/workflows/cn-ir.yml) | Workspace tests and Rust 1.82 compatibility | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml) |
| [Apple](.github/workflows/apple.yml) | Swift ABI, Apple builds, embedded extensions and host startup | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/apple.yml) |
| [Apple distribution](.github/workflows/apple-distribution.yml) | Universal Developer ID DMG with notarization, iOS Store Edition archive with TestFlight validation or upload | Manual dispatch or release tag |
| [Desktop CLI](.github/workflows/desktop-cli.yml) | Real `cn` commands on Windows and Linux | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/desktop-cli.yml) |
| [Android](.github/workflows/android.yml) | Debug signing, emulator VPN, launcher widget and Quick Settings | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/android.yml) |
| [Windows](.github/workflows/windows-client.yml) | WinUI console, tray, routing and supervisor | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/windows-client.yml) |
| [Linux](.github/workflows/linux-client.yml) | X11 window, LXQt tray and isolated network tests | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/linux-client.yml) |
| [HarmonyOS NEXT](.github/workflows/harmonyos.yml) | Offline tests, ArkTS bindings and ARM64 native library | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/harmonyos.yml) |
| [WireGuard interop](.github/workflows/wireguard-interop.yml) | Authenticated echo against an independent Linux kernel peer | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/wireguard-interop.yml) |

Builds, tests and packaging run on GitHub Actions. Screenshots are not installable releases. The [roadmap](docs/ROADMAP.md) separates tested behavior from planned protocols, UI and release gates.

**Apple distribution is separate from ordinary CI.** Manual dispatch defaults to macOS signing and notarization **and** iOS archive validation, without TestFlight upload. One of the two default macOS strategies can register a runner as a development device. A `v*` tag push also requests a TestFlight upload. Review the [cloud signing requirements and device limits](apps/apple/DEVELOPER-ID.md) before dispatching. Signed device forwarding requires separate acceptance on each platform.

ClashNext code is dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). Third-party dependencies and bundled fonts retain their own licenses.
