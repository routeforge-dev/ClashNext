# Feature parity with Surge and Egern

This document compares ClashNext `main@44bfcdc` with Surge for iOS and Mac and with Egern. Each ClashNext status comes from the code paths cited in its row. Surge and Egern are listed only as the features they offer. Their implementation details are not covered here.

**Status:** **Have** = implemented and exercised in CI. **Partial** = parsed or implemented on a subset. **Missing** = not implemented. **Won't** = intentionally out of scope.

**Edition boundary:** `store` means the App Store / HarmonyOS store build (`store_edition`, no external processes). `direct` means macOS Direct, Windows, Linux, and Android debug. A row marked *direct only* would need a bridge or system privilege that the store build cannot use.

**Phase** links to the F1–F7 roadmap in `.pi/plan/clashnext-功能对标与路线纠偏-*.md`.

## 1. Connection and takeover

| Feature | Surge / Egern | ClashNext | Evidence | Phase |
| --- | --- | --- | --- | --- |
| One connect switch, takeover mode as a setting | Yes / Yes | **Missing.** Apple shows both a local-proxy toggle and a system-tunnel toggle. Windows and Linux offer local proxy only. Android and HarmonyOS offer the tunnel only. | `WorkbenchViews.swift:415`, `CompactInstrumentViews.swift:153-163`, `MainWindow.xaml:85`, `MainActivity.kt:353`, `Index.ets:341` | F2 |
| Enhanced mode / TUN | Yes / Yes | **Have.** Userspace L3 TUN, hosted on Apple NE / SystemExtension, Android VpnService, and HarmonyOS vpn ability. | `cn-dataplane/src/tun.rs`, `cn-ffi/src/tun_ffi.rs` | F2 (expose) |
| System proxy | Yes / Yes | **Yes (desktop).** Leased takeover: settings are journaled before writing, restored on disconnect/quit only if still ours, and a crash journal is restored on next start. Windows WinINet; macOS Direct Edition via SystemConfiguration (primary service HTTP/HTTPS/SOCKS); Linux GNOME (gsettings) and KDE Plasma (kwriteconfig5/6). Not offered on store builds or other Linux desktops. | `apps/windows/Core/ProxyLease.cs`, `apps/apple/Sources/SystemProxyLease.swift`, `apps/linux/src/system_proxy.rs` | F2.2c |
| Local mixed port (SOCKS5 + HTTP) | Yes / Yes | **Have**, including SOCKS5 UDP. | `cn-dataplane/src/lib.rs:93,309` | — |
| Rule / Global / Direct modes | Yes / Yes | **Have.** | S2.2 #79 | — |
| On-demand connect, exclude simple hostnames, cellular fallback | Yes / Partial | **Partial.** Surge `exclude-simple-hostnames` is imported, exported, and applied by the ClashNext DNS listener: single-label names get real answers, not Fake-IPs. ClashNext has no system-proxy bypass list to apply it to. On-demand connect and cellular fallback are still missing. | `cn-ir/src/surge.rs`, `cn-dns/src/configured.rs` | F6 |

## 2. Rules

| Rule | Surge / Egern | ClashNext | Evidence | Phase |
| --- | --- | --- | --- | --- |
| DOMAIN / -SUFFIX / -KEYWORD | Yes / Yes | **Have** | `cn-rules/src/cnrb.rs:99-101` | — |
| DOMAIN-REGEX | No / Yes | **Have** | `cnrb.rs:102` | — |
| DOMAIN-WILDCARD | Yes / Yes | **Missing** | `cn-ir/src/model.rs:793-811` | F1 |
| DOMAIN-SET | Yes / Yes | **Have.** Domain text providers and local lists. | `catalog.rs`, `surge.rs` | F1.1/F1.2 |
| RULE-SET (text) | Yes / Yes | **Have.** Includes Surge classical lists. Remote URLs are imported offline; binary `.mrs` / `.srs` remain unsupported. | `surge.rs`, `clash.rs` | F1.2 |
| GEOIP / GEOSITE | Yes / Yes | **Have** (local catalog) | `cnrb.rs:314-357` | — |
| IP-CIDR / IP-CIDR6 | Yes / Yes | **Have** | `cnrb.rs:106-107` | — |
| IP-ASN | Yes / Yes | **Partial.** Parsed but not compiled. | `cnrb.rs:420` | F1 |
| SRC-IP, IN-PORT | Yes / Partial | **Missing** | — | F1 |
| DST-PORT / SRC-PORT | Yes / Yes | **Have.** The Surge importer does not accept them. | `cnrb.rs:108-109` | F1 (Surge) |
| PROCESS-NAME / PATH | Mac / Mac | **Have** (desktop) | `cnrb.rs:103-104` | — |
| PROTOCOL (HTTP/HTTPS/TCP/UDP/QUIC) | Yes / Yes | **Partial.** Clash and Surge import/export; TCP flows are classified as HTTP (HTTP/1.x head), HTTPS (TLS ClientHello) or TCP, and UDP flows as UDP. QUIC parses and compiles but no flow is classified as QUIC yet. | `cn-rules/src/cnrb.rs` (CNRB v3 codes 23–25), `cn-dataplane/src/http_head.rs` | F3.1 |
| URL-REGEX, USER-AGENT | Yes / Yes | **Have (HTTP/1.x).** Matched against the first request head on Mixed/SOCKS5/HTTP CONNECT, absolute-form HTTP proxy requests and TUN TCP. USER-AGENT is a case-insensitive `*`/`?` glob. HTTPS exposes only SNI, so URL-REGEX sees `https://<sni>/` and USER-AGENT never matches without MITM. | `cn-dataplane/src/http_head.rs`, `cn-rules/src/cnrb.rs` | F3.1 |
| SUBNET / SSID (network aware) | Yes / Yes | **Have.** Surge `SUBNET,SSID:…`, `BSSID:…`, `ROUTER:…` and `TYPE:WIFI\|WIRED\|CELLULAR` are supported, including inside `AND`/`OR`/`NOT`. The host reports the network through `cn_runtime_set_network_context`, `PUT /v2/network-context`, or `--network-context` / `CN_NETWORK_CONTEXT`. Until it does, the network is unknown and `SUBNET` rules never match. | `cn-ir/src/network.rs`, `cn-rules/src/cnrb.rs` (CNRB v3 code 26) | F6 |
| AND / OR / NOT | Yes / Yes | **Missing.** The Surge importer rejects `AND`. | `surge.rs:449` | F1 |
| SCRIPT rule | Yes / Yes | **Partial (loopback CLI).** Explicit `--http-rule-script FILE` in the loopback sandbox can only reject before an HTTP upstream dial. No imported SCRIPT rule, native scheduling, or out-of-process engine support. | `bins/cn/src/script.rs` | F5 |
| MATCH / FINAL | Yes / Yes | **Have** | `surge.rs:240` | — |

## 3. Policies and subscriptions

| Feature | Surge / Egern | ClashNext | Evidence | Phase |
| --- | --- | --- | --- | --- |
| select / url-test / fallback / load-balance | Yes / Yes | **Have.** Smart EWMA is also available. Surge supports the first three of these four group types. | `model.rs`, `surge.rs` | F1 (Surge) |
| Relay group | Yes / Yes | **Partial.** Relay chains compile to `dialer-proxy` hops. They require at least two members and plain downstream nodes. | `cn-ir/src/providers.rs` | F1.3 |
| Subnet / SSID group | Yes / Partial | **Have.** Surge `ssid` groups (`default`, `cellular` and quoted SSIDs) and `subnet` groups import as select groups with `x-clashnext-network`. They round-trip through `cn convert --to clash` and select by the host-reported network; while the network is unknown, they use `default`. They cannot be selected manually and cannot be exported to sing-box. | `cn-ir/src/network.rs`, `cn-dataplane/src/outbound.rs` | F6 |
| Group filter, regex selection, include-all | Yes / Yes | **Have.** Clash name and type exclusions, include-all variants and `use`; Surge `policy-regex-filter`, `include-all-proxies` and `include-other-group`. Membership resolves at compile time. | `cn-ir/src/providers.rs`, `clash.rs`, `surge.rs` | F1.3 |
| Remote node subscription with auto-update | Yes / Yes | **Have (CLI).** `cn sub update` populates the cache, `cn sub list` reports age and usage, and `cn proxy serve --refresh-providers` refreshes due providers. Compilation stays offline. | `bins/cn/src/sub.rs`, `cn-client/src/providers.rs` | F1.3 |
| proxy-providers | N/A / Yes | **Partial.** HTTP and file providers support Clash YAML, Surge node lists and plain or base64 URI lists. Health-check settings are metadata only. | `cn-ir/src/model.rs`, `cn-ir/src/providers.rs` | F1.3 |
| Probes: handshake RTT, end-to-end RTT, passive EWMA, exit IP / ASN | Partial / Partial | **Have** | S2.4 #81 | — |
| Network path to node entrance (hop-by-hop, per-hop ASN, line class) | Partial / Partial | **Partial (desktop).** `cn path NODE [--asn T.cnas] [--json]` and the `--control` `path` op probe the visible route (Linux UDP error queue / macOS ICMP datagram, TCP-TTL fallback) and classify hops with an offline CNAS table built by `cn asn build`. No table is bundled: without `--asn` every hop is unmapped and the verdict is unknown. Nodes behind `dialer-proxy` are not probed. No mobile/FFI/Windows backend. | `cn-dataplane/src/path_probe.rs`, `cn-rules/src/asn.rs`, `bins/cn/src/path_cli.rs` | F6.1 |

Seed the private cache with `cn sub update --profile P --state-dir DIR` (add `--format surge` for Surge or `--provider NAME` for one source). HTTP requests bypass system and environment proxies and have a 30-second timeout, three-redirect limit and 8 MiB payload cap. File paths resolve relative to the profile. Cache payloads contain node credentials; keep the directory private.

Use the same `--state-dir DIR` with `cn sub list`, `cn profile inspect`, `cn trace` and `cn proxy serve`. Serving starts from the cache. With `--refresh-providers`, positive intervals schedule background refreshes in seconds; zero disables scheduling. Surge `policy-path` sources use names `surge-1`, `surge-2`, etc. and a daily interval.

`cn sub list` reports `health` offline: `ok` after a successful update, `stale` when a refresh failed but the same source has a previous cache, or `failed` when no matching cache is available. `last_success_at` and `last_error_at` are Unix seconds or null. `last_error` is `network`, `timeout`, `http`, `file`, `too_large`, `invalid_payload` or `storage`, never a URL or response body. A failed refresh leaves the old payload in place. Retry with `cn sub update --profile P --state-dir DIR --provider NAME`; a successful manual or scheduled refresh clears the error.

## 4. DNS

| Feature | Surge / Egern | ClashNext | Evidence | Phase |
| --- | --- | --- | --- | --- |
| UDP / TCP, DoT, DoH (HTTP/1.1) | Yes / Yes | **Have.** Encrypted upstreams may use hostnames with explicit numeric bootstrap servers. | `cn-dns/src/resolver.rs` | — |
| DoQ, DoH3, hostname upstreams | Yes / Yes | **Have.** Supported upstreams are `quic://host[:853]` (RFC 9250 DoQ) and `h3://host[:443]/path` (DoH over HTTP/3, using the workspace h3/h3-quinn). `tls://` and `https://` upstreams may also name a host. Hostnames resolve only through the IP-only `default-nameserver` list; a hostname upstream without one is rejected at load. Surge imports plain `dns-server` IPs as that bootstrap list. DoQ and DoH3 reuse one live session per configured endpoint, opening a stream per query. A reported network change invalidates bootstrap answers and cached sessions without clearing live Fake-IP mappings. | `cn-dns/src/resolver.rs` | F6 |
| Per-domain nameserver | Yes / Yes | **Have.** `nameserver-policy` and Surge `[Host] server:` accept every upstream type, including DoQ, DoH3 and hostname upstreams. The three-way proxy / direct / tailnet split remains the default. | `cn-dns/src/configured.rs` | F6 |
| Fake-IP range and exclusions | Yes / Yes | **Have** | `configured.rs:134-157` | — |
| `[Host]` local mapping | Yes / Yes | **Have.** Exact names precede the longest wildcard suffix. Addresses and aliases are supported. Edited overrides reject cycles and equivalent duplicate keys even with DNS off. | `cn-dns/src/configured.rs`, `bins/cn/tests/runtime_settings.rs` | F1 |
| Native DNS settings and queries | Yes / Yes | **Partial.** Per-key overrides and inheritance are separate from A/AAAA queries and read-only Fake-IP lookups on the active session. Device VPN acceptance is pending. | [Client contract](CLIENT-CONTRACT.md) | F6 |

## 5. Request layer

| Feature | Surge / Egern | ClashNext | Phase |
| --- | --- | --- | --- |
| HTTP engine (parse HTTP/1.1 and HTTP/2 requests flowing through the proxy) | Yes / Yes | **Partial.** A read-only HTTP/1.x request-head parser (16 KiB cap, fragmented reads, 250 ms peek) feeds routing. It never alters forwarded bytes; parse failures and timeouts fall back to plain TCP. Only the first request on a connection is inspected. HTTP/2 is not parsed. | F3.1 / F3 |
| MITM: generate CA, install guide, per-host enable, h2 decryption | Yes / Yes | **Missing** | F3 |
| Request log: request, response, timing, policy used | Yes / Yes | **Partial.** The desktop engine (`cn proxy serve`) keeps a 256-entry request ring (`requests` in the v3 snapshot, `capabilities.requests = true`, `cn requests [--json] [--limit N]`) with timestamp, method, URL (HTTPS: host only), User-Agent, rule, policy chain, node, response status and connection bytes. It records the first request per connection and does not time individual requests. Mobile/FFI hosts keep it off. | F3.1 / F3 |
| URL rewrite (302 / reject / header) | Yes / Yes | **Missing** | F4 |
| Header and body rewrite, including JSON | Yes / Yes | **Missing** | F4 |
| Map Local | Yes / Yes | **Missing** | F4 |

A code search over `crates/` found no MITM, `rcgen`, or rewrite code outside `third_party/rustls-*`.

## 6. Scripting and modules

| Feature | Surge / Egern | ClashNext | Phase |
| --- | --- | --- | --- |
| JS runtime: `http-request`, `http-response`, `cron`, `generic`, rule | Yes / Yes | **Partial (explicit CLI).** `cn script` dispatches all five event types from local fixtures. Cron can run in the foreground. `cn proxy serve --sandbox-loopback --http-request-script FILE` can trigger a local offline script on the first cleartext HTTP request to a literal loopback IP. It receives method, IP and port only and may append `x-clashnext-script-*` metadata headers. `--http-response-script FILE` uses the same isolation and sees the initial HTTP/1.x response status only in addition to request metadata. Informational and upgraded responses pass unchanged. The opt-in rule hook only adds rejection in the same loopback sandbox; Apple development and Android debug builds support opt-in foreground cron in Settings. | F5 |
| `$httpClient`, `$persistentStore`, `$notification`, `$done` | Yes / Yes | **Partial.** CLI and [native foreground cron](SCRIPT-HOST.md) default to offline and can allow GET to one exact public IPv4 HTTPS URL. The CLI supports private file storage and returns notifications as JSON. Apple development and Android debug builds use session storage and separately authorized OS notifications. No background wakeups. | F5 |
| `.sgmodule` modules (remote, arguments, enable switch) | Yes / Yes | **Partial.** `cn module inspect / apply` reads local `.sgmodule` files with `#!arguments` and `{{{name}}}` substitution. `[Rule]` lines go ahead of the profile rules (later modules win), `[Host]` merges into DNS hosts, and `[MITM] hostname` is recorded. Rules may only use policies the profile defines. Rewrite and script sections are reported as deferred until F3–F5. Remote module URLs and per-module enable switches in clients are not done yet. | F1 (overlay), F4 / F5 (sections) |
| Egern YAML profile / modules | — / Yes | **Partial.** Egern module YAML (`rules` including `and/or/not`, `dns.hosts`, `mitm.hostnames`, `compat_arguments`) goes through the same overlay; other sections are reported as deferred. Egern *profiles* are not imported yet. | F1 |

ClashNext embeds QuickJS via `rquickjs` 0.10.0. The repository has original offline compatibility fixtures for request/response rewriting and cron fallback; [two MIT-licensed public panel scripts](../crates/cn-script/tests/public/README.md) are exercised with synthetic replies and disabled networking. These generic-event fixtures do not verify live network access or background execution. The script command does not launch an interpreter subprocess. This does not verify an app-store build's complete process boundary.

## 7. Configuration

| Feature | Surge / Egern | ClashNext | Evidence | Phase |
| --- | --- | --- | --- | --- |
| Clash / mihomo YAML | Partial / Yes | **Have.** Strict: unknown keys fail. | `clash.rs:1133-1269` | F1 (lenient) |
| Surge `.conf` | Yes / Yes | **Partial.** General settings and inspect warnings, hosts and DNS policies, HTTP(S), SOCKS5, SS, VMess, Trojan, Hysteria2, TUIC v5, Snell, single-peer WireGuard, static and filtered groups, `policy-path` subscriptions, text sets and local includes. Managed metadata is warning-only. | `surge.rs`, `surge/proxies.rs`, `configured.rs` | F1.2/F1.3 |
| sing-box JSON | — / Partial | **Have** (import and export) | `singbox.rs` | — |
| Import from URL, file, clipboard, or QR | Yes / Yes | **Partial.** File only on most platforms. Windows can fetch a URL. | — | F1 |
| Structured editor and source editor | Yes / Yes | **Have (Clash YAML).** Six native clients expose bounded edits and review, preserving the imported source and saving managed copies. | [#120](https://github.com/routeforge-dev/ClashNext/pull/120) | F7 |
| Teaching sample profile | — | **Partial.** `apps/apple/Sources/ProfileInspector.swift:41-139` ships `*.edge.example` profiles on Apple only, without annotations. Replace with one shared, annotated sample on every client: fictional nodes on reserved names/addresses (`*.example`, RFC 5737), no credentials, never auto-connects, never overwrites a user profile, clearly labelled "Sample". Each section is commented with the page/setting it drives, so changing a setting shows which line changes. | | F2 |

## 8. Platform integration

| Feature | Surge / Egern | ClashNext | Phase |
| --- | --- | --- | --- |
| Menu bar / tray panel | Yes / Yes | **Have** on macOS, Windows, and Linux | — |
| Widgets (iOS / Android / HarmonyOS service widgets) | Yes / Yes | **Partial.** Apple store builds (iOS, macOS): `ClashNextWidgets` status widget (small / medium, iOS lock-screen rectangular) with the real `NEVPNStatus` phase and an interactive toggle; opens the app when the configuration is missing or unauthorized; not in macOS Direct. Android home-screen widget (phase, routing mode, one observed exit sample; 未采样 without a live snapshot). HarmonyOS 2×2 / 2×4 service card (phase, policy, same-session rates; opens the app, never starts the VPN). Windows / Linux: not applicable. | F7 |
| Control Center control, Android quick-settings tile | Yes / Yes | **Yes (mobile).** iOS 18+ Control Center toggle (`ControlWidgetToggle`, fails with "open ClashNext" when unauthorized; no macOS control). Android Quick Settings tile toggles the VPN, or opens the app without permission or an in-memory profile. | F7 |
| Shortcuts / App Intents | Yes / Yes | **Partial.** Apple (iOS, macOS store, Direct): Connect / Disconnect / Toggle / Status intents and Chinese Siri phrases; act only on the installed, enabled ClashNext configuration, otherwise continue in the app. Other platforms: missing. Evidence: `apps/apple/Sources/Intents/`. | F7 |
| User-owned encrypted backup / sync | Yes / Yes | **Partial.** [WebDAV and S3](SYNC.md) push, pull and status in `cn` and the six native clients. Pulls require review before use; credentials are not persisted by the UI. Cross-device round trips on each shipping client remain to be verified. | F7 |
| iCloud Drive / OneDrive / Google Drive | Yes / Yes | **Missing in core.** Host-side document providers; no native integration here. | F7 |

## 9. Won't do

- Official game assets or fonts of any kind, which applies to the UI only.
- A cloud "multi-city probing" matrix, because ClashNext measures only what the device itself can measure.
- Executing external engines in `store_edition`.
