# ClashNext target architecture

This document describes the system architecture and actual workspace layout. Memory budgets, latency, and frame-rate figures are engineering targets unless backed by verified CI evidence in the [roadmap](ROADMAP.md) and [protocol regression matrix](PROTOCOL-REGRESSION.md).

## 1. Design Goals & Non-Goals

### Goals
1. **Native clients with a shared Rust core**: macOS, iOS, Windows, Linux, Android, HarmonyOS NEXT, and the CLI/CUI/TUI share the control and data planes. Each host owns its UI and OS integration.
2. **Memory budget**: Target less than 32,000,000 bytes for the standalone native kernel with 100,000 rules. The Windows peak working set and Linux `VmHWM` measurements do not establish the memory footprint of the GUI or an iOS `NEPacketTunnelProvider`. Measure the extension separately with active traffic and mesh routes.
3. **Native routing and explicit compatibility bridges**. The `cn-*` crates provide the default `rust-native` engine: `DIRECT`, `REJECT`, `REJECT-DROP`, `HTTP(S) CONNECT`, `SOCKS4/4a/5`, `Shadowsocks AEAD`, `SS-2022` (single & multi-user), `VMess AEAD`, `Trojan`, `VLESS` (`Vision`, `REALITY`, `XUDP`, `packetaddr`, `WS`, `HTTPUpgrade`, `H2`, `gRPC`, `XHTTP` `stream-one`/`stream-up`/`packet-up` + separate download), `Hysteria 1` (`XPlus`, port hopping, `Brutal`), `Hysteria 2` (`Salamander`, `Brutal`), `TUIC v4` & `v5`, `AnyTLS v2`, `ShadowTLS v1/v2/v3`, `MASQUE` (`CONNECT-UDP` & `CONNECT-IP`), `Juicity`, padded HTTP/2 `NaiveProxy`, `SSH`, `Snell v5 QUIC`, `WireGuard`, `AmneziaWG 1.5`, `WARP`, and `Tailscale`. In `direct_edition` builds only, the out-of-process `BridgeSupervisor` supervises explicitly selected `Mihomo`, `Sing-box`, or `Xray` workers for legacy or compatibility workloads (`SSR`, `Snell`, `Mieru`, or explicit engine comparison). See the [protocol coverage matrix](PROTOCOL-COVERAGE.md) and [client contract](CLIENT-CONTRACT.md).
4. **Single-TUN Mesh Fusion**: Userspace WireGuard/AmneziaWG/WARP + Tailscale virtual stack (`100.64.0.0/10` + `*.ts.net` MagicDNS) integrated into ClashNext's single `UserspaceTunEngine` and outbound proxy-chaining (`dialer_proxy`) graph.
5. **Edition boundary**: The default CLI and `cn-ffi` Store Edition exclude external proxy engines. Direct Edition adds opt-in process bridges; `cn proxy serve` still defaults to `rust-native`. If a worker exits or authentication fails, affected routes must fail rather than silently switch to `DIRECT`. Starting a new native process is not automatic failover.

The workspace license (`MIT OR Apache-2.0`) applies to ClashNext code. Dependencies, including native libraries used by SSH, have their own licenses. Check each package's notices and resolved dependencies separately. For example, the Linux package includes `THIRD_PARTY.txt` and `Cargo.lock`; neither is a symbol inventory of the final executable.

### Anti-Goals
- Never link GPLv3 code into ClashNext libraries or apps.
- Never require a second OS VPN interface to use Tailscale/WireGuard alongside Clash rules.
- Never block UI main threads on network probes, subscription parsing, or rule compilation.
- Never fabricate multi-region probe matrices that cannot be measured locally unless backed by an explicit user-configured probe data source.

---

## 2. Crate & Binary Responsibilities

| Component | Responsibility |
|---|---|
| `crates/cn-ir` | Canonical Intermediate Representation (`IrProfile`, `OutboundNode`, `OutboundGroup`, `RuleSpec`, `DnsConfig`, `MeshConfig`), Clash YAML / Sing-box JSON / Surge `.conf` / share-URI parsers, 3-layer non-destructive Override Pipeline, and bidirectional Clash YAML ⇄ Sing-box JSON compilers. |
| `crates/cn-rules` | Compiles ordered rules into deterministic `CNRB` indexes and evaluates queries against a memory-mapped or in-memory table. |
| `crates/cn-dns` | Bidirectional Fake-IPv4 (`198.18.0.0/15`) & Fake-IPv6 (`fc00::/18`) bounded LRU allocator with `on_memory_warning` eviction, raw DNS wire responder (`hickory-proto`), and Split DNS router (`*.ts.net` MagicDNS ➔ Direct ➔ Verified `tls://` DoT & `https://` RFC 8484 DoH). |
| `crates/cn-mesh` | Userspace WireGuard (`boringtun`), **AmneziaWG 1.5** packet obfuscator (`Jc/Jmin/Jmax`, `S1/S2`, `H1–H4` header rewiring), Cloudflare WARP `reserved` header support, and Tailscale TS2021 control/MagicDNS/route coordinator. |
| `crates/cn-dataplane` | Unified mixed HTTP/SOCKS5/UDP inbound listener, userspace L3 TUN packet engine (`smoltcp` TCP + port-53 DNS intercept + stateful UDP NAT), TLS SNI & HTTP Host sniffer, native Rust outbound connectors with acyclic `dialer-proxy` chaining, `Select`/`Fallback`/`UrlTest`/`LoadBalance`/`SmartEwma` policy groups, active prober, 60s traffic ring buffer, live connection table, loopback HTTP REST & JSON-line controllers, and `#[cfg(feature = "direct_edition")]` `BridgeSupervisor`. |
| `crates/cn-updater` | Ed25519 manifest signature verifier (`ring::signature::ED25519`), SHA-256 payload verification, atomic Slot A / Slot B `CNRB` rule installation, 10-second health observation window, and automatic corruption rollback. |
| `crates/cn-sync` | Client-encrypted `CNS1` vaults, local compare-and-swap storage, a loopback vault server, and [manual WebDAV/S3 profile sync](SYNC.md) with conditional writes and conflict copies. |
| `crates/cn-client` | Shared [JSON contracts](CLIENT-CONTRACT.md): offline profile inspection (v1), live snapshots, route traces and profile diffs (v3). |
| `crates/cn-ffi` | [C ABI](../crates/cn-ffi/include/cn_profile.h) for inspection, `cn_profile_sync_json`, rule compilation and queries, and `cn_runtime_*` / `cn_tun_*` sessions. |
| `bins/cn` | Task-first CLI (`rules`, `profile`, `latency`, `dns`, `proxy`, `doctor`, `sync`), interactive node selector (`cn cui`), and full-screen terminal console (`cn tui`). |

---

## 3. Binary Format: `CNRB` (ClashNext Rule Blob)

The [reader](../crates/cn-rules/src/cnrb.rs) accepts versions 1–3. The compiler writes v2 unless a rule uses `PROTOCOL`, `URL-REGEX`, `USER-AGENT` or `SUBNET`, including inside a logical expression. Those predicates require v3. The file version is independent of the client JSON schema.

```text
Offset  Size   Field
0       4      Magic: b"CNRB"
4       2      Version: u16 LE
6       2      Flags: u16 LE (0)
8       4      Rule Count: u32 LE
12      4      Payload Byte Length: u32 LE
16      32     SHA-256 Digest of Payload Bytes
48      N      Rule directory, predicate indexes and string arena
```

- The digest covers the payload, not the header. The reader checks lengths, flags, version and predicate compatibility separately.
- Keep a mapped file immutable. With standalone `--cnrb`, reloading a profile rechecks the rule targets without switching mappings. Signed rule updates use a separate slot-based workflow.

---

## 4. Native interface

Use the [Endfield v6 text, layout, accessibility and color rules](INFORMATION-ARCHITECTURE.md#endfield-v6-text-and-readings) across hosts. Preserve the user's node names, distinguish keyboard focus from selection, and keep each measurement next to its label. A missing sample is not a zero or a failed check. Platform-owned controls and terminals use their host fonts.
