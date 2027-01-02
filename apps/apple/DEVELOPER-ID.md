# macOS Direct Edition signing

`ClashNext-macOS-Direct` packages `io.routeforge.clashnext.direct.tunnel.systemextension` inside `ClashNext-macOS-Direct.app/Contents/Library/SystemExtensions`. Apple requires this packaging when distributing a packet tunnel with Developer ID. [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)

## Required secrets: four ASC values only

The `macos-notarized-dmg` job uses only the `routeforge-dev` secrets `APPLE_TEAM_ID`, `APP_STORE_CONNECT_ISSUER_ID`, `APP_STORE_CONNECT_KEY_ID`, and `APP_STORE_CONNECT_PRIVATE_KEY`. It imports no `.p12` file or certificate. The team API key needs the **Admin** role (cloud-managed Developer ID signing) and Certificates, Identifiers & Profiles access.

| Explicit macOS App ID | Capabilities |
| --- | --- |
| `io.routeforge.clashnext.direct` | Network Extensions and System Extension install |
| `io.routeforge.clashnext.direct.tunnel` | Network Extensions |

## Flow

1. `asc_provision.py provision-macos` registers or verifies both App IDs and their capabilities. `diagnose` prints certificate and profile types and the Mac device count, never names, serials, or UDIDs.
2. **Archive.** `macos_signing_strategy` selects one of two modes. `both`, the default, runs them in parallel as separate jobs:
   - `register-device`: `register-runner-mac` registers or reuses this runner's Provisioning UDID as a `MAC_OS` device. Network Extension entitlements require a development profile, and that profile requires a registered device. Without the device the archive fails with `Your team has no devices from which to generate a provisioning profile`. Xcode then archives with automatic `Apple Development` signing, `-allowProvisioningUpdates`, and the API key.
   - `adhoc-archive`: archives with an ad-hoc signature (`CODE_SIGN_IDENTITY=-`), without a development certificate, profile, or device.
3. **Export.** `xcodebuild -exportArchive` uses `method=developer-id`, `signingStyle=automatic`, and the API key. Apple signs with the cloud-managed Developer ID Application certificate and generates the two `MAC_APP_DIRECT` profiles.
4. CI verifies both architectures, `Authority=Developer ID Application`, the Team ID, hardened runtime, a secure timestamp, the embedded profiles, and `packet-tunnel-provider-systemextension`. The system extension install entitlement must be on the host only.
5. `notarytool` submits the app zip, and CI staples the app and checks it with `spctl --type execute`. CI then builds the DMG, notarizes it, and staples it. The DMG container has no separate signature because no Developer ID identity exists on the runner.
6. `prune-dev-certs` runs even if an earlier step fails. It revokes only the API-created development certificates whose private key is in this runner's keychain, and leaves certificates on other machines and all distribution certificates untouched. The `.p8` and generated profiles are deleted.

When `both` runs two jobs, their artifacts are named `clashnext-macos-dmg-<strategy>`. A single strategy (or a `v*` tag push, which uses `register-device`) produces the `clashnext-macos-dmg` artifact that `test-prerelease.yml` accepts. After a successful test run, the passing strategy becomes the default and the other is removed.

Each registered Mac uses one of the team's 100 annual Mac device slots. Every GitHub-hosted run may get a new VM with a new UDID, so `register-device` can use up these slots. Prefer `adhoc-archive` if both strategies succeed.

## Error reference

| Error | Meaning and action |
| --- | --- |
| `Your team has no devices from which to generate a provisioning profile` | The development archive has no registered Mac. Use `register-device` or `adhoc-archive`. |
| `Cloud signing permission error` | The API key cannot use cloud-managed Developer ID signing. Use a team key with the Admin role. Account Holder approval may be required for cloud-managed Developer ID certificates. Do not add a `.p12` as a workaround. |
| `No profiles for 'io.routeforge.clashnext.direct…' were found` | Automatic export did not create a `MAC_APP_DIRECT` profile. Check the `diagnose` output and the App ID capabilities above. |
| Wrong NE entitlement value after export | The archive must carry `packet-tunnel-provider`. Developer ID export rewrites it to the `-systemextension` value. |
| `notarytool` status `Invalid` | CI prints the submission log. Fix the issues it reports, which are usually missing hardened runtime or an unsigned nested binary. |

## Network enhancement

Open **网络增强** in the navigation rail, or **增强 → 网络增强** on compact iOS. The takeover, local override and DNS buttons open the same editors as the settings and DNS shortcuts. **当前 DNS** and **当前嗅探** describe the active connection, not the saved overrides. **待重启** means disconnect and reconnect to load a change. A Fake-IP pool alone does not identify the running DNS mode. System proxy takeover is available only in the macOS Direct Edition.

**内核故障阻断** affects traffic handled by this engine, including DIRECT. It is not an OS firewall and cannot prevent bypass after the process or tunnel stops. Confirm arming or disarming for the current connection. After a fault, resolve its cause and choose **解除阻断并保持待命** to allow new connections without disarming.

**测试 → 自动组定期测速** reads the current local proxy or authorized system tunnel. Enabling it contacts the profile's configured probe destinations, possibly on a LAN or a third-party network. Each round is followed by a 300-second wait. Stop it from the same control; successful profile replacement or disconnect ends the grant. A new connection needs new consent. Opening the page does not install or authorize a VPN.

## Testing and packet capture

On macOS and wide iPad layouts, select **测试** (Tests) or **抓包** (Capture) in the navigation rail. On compact iOS layouts, open **工具** (Tools) in the bottom bar. **测试** offers a DNS self-test without capture, route tracing, policy groups and node probes. **DNS** is for DNS configuration and live readings. For a disconnected capture exercise, choose **抓包 → 隔离样例抓包** and confirm the single DNS exchange. This does not verify the installed network extension.

For a signed-device check, first confirm that a disconnected VPN or a local-only proxy shows no live capture controls. With an already authorized, connected ClashNext system tunnel, choose **抓包 → 当前 TUN 抓包**. Enter one numeric peer address and port, select TCP or UDP and a direction, then review and confirm. Outbound means traffic from the host into the engine. Use only traffic you control and are authorized to record. No capture action starts a VPN or installs certificates.

Check the packet count, then stop or wait for the 60-second or 256-packet limit. Only nonempty, stopped recordings can be saved. The PCAP contains IP addresses, ports and fixed headers, not payloads. Choose a private local folder and confirm creation of a new file. Clear the recording before leaving. Verify that reconnecting does not restore it. Keep peer details, provider replies and files out of screenshots, logs and release evidence.

## Install and verify

On a Mac with a fresh install, drag the app to `/Applications`, launch it, load a profile, and start **System Tunnel** from ClashNext. Approve the network extension in System Settings if prompted, then approve the VPN configuration. If macOS asks for a reboot, restart and try again. Verify that `systemextensionsctl list` shows `io.routeforge.clashnext.direct.tunnel` for the expected team, then check connection, traffic, and stop/reconnect. The Direct Edition sends the selected profile in the app-initiated VPN start request because a system extension cannot read the user's data-protection Keychain. Starts from System Settings or on demand lack that profile.
