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

## Install and verify

On a Mac with a fresh install, drag the app to `/Applications`, launch it, load a profile, and start **System Tunnel** from ClashNext. Approve the network extension in System Settings if prompted, then approve the VPN configuration. If macOS asks for a reboot, restart and try again. Verify that `systemextensionsctl list` shows `io.routeforge.clashnext.direct.tunnel` for the expected team, then check connection, traffic, and stop/reconnect. The Direct Edition sends the selected profile in the app-initiated VPN start request because a system extension cannot read the user's data-protection Keychain. Starts from System Settings or on demand lack that profile.
