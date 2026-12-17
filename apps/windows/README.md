# ClashNext for Windows

The x64 portable client targets Windows 10 build 19041 and later. Extract the complete distribution into a user-owned directory and run `ClashNext.exe`. Choose a Clash `.yaml` or `.yml`, Surge `.conf`, or sing-box `.json` profile, then select **Start local proxy**. **Hide to tray** keeps the runtime available. Click the notification icon to reopen quick controls. Closing the console restores its proxy lease and stops its child.

## Runtime and observations

The console launches its adjacent `cn.exe proxy serve` in a kill-on-close Windows job and waits for the child’s ready message. Both sockets bind to ephemeral IPv4 loopback ports. The app uses a fresh bearer token for the HTTP controller and bypasses the system proxy for these requests.

The window and tray share the selected profile’s SHA-256 prefix, current mode, group selection and traffic rates. The window reads the v2 snapshot every two seconds. The active chain comes from an active connection. An em dash indicates a missing observation. Rule evaluation duration is unavailable in the contract. A target trace shows the live controller’s routing decision for that input. Raw profiles, paths, controller diagnostics and bearer tokens are excluded from telemetry. Custom group and node names use stable display aliases so credentials embedded in a name stay private.

## Per-user proxy ownership

**Enable user proxy** opens a confirmation displaying the bound endpoint. The guard snapshots the current user’s default WinINet LAN flags and exact server string, including protocol-specific mappings. It writes a current-user DPAPI recovery record before setting those two options. The PAC URL, bypass list and dial-up entries remain outside the write set. The scope excludes WinHTTP, TUN, services and machine proxy policy.

**Restore user proxy** leaves the local listener running. The guard also restores on pipe closure or child exit. Following a power loss the next ordinary launch attempts recovery. It compares the current values with its recorded pair before restoring, verifies the result, and retains the journal on failure. If another program changed the options, inspect Windows **Settings → Network & internet → Proxy**. To keep an intentional external configuration, first verify that it no longer uses the ClashNext listener, then archive `%LOCALAPPDATA%\ClashNext\WinInet\lease.dpapi` and retry. Keep the file private to the account.

## Optional Wintun IPv4 takeover

No driver ships in the portable ZIP. An administrator must provision the AMD64 `wintun.dll` from WireGuard's official Wintun 0.14.1 distribution and its independently reviewed DLL SHA-256 (64 hex characters, ASCII) as `%SystemRoot%\System32\wintun.dll` and `%SystemRoot%\System32\ClashNext-Wintun.sha256`. Protect both files with administrator-only write permissions. The client requires elevation, an exact digest and a valid WireGuard LLC Authenticode signature. No auto-elevation, application-directory DLL or network installer is used. Only elevate a trusted, access-controlled installation, never an unreviewed portable build. The CI catalog does not provide production publisher trust.

Select a reviewed profile. Restore the WinINet lease first. Home and tray offer a confirmed, session-only switch that restarts the kernel. The new adapter uses `198.18.0.1/32`, MTU 1500 and two temporary IPv4 `/1` routes. Existing default routes, more specific routes, DNS settings and IPv6 are not replaced. This is not a leak-proof VPN. A stable Ethernet/Wi-Fi gateway is required. The kernel pins protected IPv4 sockets to the original interface via `IP_UNICAST_IF`. Status checks the adapter address, routes, original gateway, packet counters and live controller. On failure the host tears down capture. A normal stop removes only owned rows and closes stdin; killing the UI closes the job, terminating the adapter owner. Device cleanup on forced termination depends on Windows releasing the software device and requires native evidence.

### Actions-only driver regression

The normal job checks unprivileged denial and Winsock interface selection without installing Wintun. For real-device evidence dispatch **Windows Client** with `isolated_wintun` on a reviewed revision. Set repository variables `WINTUN_ZIP_SHA256` and `WINTUN_AMD64_SHA256` from separately verified release material first. Missing pins, signing trust, elevation or a disposable GitHub-hosted VM block this step. A skipped step is **not** a device pass.

The sandbox permits only the `192.0.2.123/32` test route. A TCP handshake exercises Wintun and the userspace stack under a reject policy, without external forwarding. The step checks packet counts, WinINet exclusion, child exit, adapter and route removal after both normal stop and owner kill, and unchanged default/split routes. Inspect both summary records. No CI path exercises production `/1` routing or proves real Internet egress.

## Windows CI evidence

`Windows / WinUI 3` builds the C# 12 client and Rust runtime, sends a loopback HTTP request through the listener, checks byte counters, mutates mode and group, and traces both direct and rejected routes. A separate test creates a disposable Windows account for actual WinINet enable, explicit restore and child-exit restore. The UI capture path uses a sandboxed runtime and bypasses proxy integration. It renders both WinUI surfaces and records the view, theme, pixel dimensions and Git commit alongside each PNG.

`windows-x64-signed-<commit>` contains the portable ZIP, `SHA256.json`, its detached CMS signature `SHA256.p7s`, and the public `signer.cer`. CI fixes entry order, timestamps and attributes, repacks the tested publish tree twice and compares digests. The catalog binds the commit, ZIP hash and individual file hashes. Each run creates its own in-memory signing key, so the certificate and signature vary by run. Obtain the artifact from the expected workflow and commit. Verify the catalog signature and ZIP hash before extraction, for example in PowerShell 7 from the artifact directory:

```powershell
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$data = [IO.File]::ReadAllBytes((Resolve-Path SHA256.json))
$cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($data), $true)
$cms.Decode([IO.File]::ReadAllBytes((Resolve-Path SHA256.p7s)))
$cms.CheckSignature($true)
$catalog = Get-Content -Raw SHA256.json | ConvertFrom-Json
if ((Get-FileHash -Algorithm SHA256 $catalog.package).Hash -ne $catalog.sha256) { throw 'Archive hash mismatch' }
```

Evidence from a successful Windows run is required to confirm compilation, forwarding, native startup, WinINet behavior and signing. Inspect notification-area placement, DPI scaling and behavior with managed proxy policies on representative desktops.
