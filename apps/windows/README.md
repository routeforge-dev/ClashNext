# ClashNext for Windows

The x64 portable client targets Windows 10 build 19041 and later. Extract the complete distribution into a user-owned directory and run `ClashNext.exe`. Choose a Clash `.yaml` or `.yml`, Surge `.conf`, or sing-box `.json` profile, then select **Start local proxy**. **Hide to tray** keeps the runtime available. Click the notification icon to reopen quick controls. Closing the console restores its proxy lease and stops its child.

## Runtime and observations

The console launches its adjacent `cn.exe proxy serve` in a kill-on-close Windows job and waits for the child’s ready message. Both sockets bind to IPv4 loopback. The HTTP controller uses an ephemeral port and a fresh bearer token, bypassing the system proxy.

While disconnected, open **网络增强 → 嗅探与本机覆写** or **设置 → 本机覆写** to select a mixed port, LAN access, log level, sniffing options, TUN preferences or advanced DNS settings. **预览合成** checks the candidate without writing or starting anything. **保存此项** persists just that preference; **此项跟随订阅** removes it. A temporary port takes precedence over the saved port (0 requests automatic allocation). Check the connected listener for the actual address. Windows Wintun applies and checks an explicit local MTU for both address families, otherwise using 1500. Saving a takeover choice does not authorize system changes.

Wintun requires `tun.auto-route`, `tun.auto-detect-interface` and `tun.strict-route` (all default to `true`). A local override takes priority over the profile. If any is `false`, you can still save it and use the local Mixed proxy, but Wintun will not start. Set the named option to `true` or restore inheritance from a profile that enables it. This does not authorize takeover or provide a kill switch.

Under **局域网访问**, choose **仅本机** to restrict the proxy to this computer without changing the subscription. **跟随订阅** restores the source setting. If the subscription requests LAN access, the core cannot start until you select **仅本机** or switch profiles. Neither choice enables LAN sharing.

The window and tray share the selected profile’s SHA-256 prefix, current mode, group selection and traffic rates. Reopening the tray brings the rates and connection switch back into view. The two-second refresh keeps keyboard focus on the current member. An active connection shows the selected and actual nodes, changes and exit only as recorded when it opened. A target trace shows the live controller’s routing decision for that input. Custom group and node names use stable display aliases so credentials embedded in a name stay private.

In **节点**, corner marks show the selected tile independently of keyboard focus. On wide windows you can scroll the tiles and the selected node’s readings separately. Refreshing the same node keeps your place. Choosing a different node brings its heading back into view.

**总览 → 今日流量** includes uploads and downloads on closed connections, not just the current session. The exit ring uses measured regions only. A name or a DIRECT route does not establish a location. **今日** shows hourly totals and **近 7 天** shows only recorded dates. Select a bar to read both directions. The selection follows the date when older records are restored. A dashed box means **未采样** (no sample), a thin line means **未到** (future), and a thick baseline means a measured zero. Check the local coverage times. **最新流量未保存** means the latest counts have not been saved; earlier traffic can still be included. **今日流量仅计本次连接** appears only when the session started without history.

**规则 → 查看请求** filters live connections and any separately authorized summaries by their recorded rule number. The filter indicates its scope; remove it with **×**. Hit totals cover the current rule set, so a hit can outlive both lists. In **DNS**, each query contributes only its final outcome. A dash means that result does not apply to the route. Cache hits exclude local records and Fake-IP allocations.

In **连接 → 请求摘要**, choose **本次开启** and confirm to observe new connections in this session. The latest 64 anonymous summaries stay in memory only. Filter by HTTP or HTTPS and response status. **HTTP 错误** means a status of 400 or higher. Details explain 4xx and 5xx responses. **未观测** means no HTTP status was observed, not that the request failed. Details show a reset, timeout or transfer error only when the runtime reports it explicitly. Byte counts belong to the carrying connection. The policy chain starts with the leaf. **停止并清空** removes the summaries without disconnecting. Reconnecting, reloading a profile or switching subscriptions requires fresh consent.

In **高级功能 → DNS 查询与 Fake-IP 池**, select **下次连接时启用配置中的 DNS 监听（仅回环）** before connecting to use profile DNS with the local proxy. This opens the profile’s loopback UDP/TCP DNS listener for that session only; it does not change Windows DNS settings. The profile must enable DNS and its listen port must be available. Wintun uses its own resolver without this listener. Without a resolver the connected client reports DNS unavailable, separately from a stopped runtime.

Query **A** or **AAAA** for real addresses under the current DNS policy. **Fake-IP 反查** only looks up an existing mapping in this session, not a PTR record. These live queries never allocate Fake-IPs, contact a user-supplied resolver or fall back to Windows DNS.

In **设置**, **普通功能 → 路由模式与策略** controls how traffic is routed. **增强功能** separates TUN takeover from **增强 DNS**: Fake-IP allocates a mapped address, while Redir-Host returns the resolved address. Switching route mode does not grant takeover or change DNS.

Open **网络增强** from the sidebar or tray for local-port, system-proxy and TUN controls, DNS, sniffing and fault blocking. **当前 DNS** and **当前嗅探** describe the running connection. **未启用** means no resolver is attached; **未确认** means a live reading is missing or invalid. The saved or inherited options below are for the next start. If they differ, restart the connection after reviewing them. For a local port or system proxy, use **监听与查询** to opt into the DNS listener before connecting. Saving DNS preferences alone does not open it.

**本次开启故障阻断** arms the kernel for this connection only. When triggered it closes active connections, blocks traffic through the kernel (including DIRECT) and stops automatic group tests. After resolving the fault, **解除阻断并保持待命** allows traffic again without disarming or restarting tests. To disarm separately choose **关闭故障阻断**. This is not a Windows firewall: traffic outside the kernel or after the process exits may go directly to the network.

The main navigation and tray’s **打开页面** group pages by task: **连接与观测**, **路由**, **配置与订阅**, **网络增强**, **工具** and **偏好**. **测试**, **抓包** and **诊断** are separate destinations. Selecting a page never starts a test, capture or TUN session.

In **测试 → DNS 自测**, choose Redir-Host or Fake-IP and press **开始测试**. This runs a local DNS exchange in isolation without a connection, capture or settings change. It does not check the actual exit. For a connected session use **节点测速**, **路由与路径** or **检查策略组** to open the corresponding live tools.

In **测试 → 主动连通性测试**, choose direct, one node alias or all proxy nodes (up to 256). Enter an HTTP(S) URL you trust, optionally enable the separate exit check and enter an endpoint returning a plain IP address. Hold the reveal button to review either address before confirming. Both services can see the connection’s exit address. Tests run one node at a time, with a five-second timeout. Leaving the page hides private data but does not stop a batch. **停止测试** cancels in-flight work; completed rows remain available, eight per page. **清空** discards the batch. **查看脱敏报告** previews the completed samples without names, URLs or IP addresses. Confirm to copy the report to the system clipboard. A disconnected or superseded batch cannot be exported.

**路由与路径** shows the live rule decision and policy chain. Without system path-probing support, a connectivity test can measure a handshake and end-to-end latency, not the intermediate hops.

**抓包 → 当前 TUN 抓包** requires an already authorized local Wintun session. A local Mixed proxy or system proxy alone is not enough. Press **读取状态**, enter a single numeric peer IP and port (1–65535), choose TCP or UDP and the direction (out: host to engine; in: return path; or both). Select **开始抓包…** and confirm only for traffic you control and are authorized to record. Sampling stops after 60 seconds or 256 packets, whichever comes first. Unsupported headers and contended samples may be skipped. The capture contains sensitive IP addresses and ports, fixed IP and transport headers and original packet lengths, not payloads or decrypted HTTPS.

Press **停止抓包** to finish early. If there are packets, **另存 PCAP…** creates `ClashNext-TUN.pcap` in a private local NTFS or ReFS directory you choose and refuses to overwrite. **清除抓包**, leaving the page, hiding to the tray or disconnecting discards this page’s in-memory recording, not saved files. If a change or failure interrupts a command, read the status again and clear any remaining recording before starting another. A different recording cannot inherit export permission.

**抓包 → 抓取隔离样例…** works offline. Select a mode, authorize just the isolated DNS request and response and press **抓取样例**. This is not a sample of current traffic. **导出 PCAP…** writes a new file only. Changing mode, clearing or closing discards the in-memory sample and its authorization.

**临时切换** in the policy view, bottom bar and tray changes only the current session. Choose **保存并应用** in the policy view or **保存当前模式** in either shortcut to keep the mode for future connections across profiles. The saved preference and running mode are shown separately. While disconnected, **保存模式** takes effect on the next connection and **恢复跟随订阅** removes only the mode preference. None of these actions edits the subscription or grants system proxy or TUN access.

If the profile or settings changed outside the app, the save is refused. Disconnect, use **设置 → 重新读取偏好** and review the current profile before saving again. An unconfirmed result is not a successful save: check both readings before retrying.

While disconnected, use **配置 → 编辑本次覆写 → 恢复编辑前原文** to undo all changes in this editor, including typed or pasted replacements. The original file stays untouched. **预览差异** checks the draft before switching the session copy. Cancelling the preview keeps the draft; **放弃编辑** or switching away from the window discards it. Reconnect to use the reviewed copy.

**原文对照** shows the old and new line totals, the first difference and the span on each side, including comments and line endings. The spans can include unchanged lines between edits. Zero lines on one side means an insertion or deletion. This comparison also appears when choosing a subscription, reviewing a sync or backup and undoing a pending managed save. If the old source is unavailable, the review cannot confirm equality.

For a disconnected Clash profile, **编辑本次覆写 → 编辑规则列表** works on a draft of a block-style rule list or an explicit empty list. Insert, move, replace, delete or undo before returning to the source editor for comparison. Use the source editor directly for other layouts.

**本机模块库** stores local module text and arguments privately for the selected source. New modules start disabled. Later entries take priority. Review changes before saving the library, then choose **生成离线候选** and review the comparison separately to use a session copy. Only rules and hosts are applied; scripts, rewrites and MITM stay inactive. The original subscription is not modified.

Choose **远程添加** or select an entry and choose **远程更新**. Enter a canonical HTTPS URL on a public domain (port 443, up to 8192 UTF-8 bytes, no credentials, query or fragment). **下载并预览** downloads once. Check the source domain, full SHA-256, duplicate rules, host overrides and switch state. **再次下载并保存** downloads again and checks the reviewed version before saving. If anything changed, preview again. An update keeps the switch and replaces the arguments, including clearing them when left blank. **离线回滚上次修改** needs no download.

In the same dialog, **重写检查** counts local mappings, URL, header and body rules in saved, enabled modules only. **试匹配** accepts one HTTP or HTTPS URL without credentials (up to 8192 UTF-8 bytes). It shows the predicted action and zero-based rule index, status or eligible rule counts without sending a request, opening mapped files or enabling HTTPS decryption.

While disconnected, choose **配置 → 审阅重写并连接** to review the selected Clash profile and enabled module counts. Choose **授权并连接** only for traffic you own or are authorized to modify. This starts a local Mixed proxy for plaintext HTTP/1.x only, without turning on the system proxy, TUN or HTTPS decryption. A changed profile or library requires a new review. **刷新命中** reads actual hit counts. **暂停重写** and **恢复重写** keep the same snapshot. **断开并撤销授权** stops the proxy. Ordinary connections and restarts do not inherit permission.

The policy and settings pages reread saved preferences when opened while disconnected, and the profile editor opens on the file as it is on disk. A file replaced outside the app must pass the import preview before it is edited. If the file is replaced while a draft is open, the draft is not saved and never overwrites or merges with the new file: discard it and reopen the editor or the managed copy.

A saved managed version reads **已保存，待重连生效** until a connection starts with it. **已生效** appears only when the running session and `cn profile revisions` both report that version. A failed start shows **应用失败，未生效** and names the version that last took effect. The store keeps that version for `cn profile recover` and `cn profile rollback`.

While disconnected, **撤销本次保存，恢复上次生效的版本** appears under that status when the saved version has not taken effect and a different one last did. It discards the pending save and puts the last applied version back in the managed copy; it does not connect or switch a session. If either version changed since the status was read, nothing is replaced: reopen the managed copy and review it first.

In **配置文件 → 加密备份**, disconnect and choose **新建加密备份** to pick a directory and enter a separate passphrase twice. A new `.cns` file contains the reviewed, portable Clash YAML (including comments), not device bindings, local overrides or permissions. A file in a synced folder is not proof of cloud upload. Keep the passphrase separately. **从文件恢复** checks the encrypted file again after review and switches only a private plaintext session copy. **撤销本次文件恢复** restores the previous YAML once without the file or passphrase. The previous bytes stay in memory until another profile is chosen or the app exits. Neither operation changes the original file or WebDAV/S3 checkpoints.

A backup passphrase must be 1–1024 UTF-8 bytes, with no NUL character. If either entry exceeds the limit, correct it before saving. Pasting a longer value does not select its first 1024 characters.

To exchange local preferences separately, open a reviewed profile while disconnected, expand **选择偏好** and check the desired rows. **导出偏好** creates a new encrypted preference file for explicitly saved values. **导入偏好** lets you review and pin only the selected values, including rows that currently inherit. The window verifies the reviewed file and local settings again before saving. **撤销导入** restores the previous values without the original media while the same profile and settings are still selected. These operations never connect the proxy or change the profile, group choices or its sync checkpoint.

If you replace the backup folder or switch removable drives after previewing a transfer, select the destination again and review the changes. A matching file name or identical encrypted file on another drive does not carry over approval. Offline undo requires the original settings folder, not a copy. If you restore that folder and the settings still match, you can retry without reconnecting the backup drive.

While disconnected, **配置 → 手动同步** backs up only the selected, reviewed Clash YAML (up to 8 MiB) to a [WebDAV or S3 object](../../docs/SYNC.md). Local copies are plaintext; remote storage receives encrypted bytes, including comments. Keep credentials out of the file. Check the displayed host, port and object identifier before you enter credentials. Changing the destination or account, leaving the profile page or switching away from the window clears the associated secrets. Changing the destination also discards the previous retry. After an uncertain push, check the status before retrying.

Retry with the original S3 access ID. If you switch accounts, select a new operation instead of retrying the previous one. Profile reviews distinguish unchanged rules, changed content, reordering and combined changes, even when the rule count stays the same.

On a second device, use **拉取并审阅** before selecting a different file. Review the source, fingerprints and changes. Only confirmation switches the private copy, never the original file or a running connection. **对照远端** compares without adopting or forcing a write, even on conflict. **离线撤销上次采用** restores the previous local version when available, using the same target fields (including WebDAV username) without passwords. A different selected file or subscription cannot inherit this undo, even if its contents match. This leaves the remote version intact and counts as a local edit on the next sync.

If storage denies access, check the account and permissions. The rejected operation cannot be retried with its old authorization. Re-enter credentials and check status first, especially after an upload with an uncertain outcome.

In **配置 → 节点转换…**, add local node lists, then open **处理链** to filter, rename, prioritize, sort or set UDP/TFO after merging. Choose an operation and **添加步骤**, then select a numbered step to edit or move it. All specified conditions must match. Sources are numbered from 1. Only explicit sort steps run while the chain is enabled. Uncheck **启用处理链** to keep the draft but return to ordinary conversion.

**另存处理链…** creates a new current-user-only JSON file (up to 32 steps and 64 KiB). Use a private, unsynced folder: it contains your conditions and replacement text in plaintext, not the node lists. **加载处理链…** replaces the draft with the chosen file and enables it. **预览** checks expressions and shows how each step affected the nodes. After editing or reloading, preview again before confirming export to a new file. Conversion never connects or changes your active profile.

In **配置 → HTTPS 订阅**, enter an HTTPS address, choose the format and select **添加订阅**. Repeat for each source. Windows protects addresses for the current user; configuration copies are plaintext in the app’s local user directory. If Windows protection is unavailable, the new subscription lasts only until the main window loses focus. Addresses with embedded user credentials or fragments and redirects are rejected. Downloads are limited to 8 MiB and 20 seconds.

Select a numbered source to see its health and usage. **刷新订阅** checks now, even while connected. **自动检查此订阅** is off by default. When enabled, the main window checks while in the foreground, at most once per hour per source, pausing while a candidate awaits review. Neither action changes the selected configuration or connection.

Disconnect to review a candidate, switch to a confirmed version or choose **恢复上次可用版本**. Compare the version and changes before confirming, then connect from Home. Only a verified normal startup advances that source’s recovery copy. Retry a failed refresh without losing the previous copy. Removing a subscription deletes its stored address and versions but keeps the current session copy and connection intact.

**测试 → 自动组定期测速** is off by default. **设置 → 自动组定期测速** opens the same controls. For a trusted configuration, use **本次授权定期测速** while connected, or **授权测速并连接** while disconnected to start a local-port session without enabling system proxy or TUN. URL-Test, Fallback, LoadBalance and Smart groups immediately contact their configured test addresses, then wait 300 seconds after each round before testing again. Those addresses may reach third parties or your LAN. A profile without eligible nodes cannot start tests. **停止测速并保持连接** revokes the grant without disconnecting. **断开并停止测速** ends the session. Disconnecting or successfully reloading the configuration stops periodic tests; a new connection never inherits consent.

**保存并切换节点** remembers the member for the current source. **临时切换节点** and tray switches last only for this connection. Refreshing the same HTTPS subscription keeps its choices. An edited copy or a different managed version has separate choices; enabling signed rules does not change them.

If a saved member disappears, startup stops instead of silently switching to another route. While disconnected, **清除手选节点** removes all saved choices for this source after confirmation. The next connection uses the profile defaults, which may include direct access. If the profile or choices changed during confirmation, review them again before clearing.

## Local certificate

Under **设置 → 本机证书**, select **刷新状态** to review the full SHA-256 fingerprint, key protection and identity checks. Do not trust the certificate if either check fails. Creating or replacing a revoked certificate requires confirmation and does not install it, enable interception or grant access to traffic. The local certificate is separate from profile sync.

Both the creation result and a fresh status check must confirm the same new fingerprint, a protected key and a valid identity. **创建未确认** means at least one check failed. Do not trust that certificate. You can still review and revoke the matching identity. If the fingerprint changed, refresh before starting another review.

Before selecting **确认撤销**, compare the entire fingerprint. Revocation does not remove trust previously granted in Windows.

Confirm within 60 seconds. If the window loses focus, you switch pages or the operation waits too long to start, select **刷新状态** and review the identity again.

## Per-user proxy ownership

**Enable user proxy** opens a confirmation displaying the bound endpoint. The guard snapshots the current user’s default WinINet LAN flags and exact server string, including protocol-specific mappings. It writes a current-user DPAPI recovery record before setting those two options. The PAC URL, bypass list and dial-up entries remain outside the write set. The scope excludes WinHTTP, TUN, services and machine proxy policy.

**Restore user proxy** leaves the local listener running. The guard also restores on pipe closure or child exit. Following a power loss the next ordinary launch attempts recovery. It compares the current values with its recorded pair before restoring, verifies the result, and retains the journal on failure. If another program changed the options, inspect Windows **Settings → Network & internet → Proxy**. To keep an intentional external configuration, first verify that it no longer uses the ClashNext listener, then archive `%LOCALAPPDATA%\ClashNext\WinInet\lease.dpapi` and retry. Keep the file private to the account.

If the tray or overview shows **等待恢复**, check Windows proxy settings and choose **恢复系统代理…**. Cancel keeps the recovery record. Confirming checks the result again after Windows has notified applications. It does not start a connection or change your next connection preference. After an unexpected exit, use **重试连接** only once recovery has finished.

## Optional Wintun dual-stack takeover

No driver ships in the portable ZIP. An administrator must provision the AMD64 `wintun.dll` from WireGuard's official Wintun 0.14.1 distribution and its independently reviewed DLL SHA-256 (64 hex characters, ASCII) as `%SystemRoot%\System32\wintun.dll` and `%SystemRoot%\System32\ClashNext-Wintun.sha256`. Protect both files with administrator-only write permissions. The client requires elevation, an exact digest and a valid WireGuard LLC Authenticode signature. No auto-elevation, application-directory DLL or network installer is used. Only elevate a trusted, access-controlled installation, never an unreviewed portable build. The CI catalog does not provide production publisher trust.

Restore the WinINet lease first and select a reviewed profile with DNS enabled. The session-only Wintun confirmation restarts the kernel. Both IPv4 and IPv6 must have stable Ethernet or Wi-Fi gateways, which may be on different interfaces. Before creating the adapter the client records the selected interface and default gateway for each family. Protected sockets use `IP_UNICAST_IF` (network order) or `IPV6_UNICAST_IF` (host order), with readback. Missing or ambiguous egress, conflicting routes, invalid DNS or a failed socket binding are errors, not permission to retry unprotected.

The temporary adapter uses `192.0.2.2/32` and `2001:2:0:1::2/128`. A saved `tun.mtu` (1280–9000) applies to both address families and the packet engine on the next confirmed TUN start. Without a local override Windows uses 1500. A mismatch stops the session.

It adds `0.0.0.0/1`, `128.0.0.0/1`, `::/1` and `8000::/1` without changing existing defaults. It reserves two host routes (`192.0.2.123/32`, `2001:db8::123/128`) for DNS and sets those servers on the new adapter only. Keep custom Fake-IP ranges clear of these addresses. Captured UDP and TCP port 53 use the profile's TUN resolver, including saved DNS overrides, bootstrap policy and Fake-IP mappings. The DNS IPv6 preference controls AAAA answers, not whether IPv6 traffic is captured.

This is not a leak-proof VPN or kill switch. Other more-specific routes, Windows multi-interface DNS selection, cached answers and application-managed encrypted DNS can bypass the interceptor. Each snapshot checks both original gateways, interface identities, preferred addresses, installed routes, DNS, counters and live controller. Failed startup or validation tears down the session; there is no automatic direct retry. Normal teardown clears the temporary adapter's DNS and removes owned rows before closing stdin. Killing the UI closes the job and terminates the adapter owner. Forced cleanup depends on Windows releasing the software device; verify that the adapter and its routes disappeared before retrying. No physical adapter, default route or proxy setting needs to be rewritten to restore service.

### Actions-only driver regression

The normal job checks unprivileged denial and Winsock interface selection without installing Wintun. For real-device evidence dispatch **Windows Client** with `isolated_wintun` on a reviewed revision. Set repository variables `WINTUN_ZIP_SHA256` and `WINTUN_AMD64_SHA256` from separately verified release material first. Missing pins, signing trust, elevation or a disposable GitHub-hosted VM block this step. A skipped step is **not** a device pass.

The sandbox permits only the two DNS host routes, never installs split defaults or configures Windows DNS, and denies protected outbound sockets. An IPv6 uplink is not required for these local checks. On both families the verifier runs a TCP handshake under REJECT and checks a locally synthesized UDP DNS reply (A and AAAA). The script checks packet counts, WinINet exclusion, unchanged default/split routes, pre-existing DNS and proxy settings, child exit and adapter/address/route removal. Inspect all three summary records: normal stop, loss of the IPv6 test route, and owner kill. No CI path exercises production `/1` routing, production adapter DNS settings or real Internet egress.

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
