# ClashNext for Linux

In 设置 → 本机证书, choose 刷新证书状态 to inspect the local certificate. Creating or revoking requires a separate confirmation; cancel to leave the certificate unchanged. Creation neither installs nor activates it. The creation response and the next status check must both confirm the same new fingerprint, a protected key and a valid identity. If **创建未确认** or a protection warning appears, do not trust the certificate. Check the entire fingerprint before revoking it. If the identity changed, refresh and review it again.

Confirm within 60 seconds. Switching pages or losing window focus invalidates the review. Refresh before trying again; a queued change cannot use an expired approval.

Revoking a certificate here does not remove trust from the system or browsers. Keep the private `clashnext-certificates` directory under `$XDG_STATE_HOME` (default `~/.local/state`) out of backups and sync jobs.

In **节点转换 → 处理链** (also available with `--node-convert`), choose an operation to add it, then select a numbered step to edit, move or delete it. Conditions match together; source numbers start at 1. After merging and filtering local node lists, the enabled chain runs in order instead of the ordinary sort option. Use 停用 to keep the draft without applying it. Return to the converter and preview the per-step counts before confirming a new plaintext export. Editing requires a new preview.

Enter a private name and choose 新建保存 to save just the steps, never the node lists. 载入启用 replaces the draft by name; it does not export anything. Names cannot overwrite existing files. Keep `clashnext-node-recipes` under `$XDG_STATE_HOME` (default `~/.local/state`) private and out of sync jobs. Recipes are limited to 32 built-in steps and 64 KiB. They cannot run code or fetch subscriptions.

Opening the managed source or field editor rereads the saved profile without changing the active session. A missing or invalid document blocks editing. If the file changes while a draft is open, saving refuses to overwrite it. Discard the draft and reopen the editor to review the replacement.

If a managed save succeeds but the kernel rejects it, the previous session stays active. Choose 重试应用 to retry the reviewed version, 恢复上次生效版 to undo the save on disk, or 保留文件并关闭 to keep it for later. Restoring requires both the rejected file and the checkpoint for this session to be unchanged. It verifies both files after writing and does not reload the kernel.

The iced window runs its own loopback HTTP/SOCKS listener. 总览 (Alt+1) shows the bound address, real traffic history and the compiled CNRB image size. The exit dial counts today's uploads and downloads, including closed connections. Only measured countries count as known; traffic without a measurement, including direct traffic, is marked 出口未确认. The center also shows how many nodes are currently verified. 流量 shows hourly totals, the available days in the last week, and today's breakdown by policy, actual node and observed exit. The time range starts at the first sample for that local day. A dashed box means **未采样** (no sample), a thin line means **未到** (future), and a thick baseline means a measured zero. Select a recorded day by click or Enter. Its readings follow that date when earlier records are restored. Running totals cover the current runtime.

To disconnect, use the switch below the dial and confirm; Escape cancels. Disconnecting closes the listener and its sessions. Start uses the current merged mixed-port unless an explicit loopback --listen overrides it. Port 0 requests a fresh automatic allocation on each start. A busy fixed port fails without fallback. Changing ports during a session requires a reconnect. The bundled policy rejects traffic until you select a different member or apply a profile. Use `--listen 127.0.0.1:PORT` or `--profile PATH` to change the startup listener or profile.

In **节点**, **延迟排序** shows measured end-to-end latency first. Timeouts and unmeasured nodes follow. **出口地图** keeps verified mismatches first. A region code such as `JP` matches an unambiguous region in the node name or a current exit observation. A name alone never establishes an exit.

规则 → 查看请求 filters live connections and any already authorized summaries by the recorded rule number. Counts cover the current rule set and can exceed the records still available. The filter does not enable recording. DNS counts each query by its route and final outcome; “—” marks an inapplicable combination. 清空缓存 clears upstream state, not Fake-IP mappings. 节点 distinguishes handshake and end-to-end latency, connection success EWMA, disconnect counts and exit checks. 诊断 → 导出报告 saves check results and line counts to a private file in your home directory without addresses, node names or request details.

策略 (Alt+2) selects the routing mode and policy group, searches nodes and sorts measured latency. Enter an HTTP(S) probe URL to collect handshake and end-to-end timings. An optional exit observation endpoint can supply IP and ASN. 请求 (Alt+3) displays live connections and their recorded routes. 配置文件 (Alt+4) previews a Clash YAML, Surge `.conf` or sing-box `.json` against the active profile using the v2 diff. Apply loads exactly the previewed bytes. 追踪 (Alt+5) traces current policy and inspects the DNS/Fake-IP pool. 设置 (Alt+6) controls appearance and the separate systemd user service.

Disconnect and scroll to 配置 → 手动同步 for WebDAV or S3. Enter the HTTPS file URL and username, or the S3 region, bucket, key and optional endpoint. Use a separate encryption password. Credentials are cleared when leaving 配置. 推送当前原文 uploads the **applied** Clash YAML, not the path being typed, local overrides or module output. Use an explicit rule list and no embedded credentials; comments are included. The built-in startup configuration is not an upload source.

To transfer local overrides instead of a profile, choose **选择偏好** while disconnected. Start with a **separate** target and select the keys you want. Only saved overrides can be exported; inherited settings can be pinned by importing. **预览导出** and **预览导入** show the old and proposed values before confirmation. Changes apply to this window and the local settings file, not the source, profile checkpoint or an already running service. **撤销导入** restores the previous values without the original media or password while the window still has the same configuration and unchanged settings. Leaving the form clears the target and credentials.

For a WebDAV or S3 preference update, select the same set of keys as the existing object. After a conditional upload the client checks the ciphertext and strong version again. If access is denied or the upload cannot be confirmed, authorize again and use **预览导出** first: the provider may already have accepted the write. A matching copy needs no second upload. Changing the selection or cancelling a remote review clears the account and both passwords.

For a removable drive or a folder managed by your own storage provider, select **加密文件**. Enter an absolute `.cns` path in an existing directory and a separate backup password. **新建加密备份** creates a new `CNS1` file containing only the applied Clash YAML. It never replaces a file. Use a new name for each backup. Wait for the provider to finish copying the file before opening it on another device. Symbolic links and multiply linked files are not accepted.

If the backup or local settings folder is replaced after previewing a preference import or export, review it again, even if the new folder has the same path and the file contents match. Offline undo does not require the backup drive, but it does require the original settings folder and the saved version.

**打开并审阅** accepts a `.cns` extension in any letter case. It authenticates the backup (up to 8 MiB of YAML) and shows the differences. **确认采用此版本** checks the file again before switching the disconnected session. A changed file, invalid password or cancellation leaves the session unchanged. To open the last confirmed local copy or undo a restore, enter the same path without a password; the original drive need not be connected.

When reviewing a download or restoring a copy, compare **原文模式** with **本机预览**. Local overrides can change the mode or port that would take effect. The summary distinguishes rule edits from reordering, including repeated lines with the same total count. Saved choices are labeled **加密文件** for a backup and **同步副本** for WebDAV or S3. They stay on this device. **技术详情** shows fingerprints and comparison totals without paths, rule text or node names. Closing this view does not apply the candidate. If you change the destination, WebDAV username or S3 Access Key ID, enter both passwords again.

On another device, start with the built-in configuration and choose 拉取并审阅. Check the destination, hashes, routing and settings before 确认采用此版本. Confirmation reads the remote object again. If its strong ETag or encrypted contents changed, the object disappeared or the read failed, the current session, baseline and rollback copy stay unchanged. Pull again to review the latest version. 保留当前配置 discards the review without a second request.

Adoption switches the disconnected window and retains plaintext copies under `${XDG_CONFIG_HOME:-$HOME/.config}/clashnext/sync`; it does not overwrite the original file. On conflict use 只读对照远端; save local edits separately before opening the remote version on a fresh device. No force push or automatic merge is offered. After a network failure check the status before repeating a push. To reopen or undo offline, enter the same target options (including WebDAV username), then 审阅本机副本 or 审阅离线回退. Confirming undo leaves the remote version and baseline alone; the restored bytes count as a local edit.

In 配置 → 管理订阅, add up to 16 full Clash YAML subscriptions with explicit routing rules. Use a canonical public HTTPS address on port 443 (query tokens allowed, no user information, fragment or redirects). 刷新订阅 fetches at most 8 MiB without cookies or system proxy settings. 自动更新 is off by default for each source. When enabled it checks while the window has focus, immediately if never refreshed and then at most once per hour. Downloads run one at a time and only produce candidates. Retry manually after a failure.

Disconnect the window listener to review a candidate, switch to a confirmed version or roll back with 审阅回退. Check the policy and saved choices, then choose 确认切换. This does not reconnect, edit the managed document or grant system proxy or TUN access. The URL, automatic update choice and pending candidate stay in window memory only. Without keyring integration, re-enter the exact address after restarting to recover the two most recently confirmed versions, even offline. These copies are **plaintext** in the private `${XDG_CONFIG_HOME:-$HOME/.config}/clashnext/subscriptions` directory. 移除订阅 deletes its copies, not the running session, separate group choices or module library.

In **测试 → 本次定期测速**, review the current connection and choose 开启定期测速, then 确认本次开启. The subscription screen offers the same controls. The grant applies to the current Mixed listener (local port or system proxy) or to the current per-user TUN worker, never both. Only trust profiles whose probe addresses you accept: URL-Test, Fallback, LoadBalance and Smart groups can contact third-party or LAN destinations immediately. The next round starts 300 seconds after the previous round finishes. Check the reported state on this screen and use 停止定期测速 to cancel, including a pending probe. Stop local probes before switching to TUN. Disconnecting, leaving the worker or successfully reloading the profile ends its grant; new connections start without it.

In 连接 → 请求摘要, choose 开启请求摘要 and confirm only for traffic you are authorized to inspect. Recording is off by default. It applies to the running loopback Mixed listener or, while 增强模式 is active, only to that worker session. It never starts TUN or decrypts HTTPS. The newest 64 summaries stay in memory without URLs, headers, body or policy names. Filter by HTTP/HTTPS and status; 未观测 means there is no HTTP status, not necessarily a failure. 详情 shows HTTP error reasons or an explicitly observed transport failure, connection bytes and the anonymous route, exit first. 停止并清空 clears the summaries and filters. Reconnecting, changing takeover, applying a profile or restarting requires fresh consent. Upgrade the GUI and TUN worker together.

In DNS or 追踪 → DNS 查询与 Fake-IP, select A or AAAA and enter a domain, or select Fake-IP 反查 and enter an address. Queries use the window’s active DNS policy or, in 增强模式, the worker’s policy and mapping pool. Real addresses and existing Fake-IP mappings are shown separately, with the source, elapsed time and TTL when available. Reverse lookup only checks the pool. Queries never create mappings, change system DNS or fall back to the desktop resolver. The mapping preview under 路由模拟 always refers to the local listener. Update the desktop and TUN worker together.

Choose **网络增强** next to the connection switch in 总览, in the tray’s page menu or from DNS or 诊断. Use 接管方式 for local port, desktop system proxy or the optional per-user TUN service. 嗅探与覆写 opens the sniffer and TUN overrides; DNS 设置 opens the DNS editor. The settings shortcuts use the same editors. Disconnect before editing. **当前 DNS** and 嗅探 describe the connected kernel, not the profile or the existence of a Fake-IP pool. 未启用 means DNS is off; 未确认 means there is no confirmed reading. 下次启动 shows the saved or inherited choices. 待重启 marks a difference from the live reading. A separate headless service reads changes on restart.

**DNS** shows resolver results, queries and cache controls. **打开覆写** goes directly to DNS 设置. Changing a DNS response mode does not change the routing policy or authorize takeover.

In **测试 → 主动测试**, choose 直连, 全部节点 or 选择节点. **策略 → 测试本组** uses distinct current members of the expanded group. Enter an HTTP(S) test URL. To check the exit, choose 检查出口 and provide a service that returns a plain IP address. Review the destination and scope before confirming: these are real requests and the services can see the exit address. Tests run on the window listener or the current enhanced-mode worker, not both. A batch accepts up to 256 nodes and a group request up to 4096 bytes. Leaving the page does not stop a confirmed job. Return to 主动测试 to check progress, stop it or clear the results. Changing to TUN ends the local test.

**显示出口** reveals private readings. After completion or cancellation with at least one result, **脱敏报告** previews only counts, numbered outcomes, timings and exit-check flags. Enter an absolute path in a private directory and confirm to create a new JSON file without overwriting. Clearing results or ending the session invalidates export. **节点路径** shows available observations only. The window does not request raw-socket privileges. Use 连接路由 for actual routing decisions or 路由模拟 to test a rule against the local policy.

**测试** also offers an isolated DNS self-test. Choose Fake-IP or Redir-Host and select 开始测试. This works offline, never captures packets and does not test the active configuration or exit. For other tests, 节点测速 opens latency measurements and 路由模拟 opens the policy lookup. Neither link starts a test by itself.

**抓包 → 当前 TUN 抓包** uses only the existing enhanced-mode session. Opening it checks status; it does not start TUN or recording. Enter one numeric peer IP and port (1–65535), choose TCP or UDP and a direction (出站: host to engine, 入站: return path, 双向: both). Select 审阅抓包范围 and then 确认开始抓包 only for traffic you are authorized to record. The PCAP contains sensitive addresses and ports in fixed IP and transport headers, not bodies or TLS plaintext. Unsupported headers and some busy samples may be skipped. Recording ends at 60 seconds or 256 packets, whichever comes first, or when you choose 停止抓包. A stopped, nonempty recording can be saved. 清除抓包, leaving this page or ending the session discards unsaved data. A changed session requires fresh approval.

**抓包 → 打开隔离样例** works without enhanced mode. Choose a DNS mode and select 抓取样例 to capture only that isolated request and response. This is not live traffic. 清除, Escape, changing mode or leaving the sample discards it. For either capture, enter an absolute path to a new file in a private local directory and select 确认导出. Existing files are never overwritten. Clearing a recording does not delete previously saved files.

The default appearance follows the desktop portal via `gdbus` and falls back to light when unavailable. Select light or dark in 设置, or launch with `--dark`. The native tray uses Ayatana StatusNotifierItem via the distribution’s `/usr/bin/python3`, PyGObject and GTK 3. On Ubuntu install `python3-gi gir1.2-ayatanaappindicator3-0.1 fonts-noto-cjk libglib2.0-bin`. KDE Plasma supplies a tray host. GNOME needs the AppIndicator extension enabled. Tray commands restore the window, open any available page, switch modes, control the user service or quit. Closing the window exits the application. Headless mode starts neither GTK nor iced.

In 配置, **原文对照** compares the two labeled sources, including comments, CRLF and the final newline. It shows the old and new line totals, then the first differing line (starting at 1) and the span on each side. A span includes unchanged lines between edits. An insertion has a zero-length old span; a deletion has a zero-length new span.

Disconnect before editing. **恢复原文** resets the whole text draft to the version you opened, even after a paste. **撤销输入** clears a pending field or setting. Both invalidate the preview without writing a file or changing the session. Compare again before confirming, or choose **放弃编辑** to close the draft and reconnect. If a managed file changed elsewhere, discard and reopen to see the newer version.

While disconnected, choose 配置 → 编辑规则列表 for a Clash block list or an explicit empty list. Select a numbered row to move or delete it. Enter a rule to insert before the selection, append, or replace it. The editor keeps up to 16 undo steps. Changes stay in the draft until you compare and confirm; use source editing for flow-style or ambiguous YAML.

配置 → 本地模块 opens a private collection for the selected Clash profile while disconnected. Paste a local module and optional argument pairs such as `[["policy","DIRECT"]]`. Import starts disabled. To replace an entry, enter its complete new text and arguments before choosing 替换. Review the resulting order, conflicts and deferred counts, then confirm. Later entries have higher priority. 回滚模块库 restores the preceding collection. Only rules and Hosts contribute to the candidate; scripts, rewrites and MITM do not run. 生成离线候选 requires its own confirmation, then compare and explicitly apply the result. File and subscription sources stay untouched; only managed profiles offer saving. Keep the collection private because it contains the module text and arguments.

For a manual download, choose 远程添加 or an entry’s 远程更新. Enter a canonical HTTPS URL (public domain, port 443, no credentials, query or fragment, at most 8192 UTF-8 bytes) and the complete replacement arguments. Leaving them blank clears overrides. 下载并预览 fetches once. Check the domain, full SHA-256, conflicts and enabled state. Confirmation downloads again and requires the same reviewed content. A new entry starts disabled; updating keeps its enabled state. The address is not saved for reuse. There is no automatic refresh, live activation, script or MITM grant. 回滚模块库 works offline.

In 本地模块 → 重写检查, review the Map Local, URL, header and body rule counts for saved, enabled modules only. 试匹配 accepts one HTTP(S) URL without credentials (up to 8192 UTF-8 bytes). The offline result shows the action, zero-based rule index when applicable, and status code or eligible header and body counts. It sends no traffic, reads no mapped file, grants no HTTPS interception and does not activate any changes. Returning to the library discards the test input and result.

While the local Mixed listener is running with a Clash profile, open 配置 and scroll to 本次重写. Choose 审阅本次重写 to check the saved, enabled modules for the **running** source, then 确认本次启用 only for traffic you own or are authorized to modify. This affects cleartext HTTP/1.x through this loopback listener only. It does not decrypt HTTPS, change TUN traffic or read mapped files. 刷新命中数 reads actual hits; 撤销本次重写 stops rewriting without changing the library. A changed library needs a new review and confirmation. Failed reloads leave the previous snapshot running. Stopping the listener, applying a different profile or restarting ends authorization.

## Local overrides

Disconnect the window listener and open 设置 → 运行覆写. Edit the mixed port (1–65535), log level, sniffer, TLS/HTTP protocols, excluded domains (JSON array, `[]` clears the list), TUN MTU (1280–9000) or routing switches. Choose 校验并预览, then 保存覆写. 跟随订阅 previews removing just that key. 重新读取 reloads the saved overrides; discard a conflicting draft first. Reconnect to use the new listener and sniffer. The log level does not change Linux logging.

增强模式 requires `tun.auto-route`, `tun.auto-detect-interface` and `tun.strict-route` to be on after applying local overrides to the profile. All three default to on. You can save an off value and use the local Mixed listener, but enhanced mode will not start. Enable the named switch in 运行覆写 or correct the source and inherit it. These settings do not grant permission, bypass system checks or provide a kill switch.

In 局域网访问, choose 仅本机 and confirm 保存覆写 to keep the proxy on loopback even when a subscription requests LAN access. The window and headless service share this preference; the subscription stays unchanged. If the profile requests LAN access at startup, the window opens 运行覆写 without starting a listener. Choose 仅本机 to preview the change. Minimizing and restoring the window keeps the warning or preview visible without saving anything. Only 保存并重新启动 applies the change. The headless service refuses to start until the profile or preference changes.

跟随订阅 removes the preference after confirmation. If the current subscription requests LAN access, the preview explains why it cannot start and keeps the existing preference. Switch to a loopback-only profile before removing it.

设置 → 接管偏好 remembers a choice independently of the active session. Restarting the window or service never enables system proxy or TUN. Activate them separately and confirm in the window. System proxy requires an actual `127.0.0.1` listener.

In **网络增强 → 内核故障阻断**, confirm 开启故障阻断 to arm the current kernel or 关闭故障阻断 to disarm it while on standby. 诊断 and 设置 → 接管方式 show the same reading. **故障阻断关闭** means off, **故障阻断待命** means armed, and **内核已阻断** means even DIRECT is blocked by this runtime, although the local port can still be listening. Resolve the fault before confirming 解除阻断. This restores traffic and keeps the guard armed; it does not resume probes. **阻断状态未确认** is not an all-clear. During enhanced mode these controls belong to the TUN worker, not the separate window listener. The guard is not an OS firewall and supplies no system-wide protection after disconnect or exit. Upgrade the desktop and worker together; an older worker can lack session controls.

## Routing preferences

The window, tray menu and 快捷控制 share one application-wide `mode` in `${XDG_CONFIG_HOME:-$HOME/.config}/clashnext/dns-overrides.json`. Outside enhanced mode, the three mode switches save and apply the choice. During 增强模式 they switch temporarily; use 保存规则, 保存全局 or 保存直连 in 策略 or the tray to persist a choice. 跟随订阅 removes only `mode` and reapplies the active profile’s own mode. The source profile and unrelated preferences are not changed. A separate running headless service reads saved changes on restart.

当前 is the runtime mode; 已保存 shows the last confirmed preference. During enhanced mode the local listener mirrors a switch only after the worker replies with the requested mode. If application fails after saving, use 重新读取 to retry or 撤销 to restore the previous preference. Both saving and undo reject stale file versions. After an external edit, 重新读取 adopts a mode-only change without writing; restart the application if other settings also changed. The worker never receives a preferences path or permission to write preferences.

Selecting a member in 策略 is temporary. Choose 保存当前组 and confirm to remember just that group. 当前 and 已保存 may differ. A refresh of the same source keeps temporary choices; switching sources restores only the destination’s saved choices. The built-in profile, teaching sample, managed document, individual file paths and sync targets have separate identities, even when their contents match. Edits to a session-only copy do not save choices.

If a saved group or member disappears, the window stays disconnected and the headless service refuses to start. Open the same source in the window. While disconnected, use 策略 or 设置 → 策略组手选 to reload the saved choices or confirm clearing just that source. For a blocked incoming profile, use 清除预览来源手选 before applying the preview. Clearing restores profile defaults, which may include direct routing. Choices are stored locally, outside the profile and DNS preferences; the TUN worker receives only the current selections.

## Install the headless user service

From the extracted package, run the following under the intended user account. The `install` of the default profile is only needed on first setup.

```sh
install -Dm755 clashnext-linux "$HOME/.local/bin/clashnext-linux"
config=${XDG_CONFIG_HOME:-$HOME/.config}
install -Dm644 clashnext.service "$config/systemd/user/clashnext.service"
test -e "$config/clashnext/profile.yaml" || install -Dm600 default.yaml "$config/clashnext/profile.yaml"
systemctl --user daemon-reload
systemctl --user enable --now clashnext.service
systemctl --user status clashnext.service
```

The unit starts `--headless` on `127.0.0.1` using the merged mixed port (default 7890) and reads the user’s `clashnext/profile.yaml`. Its journal entry records the mode and listener from the startup v2 snapshot. SIGTERM closes the listener and sessions. 设置 shows the queried systemd state with Start, Stop, and Refresh controls. For service logs use `journalctl --user -u clashnext.service`. To remove it from login startup, run `systemctl --user disable --now clashnext.service`.

## Optional per-user TUN (增强模式)

Upgrade the desktop and the system TUN worker together. The private socket now
uses `CNT4` for per-session request controls; mismatched versions refuse to connect.
Request summaries start off, are kept in memory only, and are cleared on stop.

Use a verified package on Ubuntu 24.04 with systemd, `/usr/sbin/ip` (iproute2), IPv6 and `/dev/net/tun`. Install the **system** units separately from the user service. From the extracted package, as the intended desktop user:

```sh
sudo groupadd --system --force clashnext-tun
sudo usermod -aG clashnext-tun "$(id -un)"
sudo install -o root -g root -Dm755 clashnext-linux /usr/libexec/clashnext-linux
sudo install -o root -g root -m644 clashnext-tun.socket clashnext-tun@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now clashnext-tun.socket
```

Log out and back in to refresh group membership. Never run the GUI as root or grant the executable file capabilities. Only grant the group to trusted users: **any process** with socket access can submit a profile and request routing for its own UID without the GUI. One machine-wide session is allowed. The root-owned `0660` socket activates a separate `cnxtun` dynamic user with `CAP_NET_ADMIN`; leave this account name reserved. The worker derives the requesting UID from `SO_PEERCRED` and rejects root and its own UID. It receives the active profile (including any credentials) over the local socket, not a path or command line. Upgrade the worker and GUI together.

Enhanced mode requires `/usr/sbin/nft` with JSON output, atomic inet NAT, conntrack zones and table handles. Only TCP/UDP queries that the initiating UID sends directly to port 53 on `127.0.0.0/8` (including `127.0.0.53`) or `::1` are redirected to the session's loopback DNS service. Other users keep their normal DNS path even if they reuse a client's UDP source port. The session's private DNS ports are not available to other users.

**IPC is different:** an application can ask a system service such as systemd-resolved to resolve a name over D-Bus or a Unix socket. The service issues the subsequent network query under its own UID, so it can bypass the profile's DNS policy. Enhanced mode does not change system resolver settings or capture another UID to cover this case. Application-encrypted DNS is not decoded by these rules either.

The worker periodically checks the entire session table, including the private-port guards. A missing or changed rule ends the session even while the desktop is idle. Checks are periodic, not a kill switch. Normal shutdown and systemd crash cleanup use the private journal to remove the session table, leaving unrelated tables and same-name replacements intact.

With the window listener running, choose 增强模式 in 网络增强 → 接管方式, 设置 → 接管方式 or from the tray, then confirm. The Linux `cn takeover local-port`, `cn takeover system-proxy` and `cn takeover tun` commands correspond to F3/F4/F5 in the CUI and TUI. They send requests to the same user's local window via `$XDG_RUNTIME_DIR`, never to a remote controller. A successful request is not proof of activation. System proxy and TUN require confirmation in the window. Switching to TUN first releases the app's desktop proxy settings. The window reports readiness only after receiving the live dual-stack worker snapshot. On failure, inspect the status note; the local listener remains available. While active, traffic and connections describe the worker, not the separate loopback listener. Switch back to 仅本地端口 before editing the profile or testing individual nodes. Automatic group probes instead require separate consent in 测试 for this worker session.

When leaving enhanced mode, the window waits for the worker to confirm that both routing tables, the adapter and the DNS redirect have been released. If it shows 增强模式退出未确认, check the service and choose 核对退出. This does not resume a previous request for system proxy. If another application changes some proxy settings while others still point at the listener, correct those settings first, then choose 重试恢复. On startup the window does not bind the old port until recovery is resolved and you explicitly connect. ClashNext leaves external edits in place.

Only one window sharing the same state directory can take over at a time. If another window is using the system proxy, disconnect it there before choosing 重试恢复. Opening a second window or retrying recovery in it does not remove the first window's proxy. After a crash the next window can recover the saved settings.

The nonpersistent `cnxt0` adapter uses `192.0.2.2/32`, `2001:2:0:1::2/128` and MTU 1500 unless a local MTU override is saved. The next confirmed session uses that override for both the adapter and packet engine. Both address families must be available. The worker checks for address, policy and table conflicts before adding per-UID rules (priority 10901, table 40901, protocol 221) and verifies route lookups for both families. It does not replace the main default route. Reserve these slots; do not run another VPN or change routing policy during the session. The worker's different UID bypasses interception. The local routing table still handles local addresses, including loopback DNS stubs. Traffic generated by other UIDs (including system resolvers) is outside the scope. The packet engine handles unfragmented TCP/UDP; intercepted DNS requires enabled, valid profile DNS. This is not a kill switch or a system DNS replacement.

Selecting local mode, stopping the listener, quitting or losing the control connection ends the lease. Closing the TUN descriptor removes its routes; per-family UID markers in the private runtime directory allow `ExecStopPost` to retry exact rule removal even after SIGKILL. Normal system routing resumes, including after a worker failure. For diagnostics use `sudo journalctl -b -u 'clashnext-tun@*.service'`, `ip link show cnxt0`, `ip -4 -d rule show pref 10901` and `ip -6 -d rule show pref 10901`. Do not flush shared tables. To disable and stop active instances use `sudo systemctl disable --now clashnext-tun.socket`. Remove the two system units and `/usr/libexec/clashnext-linux` only after shutdown, reload systemd and revoke group membership as needed.

`ci/tun_netns.py` runs only in Linux Actions. Temporary systemd units use `NetworkNamespacePath` and a private veth pair to an echo and DNS peer, with no external uplink. The check requires real TUN access and verifies authorization, invalid frames, initial policy, IPv4/IPv6 TCP and UDP echo and rejection, mode changes, disconnect and SIGKILL recovery. Isolated DNS fixtures check upstream selection, cross-UID source port reuse and private port isolation. Fault cases delete a guard, redirect a rule to the wrong port, remove the table or replace it under the same name, then check session failure, restored routing and preservation of foreign rules. The check does not exercise a real desktop's system proxy, resolver IPC or the public Internet.

## Build and verify a package

Install `python3-fonttools` for the system Python before building. It produces the bundled Saira display face from the shared font; running the installed client does not require FontTools.

Use Ubuntu 24.04 x86-64. The toolchain and native prerequisites are recorded in `.github/workflows/linux-client.yml`. From `apps/linux`, set `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` in the environment and run `cargo +stable generate-lockfile` and `cargo +stable update -p idna_adapter --precise 1.2.0`. Then run `cargo +1.82.0 build --release --locked`. To replay an artifact's dependency graph, copy its `Cargo.lock` into `apps/linux` and start at the locked build.

CI runs the user unit, negotiates SOCKS5 and verifies its default rejection. It launches the built window under Xvfb, checks both backgrounds in rendered PNGs, and uploads both captures. `package.sh BINARY THIRD_PARTY.txt OUTPUT_DIRECTORY` uses the source revision timestamp in `SOURCE_DATE_EPOCH`, an external RSA `SIGN_KEY`, and the matching public `SIGN_CERT`. CI generates a temporary self-signed certificate and compares two independent packagings of the same binary, lockfile, inventory and signing inputs byte-for-byte.

Authenticate the signer fingerprint through a trusted channel before accepting a self-signed release. From the downloaded artifact directory, verify the signed SHA-256 manifest, then unpack the checked archive.

```bash
openssl x509 -in signer.pem -noout -fingerprint -sha256
openssl verify -check_ss_sig -CAfile signer.pem signer.pem
openssl dgst -sha256 -verify <(openssl x509 -in signer.pem -pubkey -noout) -signature SHA256SUMS.sig SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf clashnext-linux-x86_64.tar.gz
```
