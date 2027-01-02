# Client Contract Specification (offline v1, runtime v3)

`crates/cn-client` defines the shared JSON contract consumed by `bins/cn` (`cn profile inspect`, `cn profile diff`, `cn rules explain`, `cn trace`, `cn status`, `cn mode`, `cn groups`, `cn nodes`, `cn connections`, `cn traffic`, and `cn latency`), terminal/desktop controllers, and native host clients (`crates/cn-ffi`, `apps/apple`, and `apps/android`).

Use cn dns query NAME --http-controller ADDR --secret TOKEN --type A|AAAA
for active-policy diagnostics, or supply a mapped IP with --type reverse.
An explicit --resolver IP:PORT is mutually exclusive with the live controller.
Authenticated POST /v2/dns/query accepts only name and type (A, AAAA or reverse).
It uses the attached DNS policy and never accepts a client-selected upstream.
Real addresses and an existing same-family Fake-IP are separate; reverse reads
the current mapping without creating or refreshing one. A blocked AAAA reports
blocked before any lookup. No records and local answers have no upstream TTL.
DNS unavailable, timeout and resolution failure are distinct from an empty list.

`cn doctor --dns-name NAME` reports the route selected after resolving aliases.
`local` has a null `configured_transport`; `nameserver_policy` uses the matching
resolver's transport. Network routes report `udp_tcp`, `tls`, `https`, `quic`
or `h3` even when a selected upstream fails. The report omits endpoint addresses.

Authenticated GET /v2/dns/cache reports IPv4 and IPv6 Fake-IP usage and capacity.
Use `cn dns cache --http-controller ADDR --secret TOKEN` to inspect it. Pass
`--clear-upstreams` to clear. CUI and TUI use F10 with the authenticated HTTP
controller: review both pool counts, then press `y` to clear or Esc to cancel.
The control socket alone cannot clear the cache. In Windows, select **清空上游 DNS 缓存**
on the DNS page and confirm for the current connection. Only an explicit clear
sends a bodyless POST `/v2/dns/cache/clear-upstreams`.
It retires bootstrap answers and pooled upstream sessions, retaining existing
Fake-IP mappings. Neither operation lists hostnames or changes saved settings.

### Offline rewrite review

`cn rewrite inspect --module FILE` validates Surge or Egern modules with the proxy's compiler and reports counts by section. Repeat `--module` in priority order (last first); file-backed Map Local needs `--map-local-dir DIR`. No listener is started and no request is sent.

`cn rewrite test --module FILE` also reads one absolute HTTP(S) URL from stdin (up to 8192 UTF-8 bytes, optional LF or CRLF, no credentials). The report uses `origin: offline_profile` and `applied: false`. A Map Local, redirect or synthetic response ends the preview. Otherwise `eligible` lists the matching request header, response header and body rule indices after applicable retargeting. Indices are zero-based in each merged section. These are URL matches only, not evidence that a header or body was changed. Neither operation prints module contents, addresses or file paths.

The private module library below accepts `{"op":"rewrite_inspect"}` and
`{"op":"rewrite_test","url":"https://a.test/local"}` through the same stdin
or C ABI operation input. Do not supply a write token or an output file.
`rewrite_inspect` can include a `revision` field from the exact `{"op":"list"}`
request to check the reviewed library and profile under the same lock. Results
use the same offline report as `cn rewrite`, counting only enabled modules
and using their saved arguments. Later entries take priority. The report
contains no library rows, revision, URL, paths, rule text or response bytes.
A test URL must be a single absolute HTTP(S) URL without credentials or
whitespace, at most 8192 UTF-8 bytes. The library rejects file-backed maps
and more than 256 enabled rewrite rules. Neither action changes the library,
starts a request, enables interception or grants access to files.

### Live network controls

Open **网络增强** or use `cn network --http-controller ADDR --secret TOKEN status` for the current runtime. The CLI host must explicitly grant `--allow-network-control` with `--http-controller` and `--controller-secret`. A profile secret, capture permission and `--persist-mode` alone do not grant access. With both persistence and network control enabled, `saved_settings` reports only DNS enablement, DNS mode and sniffing with their source; null means unavailable. These are not live readings.

After reviewing the current state, replace `status` with `arm`, `disarm`, `reset`, `start` or `stop` and supply `--revision REV`. `start` and `stop` apply only to automatic-group probing, not the VPN. Confirm the profile is trusted before starting. Each successful change consumes the revision; never log it or replay a rejected action automatically. Stop, disconnect, a reported network change, a successful profile replacement or a fault revokes the probe grant. `reset` restores forwarding after a fault and leaves the guard armed. Disarm separately. There is no system firewall or protection after exit.

Trusted hosts use `cn_runtime_network_json` or `cn_tun_network_json` (release with `cn_json_free`), or authenticated `POST /v2/network-controls`. Send at most 512 UTF-8 bytes: `{"op":"status"}` or `{"op":"arm","revision":"…"}` with one of the actions above. Read back `status: ok`, `revision`, `kill_switch`, `kill_switch_tripped`, `health_probes`, `sniff_enabled`, `dns_enabled` and `dns_mode`. No target names or URLs are included. HTTP 403 indicates no grant, 400 invalid input, 409 conflict, unavailable session or ineligible targets. With this option `PUT /v2/kill-switch` accepts host fault and disconnect events but not unversioned recovery or changes to guard enablement. A separate periodic health-check timer is incompatible. A host report changing the network from known to unknown trips an armed guard; an initially unknown network does not. Returning connectivity never silently clears a trip.

### Cancellable manual measurements

In **测试**, open the connectivity test. Choose a single target or all eligible nodes, specify a trusted HTTP(S) URL and review before starting. Exit verification requires a second explicit choice: the service will see the exit IP. No test starts a capture or grants an automatic schedule. The test URL is not a device-wide connectivity check. A trace explains route selection; only a supported path backend can measure network hops to a server.

`cn test batch --http-controller ADDR --secret TOKEN status` returns private session progress and up to eight rows (`--offset N` for another page). Replace `status` with `begin --revision REV --url URL --target NAME --confirm` or use `--all` instead of `--target NAME`. Optional `--exit-url URL --confirm-exit` checks the observed exit. Use `cancel --revision REV` on the running revision to stop the current request and the queue. `clear --revision REV` discards the batch. Each successful mutation returns a new revision. `report --revision REV [--output NEW_FILE]` is available after completion or cancellation with at least one finished result. Terminal pickers: F11 → b. Keep URLs, revisions, secrets and raw results out of shared transcripts and shell history.

A locally trusted host calls `cn_runtime_measurements_json`, `cn_tun_measurements_json` or authenticated `POST /v2/measurements` with the network control grant. JSON requests are limited to 4096 bytes. `op` is `status`, `begin`, `cancel`, `clear` or `report`. Only `status` omits `revision`. A begin request provides `url`, optional `exit_url`, optional `timeout_ms` (50–30000, default 5000), and exactly one of `target`, `all: true` or `targets` (an ordered list of distinct leaf proxies). All means up to 256 configured, reachable proxies, not DIRECT or policy groups. Excess targets are rejected, never silently truncated. One batch at a time per runtime. Switching network, reloading policy, a runtime fault or ending the session invalidates the batch. A failed reload does not clear it.

Never share the private `results` payload. The v1 `latency` report contains only phase, counts, exit-requested flag and anonymous samples with index, outcome, handshake and end-to-end milliseconds, and whether an exit was observed. No names, URLs, IPs, session IDs, or error strings. An unfinished row is not an unsuccessful measurement. Revalidate the report against its current owner before saving or copying it.

For a shareable route decision, `cn test trace TARGET --profile FILE --redacted` reports only a rule index and kind, mode, action, and group and outbound counts. `offline_profile` and `runtime_policy` are predictions; only a live `--id` yields `connection`. `cn test path NODE --profile FILE --redacted` reports numeric TTL, response and timing data and an observed verdict category for the entrance path, never exit data or provider labels. Both modes omit private input and suppress raw error details; `--json` is the separate private diagnostic mode.

### Session-scoped TUN header capture

A host must explicitly enable `--allow-tun-capture` on its authenticated loopback HTTP controller. A profile secret or request observation setting alone never grants capture. A Mixed listener without an attached userspace TUN reports unavailable. No command opens an interface, installs routes or starts a VPN. Use only with traffic you control and are authorized to record.

Run `cn capture live --http-controller ADDR --secret TOKEN status` to obtain the idle revision. Replace `status` with `start --peer IP --port PORT --protocol tcp|udp --direction in|out|both --revision IDLE_REV` to authorize one peer endpoint for at most 60 seconds or 256 packets. Out means from the host into the engine; in means the return path. Use the **new** revision with `stop --revision REV`, `export --revision REV --output NEW_FILE` and `clear --revision REV`. Stop or reach the limit before export; an empty recording cannot be exported. Clear discards the recording and invalidates the revision. A new engine, network-context change, policy reload, memory pressure, disconnect or fault revokes the old recording. Capture is best-effort; contention can drop samples, never delay forwarding.

The private host API `cn_tun_capture_json(handle, request, len)` and authenticated `POST /v2/tun-capture` accept the same JSON object (up to 512 bytes, `op` plus the fields named above except `output`). Status returns `idle`, `recording` or `stopped`, with `revision`, `packets` and optional stop `reason`. Export returns private `pcap_hex`. Never log it or include it in a regular snapshot. PCAP contains fixed IPv4/IPv6 and TCP/UDP headers with original wire lengths, not packet bodies. IP options, fragments and IPv6 extensions are skipped; TCP options are omitted. Addresses and ports are sensitive; only save a new file in a private directory. This is not TLS interception or whole-device recording.

### Isolated DNS test and packet capture

`cn_dns_lab_json(mode, capture)` is a blocking worker call. Mode `0` tests Redir-Host, `1` tests Fake-IP; capture is `0` or `1`, never inherited. Free non-null results with `cn_json_free`. Reject other values. The test reads no profile and uses no live session. Its two IPv4 UDP packets are the actual test engine's input and output, not an HTTP summary or system interface trace.

Success returns `status: ok`, `mode`, `address`, `elapsed_us`, `packets`. With explicit capture, `packets` is 2 and private `pcap_hex` encodes PCAP 2.4, little endian, microseconds, LINKTYPE_RAW (101). Otherwise the count is zero and the field is absent. On failure never offer an export. Do not log packet bytes, include them in telemetry or silently overwrite a file. `cn test dns --mode redir-host` never captures; `cn capture sample --mode fake-ip --output NEW_FILE` opts in once for an isolated sample. The WinUI child protocol may request bytes via a redirected pipe only.

### Reviewed full profiles

Desktop hosts using redirected private pipes may pass `cn sub render --kind profile` or `--kind artifact` with the corresponding JSON on stdin; `nodes` remains the default. Only use `--expect-revision REV` after approval. Never mix the three request types or forward the pipe to a terminal or log.

`cn profile convert --from clash --to singbox --profile FILE --preview` validates a standalone profile, including its groups, routing, DNS and non-node settings. Replace `--preview` with `--expect-revision REV --output NEW_FILE` to approve the exact bytes and formats. Review refuses unresolved providers, Surge warnings and changed semantics. A failed or stale review writes nothing. The legacy direct conversion continues to support cached profiles; file output also requires a new path. Raw stdout without either option is private.

The equivalent `cn_profile_conversion_json` request is `{"from":"clash","to":"singbox","profile":"…"}`. Inputs: `clash`, `singbox`, `surge`. Outputs: `clash`, `singbox`. A preview returns `nodes`, `groups`, `rules`, `bytes` and `revision`. Only an exact approved request returns `document`. Never pass a complete profile to the node-list merger.

### Offline node lists

Additional link inputs include `socks` (Base64 credentials), `socks5+tls`, authenticated `naive+https`, `mierus` (one TCP port or range), and `wg` / `wireguard` (one numeric peer). Naive QUIC and unverified TLS are not substituted. A WireGuard link needs explicit `allowedips` CIDRs and valid peer material; never infer a default route. These links are private configuration data; conversion neither installs an interface nor grants access. Generated output uses canonical schemes, not necessarily the source alias.

URI-list input also accepts `ssd://` Base64 JSON containing Shadowsocks servers. Each member can override the shared port, cipher (`encryption`), password and simple-obfs settings. Only `obfs-local` / `simple-obfs` HTTP or TLS camouflage with optional host is supported; this is not TLS verification. Unsupported plugins and malformed members reject the whole list. Export expands SSD to individual SIP002 links, not account metadata. An SSD row may represent several nodes; line numbers refer to the decoded text even for a wrapped list.

For files, `cn sub convert --preview` returns counts and a private `revision`. Repeat the same conversion with `--expect-revision REV --output NEW_FILE` to confirm. The CLI checks the ordered file contents (including filtered entries), input and output formats, both patterns, sort and deduplication settings, and the rendered document. A mismatch writes nothing. File names are not identities. Direct `--output` without a revision still accepts the current inputs. Do not interchange this revision with a private `cn sub render` request revision.

`cn_node_list_json`, `cn_client::node_list::request` and `cn sub render` (stdin, private pipe) accept a UTF-8 JSON object with `from` (`auto`, `uri-list`, `clash`, `surge-list`, `singbox`, `qx`, `loon`), `to` (one of the targets below), and `inputs` (one string per local node list, in order). `auto` selects one parser per input, not per line, and never retries an invalid document in a different format. It is not a provider format or an output target. Optional `filter` and `exclude` are name regexes; `sort` and `deduplicate` are booleans, default false. Limit the request to 16 MiB, combined input text to 8 MiB, each URI list to 4 MiB. No network or file access is performed by the converter.

`--to surge-list` emits standalone Surge proxy lines, not a profile. Export is all-or-nothing. Rejections identify the original input and node ordinal, plus the physical line in plain URI and Surge lists where known, even after sorting and filtering. Do not display raw nodes or parser diagnostics.

Alongside `clash`, `singbox`, `uri-list` and `surge-list`, targets include `surge-mac` (portable Surge proxy-line subset, no external helper), `v2ray` (Base64 URI list), `json` (array of node objects), `mihomo` (Clash-compatible YAML without private extension fields), `egern` (typed YAML entries), `stash` and `shadowrocket` (YAML), `qx`, `loon` and `surfboard` (text). The last six support simple HTTP, HTTPS and SOCKS5 with paired credentials or no credentials, and plugin-free Shadowsocks (AES-128/256-GCM or ChaCha20-IETF-Poly1305) without extra transport, TLS or socket options. QX and Loon accept these line formats as offline inputs; choose `--from qx`, `--from loon` or auto detection. Do not treat target availability or internal round trips as proof that every protocol or third-party app version is compatible. The generated file contains secrets even when encoded.

`cn sub convert --to uri-list` writes one private link per line, not a full routing profile. HTTP(S), SOCKS, SS, SSR, VMess, VLESS, Trojan, AnyTLS, UDP Hysteria, Hysteria2, TUIC v5 and Juicity are eligible only where the complete node can be represented. VMess v2 JSON supports TCP, WebSocket, single-stream gRPC and HTTP/2, with the cipher, TLS name, fingerprint and ALPN preserved. Unsupported dependencies, certificate exceptions or differing readback prevent the entire export. Base64 does not protect credentials.

Preview without a revision returns `status: preview`, `revision`, `sources`, `nodes`, `filtered`, `duplicates` and `bytes`. Keep the exact request in memory only. After explicit review pass its 64-byte ASCII revision (`--expect-revision` on CLI) with the identical bytes to receive `status: rendered` and private `document` text. Reject `conflict` or `invalid` and check `reason` and optional one-based `input`, `line` or `node`. Do not log request, response or revision. Only publish to a new user-selected file. Discard approval on edits, cancellation or leaving the screen. This is not a runtime profile or a grant to connect.

For a private pipe, pass `--input -` once. To append a single subscription after the local inputs, use `--append-url-file FILE --preview` with a local file containing only a canonical HTTPS URL. The first response is a digest, not a request to the site. Approve the reviewed address explicitly with `--allow-download SHA256` on preview and again at export. Only public DNS answers and port 443 are allowed; connections are pinned to the checked addresses, without proxy, redirects or partial responses. Expired, invalid or repeated expiry values stop conversion. `--expect-revision REV --output NEW_FILE` re-fetches and rejects any content or address change. No schedule, script or sharing permission follows from this request. Keep URLs and review digests private.

### Private export of a cached provider

In the managed terminal subscription view (`--review-profile DIR`, then `s`), select a provider and press `e`. Use the arrow keys to choose the target, enter a new private file path and press Enter. Only `y` permits writing credentials within 60 seconds. Esc cancels the review. The cache, metadata, profile, target, output bytes and directory identity are checked again without fetching anything.

In `cn cui --review-profile DIR` or `cn tui --review-profile DIR`, press `s` for provider health, cache age, usage and manual refresh. Choose the source by index and press `u`, then `y` within 60 seconds. Verify the managed profile before approving network access. Only local files beside the managed profile or direct public HTTPS/443 without redirects are accepted here. A changed managed document cancels publication. Failed refreshes retain the last good cache. This is separate from serving or scheduling a profile.

`cn sub export --profile FILE --state-dir DIR --provider NAME --to uri-list --preview` inspects a local Clash provider cache. The reply reports its configured interval, age and counts, not credentials or a share URL. It cannot issue a request. Update an expired or missing provider separately. The existing `cn proxy serve --refresh-providers` scheduler refreshes positive intervals; zero means manual only. Scheduling never grants permission to export.

To write the reviewed credentials, replace `--preview` with `--expect-revision REV --allow-credentials --output NEW_FILE`. The profile, provider, cache source, last successful contents, metadata and encoding must match. A refresh in progress, a failed refresh, an overdue interval or an existing destination prevents export. No automatic uploads, public listeners or links are created. Keep the output private.

For an explicit **foreground schedule**, use `cn sub schedule --profile FILE --state-dir DIR --provider NAME --to clash --output-dir PRIVATE_DIR --generations 2 --preview` with absolute paths and a positive provider interval. Replace `--preview` with `--expect-revision REV --allow-updates --allow-credentials` only if you want this snapshot and later changed snapshots written privately. This grant is distinct from one-file export, requires the same directories and configuration, and stops at the requested count (1–32), after 24 hours, or on Ctrl+C. Each changed output is a new file. The process never refreshes the cache itself: run authorized updates separately. Failed refreshes, expired subscriptions, missing fresh data and changed destinations stop the schedule. No background installation, public link, clipboard or upload is involved.

### Local subscription artifacts

Use `cn sub artifact --template FILE --preview`, then `cn sub artifact --template FILE --expect-revision REV --output NEW_FILE`. The versioned template is private JSON. The exact template and rendered bytes must match. No credential-bearing document appears in the CLI response. The host API `cn_sub_artifact_json` uses the same buffer ownership as `cn_node_list_json`.

- Rule-set example: `{"version":1,"artifact":{"kind":"rule-set","behavior":"classical","format":"text","rules":["DOMAIN,example.test"]}}`. Behaviors are `domain`, `ipcidr`, `classical`; choose `json` for a `payload` object or `text` for individual lines. No policy is appended.
- Module example: `{"version":1,"artifact":{"kind":"module","name":"Local","rules":["DOMAIN,example.test,REJECT"]}}`. The optional `hosts` dictionary supplies local host overrides. Script, interception and arbitrary text sections are not accepted.
- For `kind: subscription`, supply `selector` (new group name), `nodes` (the offline list request above with `to: clash`) and an ordered `rules` array. Use the selector name or a built-in policy as each target. No fallback is invented. The output is a Clash profile, not just nodes. No template activates a subscription, changes network settings or shares the result.

`cn sub convert --from auto --input FILE --target-report` runs all fourteen encoders and their readback checks against one prepared list. Use `target_report: true` instead of `to` on the private node-list API. Each target reports `verified` with byte count or `rejected` with the first loss reason and available source, node and line positions. This is an internal round trip, not a compatibility claim about third-party apps. The report does not grant export, run external processors, resolve addresses or create files. To save, select one `--to` target and preview it separately.

### Offline node processing recipes

Pass a local file with `cn sub convert --recipe FILE --preview`, or include a `recipe` object in the private node-list request. A recipe is a versioned JSON document, for example `{"version":1,"steps":[{"op":"keep","when":{"protocols":["SS","SOCKS5"],"min_port":1}},{"op":"prefix","text":"Work / "},{"op":"sort","by":"name"}]}`. Save the document outside subscription content. Reorder its steps to change the processing order. Repeat the same file with `--expect-revision REV --output NEW_FILE`; even edits with identical output invalidate approval.

After ordinary merge and filtering, one to 32 ordered steps can `keep`, `remove`, `set` UDP or TFO, `rename` with a regex and literal replacement, add `prefix`/`suffix` text, sort by `name`, `port`, `source` or `protocol`, or use `priority` with ordered regex `patterns`. `when` combines name regex, protocol badges, inclusive `min_port`/`max_port`, 1-based `source`, `tls`, `udp` and IPv6 literal `ipv6` conditions. `--sort` cannot override the recipe order. Renames update dialer references. Conflicting names, dangling dependencies and unsupported operations stop export. Counts describe each step without sharing its values. No script, URL, DNS lookup or file operation is executable from a recipe.

`when.regions` accepts a list of two-letter hints (HK, TW, SG, JP, US, KR, GB, DE, CA, FR, AU, CN). Only one unambiguous region in the node label matches. `when.endpoint_valid` checks a literal unicast IP or ASCII hostname and a nonzero port, not reachability. `{"op":"flag","remove":false}` adds a flag once; `true` removes a leading flag. Neither feature queries location services. `{"op":"deduplicate","keep_last":false}` keeps the first otherwise identical node, including its credentials, TLS settings and dependencies. `true` keeps the last. References follow retained aliases. Removed aliases count as duplicates, not filtered nodes.

**User-selected processor (CLI only).** `cn sub convert --from auto --input FILE --to clash --processor LOCAL.js --preview` first returns `permission_required` and a file digest without running code. Review the local script before adding `--allow-processor SHA256` to preview or export. Each invocation uses the approved bytes, a fresh 250 ms / 8 MiB script runtime and no host network, storage or notifications. `$argument.nodes` contains up to 256 records with source, ordinal, protocol, port, name-derived region, UDP, TLS and IPv6 flags, never credentials, node names or server addresses. `$done` must return a version 1 recipe. For example, `$done({version:1,steps:[{op:'keep',when:{tls:true}}]})` retains TLS nodes. Replace `--preview` with `--expect-revision REV --output NEW_FILE` for private export. Editing the code invalidates both approvals, even if the output is unchanged. Recipe files, templates and subscriptions cannot select or execute code.

**Optional address pinning (CLI only).** Add `--resolve-via IP:PORT` to `cn sub convert --preview` for a DNS permission plan, without contacting the resolver. Add `--resolve-ipv6` for AAAA instead of A. `--allow-resolve PLAN` authorizes direct, unencrypted DNS queries to that resolver for the exact inputs, filters, processing steps, formats and address family. No system fallback. Repeating the authorized operation with `--expect-revision REV --output NEW_FILE` queries again and refuses changed answers. A plan is private, not a persistent authorization. Only plain HTTP, SOCKS5 and plugin-free Shadowsocks hostnames qualify; an implicit TLS identity, dialer, ambiguous answer or indirect alias stops conversion. Each invocation handles at most 64 distinct hostnames in 15 seconds. No live profile is changed.

### Local CA authorization and revocation

`cn cui --certificate-dir DIR` and `cn tui --certificate-dir DIR` open an offline identity review for a dedicated absolute private directory. `r` reloads status. `n` reviews creation, `x` reviews revocation, and `y` confirms within 60 seconds. Esc or a resize cancels confirmation. A changed public fingerprint invalidates it. These controls neither install system trust nor authorize a host.

`cn mitm revoke --state-dir DIR --expect-fingerprint SHA256` now requires the
lowercase SHA-256 displayed by `cn mitm status --state-dir DIR`. An old review
cannot revoke a replacement certificate. The CLI's public DER and PEM files are
not private keys. Do not trust a certificate when `key_protected` or `identity_valid`
is false. The latter checks the validity period, key pair, CA signature and matching public PEM;
it does not check installation or trust in the OS.

Native hosts call `cn_ca_manage_json` on a worker or `cn mitm manage --state-dir DIR`
with one JSON object on stdin (up to 512 bytes). Use a dedicated, trusted, absolute
app-private directory outside backup and sync. The response never includes file
paths, key material or certificate bytes. Check the response status even on exit 0.

- `{"op":"status"}` returns `uninitialized`, `ready` with `fingerprint_sha256`,
  `key_protected`, `identity_valid`, or `revoked` with `revoked_sha256`.
- After local confirmation, `{"op":"init"}` creates a new pair only in an empty
  store. Re-creation requires `revoked_sha256` from the previous review.
- `{"op":"revoke","fingerprint_sha256":"…"}` checks the reviewed fingerprint
  under the same lock as creation. Refresh and review again on `conflict`.
  Other errors are `busy`, `invalid` or `io`. These operations never authorize
  a host, enable a listener, or modify system trust.

No CA is loaded by default. When combining `--mitm-ca-dir` with an HTTP controller,
supply a separate, explicit `--controller-secret`. The subscription secret is not a grant.
`GET /v2/mitm` returns `configured`, `enabled`, `hosts` and, when configured,
`fingerprint_sha256` and `revoked`. A controller without a secret returns 403 for
both operations. With authentication but without a CA the list is empty and `PUT` returns 409.
Authenticated `PUT /v2/mitm` accepts `enabled` and/or `hosts`. A replacement list can
only select normalized entries from the original command line. An empty selection
suspends interception. A rejected update returns 400 and changes neither field.

To revoke access to a **single exact host** for the rest of an existing session, supply its name on stdin to `cn mitm exclude --http-controller ADDR --secret TOKEN --preview`. Confirm with the same input and `--expect-revision REV` instead of `--preview` within 60 seconds. A newer preview or policy change invalidates the old review. Exclusions override wildcard matches and cannot be undone by pausing, resuming, or replacing the active list. The authenticated `POST /v2/mitm/exclude` accepts `preview` with `host` or `exclude` with `host` and `revision`. It cannot add permissions or change OS trust. Session exclusions are not persistent: remove the startup grant before restarting if the domain must remain excluded.

In an authenticated CUI or TUI session with active host grants, open Ctrl+E and press `x`. Type one exact name (hidden), press Enter for a new review, then `y` to remove access or Esc to cancel. This action cannot enable interception, add a host or install trust. The offline `--certificate-dir` screen is for managing the local identity only.

Changing the active grant ends existing intercepted connections and discards cached
leaf credentials. Both public copies (`ca.der` and the generated `ca.pem`) must match
at startup. While running, including while paused, the CLI checks the private key,
its permissions, the CA validity period, both public copies and the revocation marker once per second.
A certificate outside its validity period can still be revoked by fingerprint.
A failed check permanently retires that session's grant, clears its key and cache,
and prevents re-enabling it, even if a new CA is created in the same directory.
Revocation does not uninstall the public root from a device. Remove that trust separately.

### Session HTTP rewrites

For an authorized local Mixed listener, load ordered `--rewrite-module FILE`
arguments or pair `--rewrite-library-dir DIR` with `--rewrite-library-revision REV`
from the original Clash profile's module list. Library activation recompiles only
saved, enabled modules with their arguments and checks the reviewed revision.
It does not read file maps. The standalone file workflow requires an explicit
`--map-local-dir DIR` for file maps. Use a private directory trusted against
concurrent changes. Only relative regular files without links are eligible.
Inline and file payloads share an 8 MiB limit, 1 MiB per entry. Activation
uses a snapshot; disk edits are not live instructions.

`--allow-rewrite-control` requires an explicit local `--controller-secret`,
`--http-controller` and a nonempty plan. It cannot be combined with `--mitm-ca-dir`.
`GET /v2/rewrite` reports `enabled`, `generation`, `counts` and `hits`.
`PATCH /v2/rewrite` accepts only `{"enabled":false,"generation":1}` with the
current generation; use true to resume. Both need Bearer authentication.
No grant returns 403, stale generations return 409, invalid bodies return 400.
The controller cannot select a file, directory, library or replacement plan.
A pause preserves the counters. A request takes one plan when its HTTP head is
ready; its response uses that plan even after a switch.

`cn_runtime_rewrite_json` is a local host call for a live Mixed listener, not a
TUN handle. `{"op":"status"}` reads the current generation. A confirmed
`{"op":"activate","generation":0,"revision":"..."}` takes the original
profile and its private library directory; `{"op":"revoke","generation":1}`
drops that grant. Use the generation just read, not the example numbers.
A failed replacement retains the prior plan. A successful profile reload or
listener shutdown discards the library grant. Read `status` (`ok`, `invalid`,
`conflict`, `unavailable`) before displaying results.

`hits` counts only actual cleartext HTTP actions: `map_local`, `url`,
`request_headers`, `response_headers`, `response_body`. Each category increments
at most once per request. These counters do not include offline previews, TUN
packets or TLS traffic. A match without a change does not count as a header or
body edit. No request URL, target, rule, local path or response text is returned.

### Explicit HTTPS module review

Use `cn module library --allow-remote --profile BASE.yaml --state-dir PRIVATE_DIR` with one JSON operation on stdin, or `cn_module_remote_json` on a blocking host worker. Neither the offline library nor a subscription can request a download. Do not log or persist the URL.

- `{"op":"remote_add","url":"https://modules.example.com/one.sgmodule"}` adds a disabled module. `remote_update` requires a zero-based `index`, preserves the switch and replaces the source and arguments. Both accept the same optional `arguments` pairs as local imports. Supply the URL again for each update.
- One user action authorizes one direct HTTPS GET. Use a canonical URL up to 8192 bytes, with a public DNS name on default port 443, no user information, query or fragment. All resolved addresses must be public. No redirect, proxy, cookies or credentials. The response must be HTTP 200, unencoded UTF-8, at most 1 MiB. Timeout: 20 seconds including resolution.
- Review `entries[].remote_host`, `digest` (content SHA-256), enabled state and conflicts. Only the hostname is retained as provenance, not the URL path. Confirm with the identical request and reviewed revision. This downloads again; a changed URL, body, arguments, base or collection invalidates the review even when the module is disabled. Failures leave the previous collection intact.
- Listing, toggling, reordering, rendering and rollback remain offline. Local replacement removes the remote origin. Saving does not change an active session, grant script access or authorize decryption.

### Offline module review

For a persistent local collection, use `cn module library --profile BASE.yaml --state-dir PRIVATE_DIR` and pipe one JSON request to stdin. Use an existing private absolute directory per collection, never the source subscription directory. Each `modules.json` holds the current and previous collections, not the base profile. Treat module text and arguments as private. The library accepts explicit local imports, not URLs or permissions.

- `{"op":"list"}` returns ordered indices, source digests, enabled flags, argument and entry counts, conflicts and deferred sections. Up to 64 modules, 1 MiB per source or expanded module, 4 MiB per serialized collection, 2 MiB per request. Use the original Clash document as the base on each invocation.
- `{"op":"add","source":"[Rule]\nDOMAIN,ads.example,REJECT"}` imports disabled. `update` also takes a zero-based `index`, preserves the switch, and replaces source and arguments. Both accept optional `"arguments":[["policy","DIRECT"]]`; duplicate or undeclared names are rejected.
- `{"op":"enable","index":0,"enabled":true}`, `{"op":"move","index":0,"to":1}`, `{"op":"remove","index":0}` and `{"op":"rollback"}` preview the resulting collection. Higher indices have higher priority. Only rules and hosts are applied. Deferred scripts, rewrites and MITM hostnames authorize nothing.
- Confirm a preview by resending the exact request bytes with `--expect-revision REV`. Configuration, request, collection or output changes invalidate the review. A successful save never activates a running session. To produce a private document preview `{"op":"render"}`, then confirm it with `--output NEW_FILE`; existing files are never replaced.
- `cn_module_library_json` takes the same operation bytes, profile and private directory. Use NULL/0 for preview, then the reviewed revision. Only a confirmed render includes private `profile` text; never log that response. An import or edit does not contact the network, enable scripts, or modify trust settings.

`cn module apply --preview` returns precedence counts and an opaque `revision`. Repeat the command with `--expect-revision REV` instead of `--preview` to confirm. Changes to the input format, profile bytes, ordered module contents, argument values or rendered YAML require another preview before any profile is printed or saved. Output files must be new. Omitting both flags retains direct application.
## 1. Design Principles

1. **Single Rust Source of Truth**: Profile size limits, SHA-256 identity hashing, format parsing, rule evaluation, and error classification live in `cn-client` rather than being duplicated in Swift, Kotlin, or CLI wrappers.
2. **Untruncated, Redacted Responses**: Proxy node and group names are returned in full UTF-8 without fixed C buffer truncation. Parse and validation failures return structured category codes without echoing raw profile lines or credentials.
3. **Explicit Observation Origin**: Offline static evaluations set `"origin": "offline_profile"` so UIs and scripts never confuse static rule predictions with live runtime telemetry.

## 2. Offline Profile Envelope (`schema_version = 1`)

Both `cn_client::inspect(format, bytes, query)` and C ABI `cn_profile_inspect_json(...)` emit a UTF-8 JSON object:

```json
{
  "schema_version": 1,
  "origin": "offline_profile",
  "status": "ok",
  "profile_id": "85c9f01188f2e92ef20e072fda95360f16f18512c762816d5624b27617fce489",
  "counts": {
    "nodes": 0,
    "groups": 1,
    "rules": 2
  },
  "decision": {
    "status": "matched",
    "rule_index": 0,
    "kind": "DOMAIN",
    "target": "route-group-with-a-name-longer-than-sixty-four-bytes-for-client-replay"
  },
  "error": null
}
```

### Field Semantics

| Field | Type | Description |
|---|---|---|
| `schema_version` | `u32` | Contract version (`1`). |
| `origin` | `string` | `"offline_profile"` for static byte evaluation (no DNS lookup, socket I/O, or live session state). |
| `status` | `"ok" \| "error"` | Overall outcome. In `cn`, `"error"` exits with a nonzero status code after writing the JSON envelope to `stdout`. |
| `profile_id` | `string \| null` | Lowercase hex SHA-256 of the exact input byte slice when `1 <= len <= 8 MiB`; `null` when empty or oversized. |
| `counts` | `object \| null` | `{ "nodes", "groups", "rules" }` excluding built-in `DIRECT`, `REJECT`, and `REJECT-DROP` pseudo-nodes; `null` before successful parse. |
| `decision` | `object \| null` | Present when a destination query succeeds (`"matched"`, `"needs_address"`, or `"no_match"`); `null` for summary-only inspection or errors. |
| `error` | `object \| null` | `{ "category": "<code_string>" }` when `status == "error"`; `null` when `status == "ok"`. |

### Input Bounds & Error Categories

- **Maximum profile size**: `MAX_PROFILE_BYTES = 8_388_608` (8 MiB, `CN_MAX_PROFILE_BYTES` in `cn_profile.h`).
- **Supported formats**: `"clash"` (`CN_FORMAT_CLASH = 0`), `"surge"` (`CN_FORMAT_SURGE = 1`), `"singbox"` (`CN_FORMAT_SINGBOX = 2`).
- **Destination query bounds**: 1–255 UTF-8 bytes, no whitespace or control characters; numeric IP literals populate `Query.destination`, hostnames populate `Query.domain`.

| Category | Condition |
|---|---|
| `empty_profile` | Input length is `0` bytes. |
| `input_too_large` | Input length exceeds `8 MiB` (`profile_id` is omitted so oversized streams are never hashed in full). |
| `invalid_encoding` | Input is not valid UTF-8. |
| `unsupported_format` | Format identifier is not `clash`, `surge`, or `singbox`. |
| `invalid_profile` | Profile syntax, node/group schema, or rule compilation failed. |
| `unsupported_mode` | Rule query requested against a profile whose `mode` is not `rule`. |
| `invalid_query` | Destination host is empty, exceeds 255 bytes, contains control/whitespace characters, or specifies an unsupported network. |

## 3. Standalone Compiled `CNRB` Query

When querying a [precompiled `CNRB` file](ARCHITECTURE.md#3-binary-format-cnrb-clashnext-rule-blob) without raw source profile bytes (`cn rules explain --cnrb <file>` or `cn_cnrb_query_json`), the response is the bare decision object (`{"status":"matched","rule_index":...,"kind":...,"target":...}`, `{"status":"needs_address","rule_index":...}`, or `{"status":"no_match"}`) after verifying the `CNRB` header and SHA-256 payload digest.

## 3.1 Teaching Sample Profile

Use `cn profile sample` to inspect the built-in teaching profile shared by the clients. It is not a standalone subscription file. Nodes are fictional (`*.example`, RFC 5737 addresses) and passwords are the placeholder `sample-not-a-secret`.

- Rust: `cn_client::sample_profile()` and `cn_client::SAMPLE_PROFILE_NAME` (`示例配置 Sample`).
- CLI: `cn profile sample` prints it; `cn profile sample --output FILE` saves it and refuses to replace an existing file unless `--force` is given.
- C ABI: `const char *cn_profile_sample(void)` returns static UTF-8 that must not be freed. It is available in the Store Edition.
- Hosts open it as a separate, labelled profile through their normal import preview. Opening it never connects, never enables a VPN or system proxy, and never replaces the current profile without the user confirming the preview. Runtime readings (latency, traffic, exit IP) are never pre-filled from it.

## 3.2 Managed Clash documents

Use a dedicated, existing, absolute private directory. Files here can contain plaintext
credentials. Do not use a shared folder or the source subscription directory.

- `cn profile fields --profile FILE --offset 0` lists up to 32 paths and input kinds, without values. Follow `next` until null. Indices refer to the source, not synthetic runtime nodes.
- `cn profile patch --profile FILE --field node.0.port --value 443` returns a half-open UTF-8 byte range and replacement for that exact draft. Use `--value-stdin` instead of `--value` to keep the replacement out of process arguments. This command never writes the file. Review the candidate offline before saving.
- For an explicit block-style `rules:` list, use `cn profile patch --profile FILE --field rule.list --value 0` to get up to 32 source ranges (`rules`, `total`, `next`). Use each range on the same draft to display that rule. `rule.insert.N` accepts a new rule before index N (total appends); `rule.delete.N` takes `delete`; `rule.move.N` takes the final zero-based destination index. Replace `[start,end)` with `parts` in order: a string is literal, a `{start,end}` object copies that UTF-8 byte range from the original snapshot. Empty `parts` deletes the range. No move or list response includes the existing rule text. Deleting the last rule retains `rules: []`, which also supports inserting a first rule. For implicit rules, nonempty flow lists, aliases or multiline syntax, use source editing. Never reuse a plan after the draft changes.
- `cn profile save --state-dir DIR --profile FILE` creates `DIR/profile.yaml`. Subsequent saves require `--expected SHA256` from the reviewed version. The lock coordinates cooperating writers; an unrelated external editor does not participate in this lock.
- `cn profile revisions --state-dir DIR --compare-source` includes a one-based first differing line, enclosing source ranges (including comments and line endings), counts and change categories. `cn cui --review-profile DIR` and `cn tui --review-profile DIR` show that local comparison without paths, source text or revisions. Press `u` then `y` within two minutes to restore the reviewed checkpoint, Esc to cancel, or `r` to reload. Changes to either file invalidate approval. This never modifies the imported original or reloads the running session.
- In `--review-profile`, `i` reads a local Clash YAML file and `e` edits a field or rule in the managed document. Enter the same field path and value as `cn profile patch`, using Tab to switch inputs. Input text is hidden. Enter validates and reviews the change; `y` saves a private copy and reads it back. Esc, expired approval, a changed source file or a changed managed revision cannot authorize a replacement. The checkpoint remains untouched until the next successful application.
- `cn profile revisions --state-dir DIR` reads `saved` and `last_applied` together under the managed writer lock. If a transaction is in progress, it returns `Busy` without a partial report. Retry after the transaction ends. `cn proxy serve --state-dir DIR --profile DIR/profile.yaml --managed-revision SHA256` verifies the reviewed bytes and checkpoints them after binding listeners. After an interrupted switch, `last_applied` identifies the last committed checkpoint, not live runtime state.
- `cn profile recover --state-dir DIR` creates `recovered-SHA256.yaml` from the validated checkpoint even if `profile.yaml` is broken. It never replaces an existing copy, changes the saved document or starts a listener. Review the copy before explicitly importing it.
- To discard a pending save after a failed or interrupted startup, review `cn profile revisions`, then run `cn profile rollback --state-dir DIR --expected SAVED --expected-applied LAST_APPLIED`. This replaces `profile.yaml` with the validated checkpoint only when the revisions still match and differ from one another. Keep a copy first if you need the pending edits. `applied:false` means no running session was switched. For a damaged document use `recover` instead.

## 3.3 Local settings and runtime profiles

Scope below is one local settings file, shared only by profiles launched with it.
`profile set` edits that file; `profile get [KEY]` reports provenance and safe
scalar values. `--preview` on set validates without saving. Pass the returned
`revision` as `--expect-revision` to reject a changed source or preference set.
Offline saves never assert that a running process adopted a candidate.

Hosts may supply --global-settings-file to profile get/set/runtime, proxy serve
and dns serve. Whole setting keys resolve from the source, then global defaults,
then the subscription's --settings-file. An explicit listener or temporary mode
switch takes precedence without editing either file. The global file is read-only
in this combination. Removing a local override exposes the current global value
or the source. Reports distinguish global, local and inherited. Both files and
the subscription enter the reviewed revision, including shadowed defaults.
Without a global file, existing revision tokens remain valid.

Live mode changes are temporary by default (`PATCH /configs` with only `mode`,
HTTP 204). The local host can opt in to durable mode changes with `cn proxy serve
--persist-mode` plus an existing `--settings-file`, a loopback `--http-controller`
and an explicit `--controller-secret`. A subscription secret alone is insufficient.
With the same authenticated HTTP endpoint, `cn mode --settings --json` reads the
configured mode and revision (`GET /v2/settings`); `cn mode global --persist
--expect-revision TOKEN` submits `mode`, `persist: true` and `expect_revision`.
No request may select a file. The JSON-line socket remains session-only.
A stale source or settings revision returns 409 without switching. On 200 check
`status: saved`, `applied: true` and the reported mode, then verify the live
snapshot. On timeout or unconfirmed write, reread both states before retrying.

In `cn cui` and `cn tui`, F6 cycles the live mode temporarily (also `m` in TUI).
F7 previews saving the displayed live mode and shows the configured value and
source. Press `y` to confirm or Esc to dismiss. Confirmation checks the live
mode again and submits the reviewed revision; conflicts require a fresh F7.
The host must opt in as above. A failed save never triggers a temporary switch.

For manual group preferences, start the host with --selection-id ID, an existing
private --state-dir, --http-controller and --controller-secret. Keep ID stable
across refreshes and distinct across subscriptions. Use cn groups --settings to
review a revision, then cn groups --select GROUP MEMBER --persist --expect-revision
TOKEN to pin a selection. Without these flags a switch is session-only. The host
restores names before announcing readiness. Invalid pins stop startup; after
review, --clear-selections discards only this ID's pins. The HTTP client cannot
choose an ID or file. No subscription contents or endpoints are stored.
While a selection ID is active, PUT /configs accepts only an empty body or empty
object to reload the original host source. Start a new session with a distinct
ID to switch subscriptions. Reload invalidates all outstanding selection tokens.
With the host stopped, use `cn clear-selections --profile FILE --state-dir DIR --selection-id ID --review`. Repeat with `--expect-revision TOKEN` instead of `--review` to clear only that subscription. Changes to profile bytes or saved choices invalidate confirmation. Neither command opens a listener or starts a tunnel.
Native hosts pass a private JSON object of unique group/member pairs (64 KiB
maximum) to cn_runtime_open_with_selections or cn_tun_open_with_protect_and_selections.
Invalid choices fail before listener or packet processing starts. A host switching
subscriptions uses cn_runtime_reload_with_selections with the destination's choices;
NULL/0 clears old choices. Failed reload leaves the active policy and pins intact.
In the CUI candidate pane or TUI node pane, F8 reviews a durable selection.
Confirm with y or cancel with Esc. Enter keeps the existing session-only behavior.
Native hosts can call `cn_profile_settings_json` with the reviewed source and
sparse JSON bytes for the same unfiltered report. It never returns profile bytes.
Use `revision` for source/preferences conflicts and `runtime_revision` for the
rendered candidate, not as proof of live application.

`cn_preferences_backup` is memory-only. Only `mode`, `ipv6`, `dns.ipv6`,
`dns.enhanced-mode` and `dns.x-clashnext-exclude-simple-hostnames` may be
selected. Supply a nonempty JSON array of unique keys on both export and
restore. Export takes the local sparse JSON, never composed values. Restore
returns only the requested subset, not replacement settings. The decrypted
content is `ClashNext preferences` followed by bytes `00 01` and the strict
UTF-8 settings object. Its type and version are inside the existing CNS1
protection. Reject a profile, unknown version, duplicate or forbidden field
before merging any value. Preview against the destination profile, check
revisions again at confirmation, then persist through the host's local settings
transaction. Do not sync the host's locks, global defaults or checkpoint.
See [selected preferences](SYNC.md#selected-preferences).

`cn_preferences_sync_json` is the blocking HTTPS counterpart, not a file store.
Send up to 64 KiB of UTF-8 JSON. `storage` is the native profile sync request
with `action` set to `push` or `pull` and a **separate** WebDAV URL or S3 key.
`selection` is a nonempty array of unique portable keys. `local` is a JSON
string (up to 512 bytes) containing only the selected explicit overrides;
use `"{}"` for an entirely inherited pull. `context` is the host's 64 lowercase
hex revision of the reviewed source, settings and session. Never include
source text, paths, unrelated settings or credentials in that revision input.

Omit `expect_revision` to read `status: preview`, `revision`, `before`,
`selected` and `changed`. Cancel by discarding the preview. After approval,
recheck the local inputs and repeat with the returned `expect_revision`.
A network update requires the same key set. `pushed` means the uploaded bytes
and fresh strong version were read back, `unchanged` wrote nothing, and
`pulled` returns only the validated subset. Always check `applied: false`;
only the host can merge and read back local settings after rechecking the
session and disk version. Clear credentials and pending reviews on
`code: access_denied`. On conflict or an unconfirmed upload, review again
before writing. Never retry a previous approval or edit a profile checkpoint.

Overrides are rendered as Clash YAML. When a Surge or sing-box source would lose
fields in that conversion, nothing is saved or applied. `cn profile set` and
`cn profile runtime` exit non-zero with `profile cannot be converted without loss`
on stderr; `cn_profile_settings_json` and `cn_profile_runtime_json` return
`{"status":"invalid","reason":"lossy_conversion"}`. Other refusals carry no
`reason`. Tell the user the profile cannot take local overrides in this format.
Editing the source itself remains possible.

| Key | Scope | Consumer | Save | Apply | Runtime readback | Platform | Tests |
|---|---|---|---|---|---|---|---|
| mode | file | ProxyRuntime routing | set, desktop shortcut | start/reload, Linux local live switch | snapshot mode | CLI, Linux | runtime_settings, Linux settings |
| mixed-port | file | host listener where honored | set | rebind on restart | actual bound address, not candidate | host dependent | runtime_settings; host parity pending |
| allow-lan | file | Mixed listener | `false` or inherit only | start/reload | `takeover.listen_addr` | shared core | runtime_settings, sync_controller |
| log-level | file | IR; logger adoption host dependent | set | restart candidate | no portable live readback | CLI | composition only |
| ipv6 | file | node address selection | set | start/reload | address candidates | shared core | sync_controller |
| dns.enable, dns.listen | file | DNS service | set | restart for listener changes | socket/query | shared core | sync_controller |
| dns.ipv6, dns.enhanced-mode, dns.x-clashnext-exclude-simple-hostnames | file | DNS policy | set | start/compatible reload | query behavior | shared core | runtime_settings, DNS tests |
| hosts, dns.nameserver, dns.direct-nameserver, dns.default-nameserver, dns.nameserver-policy | file | resolver and bootstrap | set | start/compatible reload | controlled upstream observations | shared core | DNS tests; per-host coverage pending |
| dns.fake-ip-range, dns.fake-ip-range6, dns.fake-ip-filter | file | Fake-IP allocator and exclusions | set | restart for pool changes | mapping and query behavior | shared core | DNS tests; per-host coverage pending |
| sniffer.enable, sniffer.protocols, sniffer.skip-domain | file | Mixed/TUN TLS SNI & HTTP Host sniffer | set | start/reload | `takeover.sniff_enabled` and filtered routing | shared core | sniff policy tests, runtime_settings |
| tun.mtu | file | packet engine and host tunnel interface | set (1280–9000) | reconnect | check the actual interface MTU where available | native hosts | runtime_settings, host VPN and isolated TUN checks |
| tun.auto-route, tun.auto-detect-interface, tun.strict-route | file | full-tunnel startup and TUN policy reload | set or inherit | reconnect, never implicit takeover | an incompatible request is refused, not silently applied | native TUN hosts | runtime_settings, tun_ffi, runtime |

Use `cn profile set allow-lan false --profile SOURCE --settings-file LOCAL` to
restrict an imported profile to loopback. Use `--inherit` instead of `false`
to remove that restriction. An inherited `true` describes the source, not
permission to share a proxy: startup is refused and a rejected reload keeps
the old listener. Neither local nor global preferences accept `true`.

A saved takeover choice is not an OS grant. Linux `cn takeover` sends a request
through the user's private desktop socket. `requested` does not mean connected.
The Linux worker owns an exclusive TUN and checks routes for the requesting UID;
Windows validates the preferred IPv4 and IPv6 gateways and stops on drift.
Apple, Android and HarmonyOS submit dual-stack routes through their VPN APIs.
A subscription cannot select a physical adapter or authorize route changes.
Full capture requires all three effective TUN switches above (default `true`).
An explicit `false` from the source or local settings vetoes startup: there is
no manual-route, fixed-interface or relaxed-capture mode. Enable the indicated
switch locally or change the source. Inheriting a disabled value still blocks
capture. Offline edits and loopback Mixed operation remain available. Saving a
preference does not interrupt a running VPN; an incompatible TUN reload leaves
the previous session intact. A successful check does not authorize takeover.
Do not infer a working kill switch or leak protection from `tun.strict-route`.

Keep the reviewed subscription and its revision unchanged. Store only local overrides
in a private JSON object (64 KiB maximum). Keys are literal, including dots. Missing
means inherit; false is an explicit value. Reset removes one key, not its siblings.
Recompose after subscription refresh, at launch and on profile reload. Never sync or
log the derived profile: it can contain proxy passwords and controller credentials.

- Native DNS edits preserve unrelated overrides and the source profile. Reject
  stale revisions. A query uses the loaded policy, not an unsaved draft or a
  setting that is pending reconnect.
- Host overrides reject duplicate domains after case and trailing-dot normalization,
  conflicting policy keys and cyclic aliases even with DNS off. Disabling DNS alone
  does not require a working inherited upstream.
- `dns.ipv6` controls AAAA queries and answers. `ipv6` independently permits IPv6
  candidates for node hostnames. Node AAAA lookup requires both; neither blocks an
  explicitly specified IPv6 address. The resolver transport family is independent.
- `cn profile set --profile source.yaml --settings-file local.json dns.ipv6 false`
  validates the merged candidate before replacing local settings. Use `--inherit`
  instead of the value to remove the override. A saved revision with `applied:false`
  is not evidence that a running service changed.
- `cn profile runtime` and `cn_profile_runtime_json` return a private document and its
  digest. Use a private pipe, not diagnostic output. Compare that digest separately
  from the subscription revision. Attached DNS reloads reject disabling DNS, moving
  its listener or changing Fake-IP pools until restart; rejection preserves the old policy.

## 4. Shared Cross-Platform Replay Fixture

[`fixtures/client-contract/cases.json`](../fixtures/client-contract/cases.json) is replayed identically across:
- Rust workspace unit tests (`crates/cn-client`),
- Desktop CLI process tests on Linux and Windows (`bins/cn/tests/client_contract.rs`),
- macOS Swift-to-Rust C ABI verification (`crates/cn-ffi/ProfileSummarySmoke.swift`).

Portable document restores accept only an authenticated, portable Clash YAML document.
`cn_profile_backup` operates on caller-owned memory; its return value is the output
length or zero on rejection. A rejection does not modify the output buffer. The
native and CLI document paths preserve UTF-8 comments, duplicate rules and line
endings. File exchange never moves the remote checkpoint or grants VPN access.

[`backup/desktop.json`](../fixtures/client-contract/backup/desktop.json) contains
public test-only CNS1 exports from the Windows and Ubuntu CLIs. Receivers must
restore the exact original bytes, including the two spaces before CRLF and both
identical rules. A wrong password or modified file must not publish a profile.

## 5. Runtime, Route Trace & Profile Diff Contract (`schema_version = 3`)

`cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION = 3` defines three shared, secret-redacted schemas serialized identically across Rust (`crates/cn-client::v2`), CLI (`bins/cn`), loopback controllers (`HttpControllerServer` and `--control`), and C ABI (`crates/cn-ffi`). Existing type names and `/v2` URLs stay stable. Trace and diff only change version.

Readers support one previous version (`RUNTIME_CONTRACT_MIN_SUPPORTED = 2`). For v2 snapshots, missing capabilities are all false and `takeover.available` is empty. Derive `takeover.mode` from `tun_active` first, then `proxy_listening` (`local_port`), otherwise `off`. Never infer availability from legacy activity.

**A page is shown only when its capability is true; no placeholders.** Only snapshots carry the top-level `capabilities` object.

| Snapshot field | Type | Meaning |
| --- | --- | --- |
| `capabilities.takeover.tun` | bool | Configured and allowed by host, including a live TUN session (Apple, Android, HarmonyOS). |
| `capabilities.takeover.system_proxy` | bool | Host explicitly supports OS proxy integration and a listener is bound. Default false. |
| `capabilities.takeover.local_port` | bool | A mixed listener is bound, including loopback `cn proxy`, Windows and Linux listener sessions. |
| `capabilities.traffic_history` | bool | Live snapshots include the 60-sample `traffic.history` ring, even before the first sample. No persistence implied. |
| `capabilities.health_probes` | bool | Active session-only automatic group probes. Missing means unsupported. This is not the persistent CLI interval setting. |
| `capabilities.requests` | bool | Request observation is active. `cn proxy serve` keeps the existing CLI log unless `--private-request-control` is selected. Native sessions start with observation off. `cn requests --http-error` selects observed codes >= 400. `--unanswered` selects missing status, including pending requests, not necessarily failed connections. `--failed` includes both. |
| `capabilities.rewrite` | bool | True only while a nonempty Mixed rewrite plan is active. Order: Map Local → URL rewrite → request headers → policy routing → response headers → bounded response body/JSON rewrite (<= 1 MiB). Offline reviews and paused plans do not qualify. Only the separate, explicitly authorized CLI MITM path can rewrite HTTPS after upstream verification. |
| `capabilities.path_probe` | bool | The host enabled path probing (`ProxyRuntime::set_path_probe_enabled`) and this build has a backend (`cn_dataplane::path_probe::supported()`: Linux non-OHOS, macOS). True for `cn proxy serve` on those systems; false on FFI/mobile hosts and Windows. A probe may still fail at runtime (sandboxed sockets); the reason is returned to the caller and nothing is cached. Node latency probes do not imply path probing. |
| `capabilities.mitm` | bool | True only when `cn proxy serve` is explicitly started with `--mitm-ca-dir DIR` (initialized via `cn mitm init`, owner-only private key, not revoked) and one or more authorized `--mitm-host` patterns (never bare `*`), and MITM is currently enabled (`GET`/`PUT /v2/mitm`). Upstream TLS certificates are always verified against the runtime root store; untrusted upstream certs fail closed. |
| `capabilities.modules`, `scripts`, `subscriptions` | bool each | All false on every host and edition. |
| `takeover.mode` | string | Active takeover, in priority order: `tun`, `system_proxy`, `local_port`, `off`. Independent of routing `mode`. |
| `takeover.available` | string[] | Enabled takeover bits in the same order; excludes `off`. |

`Capabilities::for_host` takes verified support, not OS or edition guesses. `ProxyRuntime::set_host_capabilities` and `cn_runtime_set_capabilities(handle, flags)` replace per-runtime declarations. Combine `CN_CAP_TUN` (1), `CN_CAP_SYSTEM_PROXY` (2) and `CN_SYSTEM_PROXY_ACTIVE` (4, requires 2). Pass zero to clear. Declaring support does not activate TUN or change OS settings.

### 5.1 Live Runtime Snapshot (`RuntimeSnapshotV2`, `origin = "live_runtime"`)

Returned by `ProxyRuntime::snapshot_v2(tun_active)`, `GET /v2/snapshot`, `--control` `{"op":"snapshot"}`, `cn status --json`, `cn_runtime_snapshot_json(handle)`, and `cn_tun_snapshot_json(handle)`:

- `schema_version`: `3`
- `capabilities`: host and runtime flags as above.
- `origin`: `"live_runtime"`
- `status`: `"ok"`
- `sampled_unix_ms`: UTC epoch milliseconds when the snapshot was captured.
- `mode`: `"rule" | "global" | "direct"`
- `engine`: `"rust-native" | "mihomo" | "sing-box" | "xray"`
- `rule_count`: active compiled rule count.
- `takeover.dns_mode`: active `fake-ip` or `redir-host` policy, omitted without a resolver. If `dns_enabled` is true but the mode is missing or unrecognized, report unknown. Never infer the mode from mapping counts or capacity: a reload preserves active mappings.
- `takeover`: `{ "mode", "available", "proxy_listening", "listen_addr", "tun_active", "network_scope", "dns_enabled", "sniff_enabled", "fake_ip_pool", "kill_switch", "kill_switch_tripped" }` where `fake_ip_pool` reports `{ "ipv4_used", "ipv4_capacity", "ipv6_used", "ipv6_capacity" }` when `SharedDns` is attached. When `kill_switch` is armed, abnormal fault trips (`PUT /v2/kill-switch` `{"action":"trip"}`) close active sessions and reject all new TCP/UDP traffic (including `DIRECT`) until explicitly recovered (`{"action":"reset"}`) or disarmed (`{"enabled":false}`). Voluntary disconnect (`{"action":"disconnect"}`) closes active sessions without tripping the Kill Switch.
  `cn status`, `cn cui`, `cn tui` and Linux diagnostics distinguish a listening port from permission to forward traffic. **故障阻断待命** means armed but not tripped; **内核已阻断** means even DIRECT is blocked by this runtime. This does not install a system firewall or protect other applications after the process exits. Only two explicit `false` booleans mean **故障阻断关闭**. Missing, non-boolean or inconsistent observations show **阻断状态未确认** without discarding the rest of the snapshot. The picker shows its last snapshot; the dashboard labels stale data when its controller disconnects.
- A fault trip cancels latency, exit and path probes and manual upstream DNS lookups, including pending targets in a probe batch. Reset allows new requests, not the interrupted batch. Local Fake-IP reverse lookup does not send traffic. A session-only health grant expires on trip or voluntary disconnect and requires new consent after reset. This is a runtime guard, not an OS firewall.
- Disconnect or a fault also ends pending Mixed handshakes and SOCKS5 UDP associations. While blocked, the runtime denies UDP exchanges and drops incoming TUN packets (including TCP and UDP DNS) without queuing them for retry. Reset or disarming permits new sessions, not unread replies or work queued before the interruption. The controller's `closed` count covers tracked connections, not dropped packets or every TUN flow.
- `traffic`: `{ "up_bps", "down_bps", "bytes_uploaded", "bytes_downloaded", "history": [{ "unix_sec", "up_bps", "down_bps" }], "daily"? }` (bounded 60-sample ring). The lifetime counters are not today's totals.
  - `daily` contains the local `date` (`YYYY-MM-DD`), `from_unix_ms`, `uploaded`, `downloaded`, 24 `hourly` byte pairs, up to seven recorded `days` (date and byte pair), `routes` (policy, actual node, measured country code and byte pair), and `persisted`. Closed connections count. Absent dates are not zero days; a failed checkpoint does not discard restored bytes.
  - `observed_hours` is a 24-bit integer. Bit `h` means the runtime sampled or recorded I/O in local hour `h`; it does not imply a full hour of uptime. Repeated hours share a bit. A clear bit and zero bytes mean no sample, even between the first and last timestamps. Positive byte counts always remain visible. Only older snapshots without the field use the same-day time range as an estimate. On importing older history, only nonempty hours establish past observations.
- `counts`: `{ "active_connections", "total_connections", "direct_connections", "proxied_connections", "rejected_connections" }`.
- `group_order` & `groups`: ordered group names (including `GLOBAL`) mapped to `{ "name", "kind", "now", "all", "url" }`.
- `nodes`: map of outbound proxy nodes with `"protocol"`, `"udp"`, `"dialer_proxy"`, `"active_connections"`, `"success_count"`, `"failure_count"`, `"healthy"`, `"last_error"`, `"last_sample_unix_ms"`, and the **4 locally measurable node metrics**:
  - Interpret `healthy` as routing eligibility, initially true. Report measured availability only after `probe_rtt_ms` or `last_rtt_ms` is present (including zero), or a success or failure count is nonzero. A handshake, exit check or `last_sample_unix_ms` alone is not a result. With no observed nodes show “未采样”; otherwise count observed healthy nodes against the entire configured inventory. A successful active probe alone does not supply passive success or disconnect statistics.
  1. `handshake_rtt_ms`: outbound transport/TLS handshake RTT (`Option<u64>`).
  2. `probe_rtt_ms`: last successful end-to-end HTTP(S) probe RTT (`Option<u64>`). Zero is a measurement. If `last_error` is `timed_out`, the terminal shows **超时** instead of presenting that earlier result as current. `cn nodes --json` retains the recorded value. A failed exit check alone does not invalidate it. A sample dated after the snapshot has no known age.
     On a narrow terminal, `cn nodes` groups labeled readings under the full node name rather than wrapping the table header. Redirection keeps the plain column format.
     `cn nodes --filter all|timeout|mismatch|unverified` applies the same filter to the table and JSON. In CUI and the TUI policy page, F12 cycles these filters for group members. CUI also keeps the typed name or protocol query. Timeout requires a current `timed_out` probe error, not an old RTT. Mismatch needs a current measured country and a conflicting name hint. Unverified means the measured region is unknown, including expired, failed or future observations. Non-node policies are shown only under `all`. Filtering changes neither routing nor the saved selection.
     `cn cui` wraps detail fields under the same member so its probe result, historical EWMA, counts and error remain readable. If the count pair cannot fit on one line it is labeled `OK=` and `FAIL=` separately.
  3. `ewma_rtt_ms` (plus `last_rtt_ms`): passive/active EWMA latency (`Option<u64>`).
  4. `exit_observation`: `{ "exit_ip", "country_code", "asn", "observed_unix_ms" }` (`Option<ExitObservation>`, IP-validated so arbitrary upstream bodies are never echoed).
  - `path` (optional, omitted when absent): last path probe to the node entrance (`PathSummaryV2` = `cn_rules::asn::PathSummary`), filled from the runtime cache after `ProxyRuntime::probe_node_path` / `--control` `{"op":"path","node":N}` / `cn path N --control ADDR`. Fields: `hops`; `details[]` `{ "ttl", "addr" (null = silent), "asn", "name", "class", "rtt_ms" }`; `segments[]` `{ "asn", "name", "class", "hops", "first_ttl" }` (adjacent hops merged); `silent_from`, `silent_tail_from` (“第 N 跳起无响应”), `silent_hops`, `unmapped_hops`; `verdict` / `observed_verdict` `{ "kind": "optimized"|"ordinary"|"subscription"|"unknown", "label"? }`; `verdict_source`; `note`. `class` is `metro|backbone|premium|international|unknown`. ASN mapping uses an offline CNAS table set by the host (`ProxyRuntime::set_asn_table`, `cn proxy serve --asn-table`); without one every hop is unmapped and the verdict is `unknown`. Only the route up to the node entrance is visible; nodes behind `dialer-proxy` are not probed. v2/v3 readers without this field ignore it.
- `connections`: active sessions with real-time per-session `upload_bps` and `download_bps`, cumulative `upload`/`download`, `rule`, `rule_index`, `rule_kind`, `dns_status` (`"fake_ip_recovered" | "dns_resolved" | "numeric_ip" | "domain_passthrough"`), and `chains`.
- `events`: bounded ring (max 128) of `{ "seq", "unix_ms", "kind", "subject", "detail" }` (`mode_changed`, `group_selected`, `profile_reloaded`, `rules_updated`, `node_failure`, `probe_completed`, `dns_error`, `memory_warning`) with credentials, UUIDs, PSKs, and bearer tokens stripped.
- `requests`: present only when `capabilities.requests` is true. A bounded ring (default 256, oldest evicted first, oldest listed first) of `{ "seq", "unix_ms", "connection_id", "protocol" (`http`/`https`), "method", "url", "user_agent", "rule", "rule_kind", "chains", "node", "status", "upload", "download" }`. HTTPS entries record only the SNI host as `url` and have no method or User-Agent. HTTP URLs drop userinfo, query strings and fragments before storage. URL rules still see query strings. `status` is the observed HTTP response code or null; `upload`/`download` are the carrying connection's counters. v2 readers ignore this field.

Only a final HTTP/1.x response (including a 101 upgrade) supplies `status`.
Informational responses such as 100 and 103 are skipped. Before a final response,
an observed upstream transport error may supply `failure`: `upstream_reset`,
`upstream_timeout` or `upstream_io`. No raw cause is returned. Ignore unknown
codes. A missing status alone does not imply failure: waiting, clean EOF and
encrypted data need not produce either field. `--unanswered` still means no
observed status, including records with a transport error.

Disabling request observation clears its history. Re-enabling it only records
connections created after the new grant. A successful profile reload or subscription
switch clears the ring and excludes older connections, even if their first request
was still arriving. Failed changes preserve the previous view and active connections.

For local, private summaries only, use `cn_runtime_set_request_capture` or
`cn_tun_set_request_capture` (1 to opt in, 0 to stop, return 0 for success).
Desktop hosts using the CLI may start with `--private-request-control` and an
explicit `--http-controller` and `--controller-secret`, then send authenticated
`PATCH /v2/request-capture` with `{"enabled":true}` or `{"enabled":false}`.
Without the host grant the operation returns 403. Read back `capabilities.requests`.
Consent expires on successful reload, subscription replacement or session end.

Private capture retains up to 64 summaries in memory. URL is empty, User-Agent
is absent or null, and unrecognized HTTP methods are omitted. The rule is a
built-in label or kind and index. Chains use `DIRECT`, `REJECT`, or session-local
`NODE-` and `GROUP-` pseudonyms. No request body, headers, host or path are kept
in this ring. These are summaries of forwarded streams, not a log of denied
connections. Do not persist them or include them in shared diagnostics.

For a trusted profile only, after explicit user confirmation, invoke
`cn_runtime_set_health_probes` on a bound Mixed listener or `cn_tun_set_health_probes`
on a live tunnel. Pass 1 to enable, 0 to stop; zero return means accepted. Read
`capabilities.health_probes` back. The desktop CLI host can instead start with
`--session-health-probes` (not with `--health-check-interval-secs` or `--health-check-url`).
It visits automatic groups' test URLs through their leaf proxies immediately and
300 seconds after each round. This can contact third parties or local addresses.
An empty target list or invalid URL rejects activation. Stop or successful profile
replacement revokes the grant. A rejected replacement preserves it. Downloading a
subscription never starts a probe.

### 5.2 Hop-by-Hop Route Trace (`RouteTraceV2`)

Shared by `cn_client::trace_offline_with_assets` (`origin = "offline_profile"`) and `ProxyRuntime::trace_live` / `GET /v2/trace` / `--control` `{"op":"trace"}` / `cn_runtime_trace_json` (`origin = "live_runtime"`). A target lookup against either policy is `[ESTIMATED / 预计]`. Only a live trace returning the requested connection ID is `[OBSERVED / 已观测]`:

- `input`: `{ "target", "domain", "ip", "port", "network", "process", "connection_id" }`.
- `mode`: `"rule" | "global" | "direct"`.
- `dns_step`: `{ "status", "recovered_domain", "mapped_fake_ip", "resolved_ip" }`. Live target traces inspect the Fake-IP pool via side-effect-free peek helpers without allocating new Fake-IP entries; tracing by `--id <CONN_ID>` reconstructs the exact observed session route.
- `rule_step`: `{ "status": "matched" | "needs_address" | "no_match" | "bypassed_by_mode", "rule_index", "kind", "target" }`.
- `group_hops`: ordered `[{ "group", "kind", "selected" }]` hops from initial group target to leaf outbound.
- `outbound_chain`: ordered `dialer_proxy` hops from entry proxy to exit proxy (`[{ "node", "protocol", "healthy", "rtt_ms", "ewma_rtt_ms" }]`, zero credentials). Hop `healthy` is nullable: `null` for offline or unmeasured hops, `true` or `false` only after a connection outcome or a probe. Looking up a route is not a measurement.
- `final_action`: `"direct" | "reject" | "reject_drop" | "proxy" | null`.

### 5.3 Static Profile Diff (`ProfileDiffV2`, `origin = "offline_profile"`)

- `source_range` on successful comparisons: `{old_lines, new_lines, first_line, old_span, new_span}`. Line numbers start at one. Compare exact UTF-8 bytes including comments, CRLF and final terminators. `first_line: null` means identical bytes; absent means no comparison available. The spans enclose every difference after trimming the common prefix and suffix, not a count of changed rows. A pure insertion has `old_span: 0`. No source text is included in this field.

Returned by `cn_client::diff_profiles(old_format, old_bytes, new_format, new_bytes, sample_targets)` and `cn profile diff --json`:

- `old_profile_id`, `new_profile_id`, `old_mode`, `new_mode`, `mode_changed`.
- `nodes`: `{ "added", "removed", "changed", "unchanged_count" }` (secret-redacted).
- `groups`: `{ "added", "removed", "changed", "unchanged_count" }` (membership, default selection, and order diffs).
- `rules`: `{ "old_count", "new_count", "equal", "order_changed", "added_lines", "removed_lines" }`. Repeated lines count separately. Match occurrences in file order; `order_changed` compares only matched occurrences. Content and order can both change. Each list contains at most 64 unmatched lines in document order, not a total. The CLI text summary reports `content_changed` without printing these lines.
- `evaluated_targets` & `target_changes`: sample targets whose matched rule, outbound hop chain, or `final_action` changed between the two profiles.

### 5.4 Controller & C ABI Surface (v3 payloads)

| Surface | Operation | Description |
|---|---|---|
| HTTP REST | `GET /v2/snapshot` | Full `RuntimeSnapshotV2` (`tun_active = false`). |
| HTTP REST | `GET /v2/trace?target=...&ip=...&port=...&network=...&process=...&id=...` | Live `RouteTraceV2` for a target or active connection ID. |
| HTTP REST | `POST /v2/probe` | Detailed probe (`handshake_rtt_ms`, `delay_ms`, optional `exit_url` exit-IP observation) for one `target` or all proxy nodes. |
| `--control` JSON-line | `{"op":"snapshot"}`, `{"op":"trace",...}`, `{"op":"probe",...}`, `{"op":"connections"}`, `{"op":"close_connection",...}` | Loopback control socket equivalents consumed by `cn status`, `cn trace`, `cn latency`, `cn mode`, `cn groups`, `cn nodes`, `cn connections`, and `cn traffic`. |
| `cn-ffi` C ABI | `cn_runtime_snapshot_json`, `cn_runtime_trace_json`, `cn_tun_snapshot_json` | Owned NUL-terminated UTF-8 JSON pointers released via `cn_json_free` (`cn_tun_snapshot_json` sets `tun_active: true`). |
