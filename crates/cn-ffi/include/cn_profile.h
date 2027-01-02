#ifndef CN_PROFILE_H
#define CN_PROFILE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define CN_FORMAT_CLASH 0u
#define CN_FORMAT_SURGE 1u
#define CN_FORMAT_SINGBOX 2u

#define CN_MODE_RULE 0u
#define CN_MODE_GLOBAL 1u
#define CN_MODE_DIRECT 2u

#define CN_MAX_PROFILE_BYTES 8388608u

/* Worker only: isolated test traffic; does not read profiles or touch VPNs.
 * mode: 0 Redir-Host, 1 Fake-IP. capture: 1 includes this test's two IP
 * packets in pcap_hex, 0 never returns packet bytes. No persistence or logging.
 * Free with cn_json_free. Other flags or an internal failure return NULL. */
char *cn_dns_lab_json(uint32_t mode, uint32_t capture);

/* Worker only. Dedicated absolute private directory, 1..4096 UTF-8 bytes.
 * One status, init or fingerprint-checked revoke request (1..512 JSON bytes).
 * No trust installation or session control. Free with cn_json_free. */
char *cn_ca_manage_json(const uint8_t *directory, size_t directory_len,
                        const uint8_t *request, size_t request_len);

/* Private local module collection. Existing absolute directory (1..4096 bytes),
 * Clash profile (1..8 MiB), operation JSON (1..2 MiB), NULL/0 to preview or
 * a 64-byte reviewed revision to confirm. A confirmed render contains private
 * profile text. Never log it. rewrite_inspect and rewrite_test are read-only
 * (NULL/0 only); never log the request URL. No live apply. Free with cn_json_free. */
char *cn_module_library_json(const uint8_t *dir, size_t dir_len,
                             const uint8_t *profile, size_t len,
                             const uint8_t *operation, size_t op_len,
                             const uint8_t *expected, size_t expected_len);

/* Explicit user grant for one HTTPS remote_add or remote_update only.
 * Same bounds and ownership as cn_module_library_json. Both preview and
 * confirmation block on a fresh download; use a worker. Never log the input. */
char *cn_module_remote_json(const uint8_t *dir, size_t dir_len,
                            const uint8_t *profile, size_t len,
                            const uint8_t *operation, size_t op_len,
                            const uint8_t *expected, size_t expected_len);

/* Offline node lists: 1..16 MiB UTF-8 request, NULL/0 for preview or the
 * exact preview's 64-byte revision to render. The rendered document contains
 * credentials. Never log either buffer. Free results with cn_json_free. */
char *cn_node_list_json(const uint8_t *request, size_t len,
                        const uint8_t *expected, size_t expected_len);
/* Offline typed rule, module or subscription artifact. Same ownership and
 * limits as cn_node_list_json; never applies the output to a live session. */
char *cn_sub_artifact_json(const uint8_t *request, size_t len,
                           const uint8_t *expected, size_t expected_len);
/* Complete static profile, not node lists. JSON {from,to,profile}. Review
 * before exporting, release with cn_json_free, never log request or result. */
char *cn_profile_conversion_json(const uint8_t *request, size_t len,
                                 const uint8_t *expected, size_t expected_len);

/* Pure composition. Pass a UTF-8 flat settings object (<=64 KiB). The profile
 * returned in the owned JSON can contain secrets; never log or sync it. Free
 * with cn_json_free. Always use the returned format with the resulting bytes.
 * A refusal is {"status":"invalid"}. It carries "reason":"lossy_conversion" when
 * an override on a Surge or sing-box source would drop fields. */
char *cn_profile_runtime_json(uint32_t format, const uint8_t *profile, size_t len,
                              const uint8_t *settings, size_t settings_len);

/* Read-only candidate report, same input bounds as cn_profile_runtime_json.
 * Returns settings sources, safe scalar values and revisions, never profile bytes.
 * Refusals match cn_profile_runtime_json. No write or live apply. Free non-NULL
 * results with cn_json_free. */
char *cn_profile_settings_json(uint32_t format, const uint8_t *profile, size_t len,
                               const uint8_t *settings, size_t settings_len);

#ifdef CN_ENABLE_NATIVE_SCRIPTS
/* Requires cn-ffi built with native_scripts. Blocking, local reviewed script only.
 * Both UTF-8 buffers are bounded to 256 KiB. Pass {schedule,now,last_attempt,input}
 * as JSON: now is RFC3339, last_attempt an absolute Unix minute or null, and
 * input an object. Serialize calls per job and retain attempted_minute even
 * on script_error. No scheduling, I/O or OS notifications occur here.
 * Release returned JSON with cn_json_free. NULL indicates an invalid buffer. */
char *cn_script_cron_tick_json(const uint8_t *source, size_t source_len,
                              const uint8_t *request, size_t request_len);
/* Same tick contract, plus one user-approved canonical public IPv4 HTTPS URL
 * (1..8192 UTF-8 bytes). Only exact GETs are allowed. Never take this URL from
 * script input. An invalid URL returns invalid_policy before script execution. */
char *cn_script_cron_get_tick_json(const uint8_t *source, size_t source_len,
                                  const uint8_t *request, size_t request_len,
                                  const uint8_t *url, size_t url_len);
#endif

/* Blocking: use a worker thread and a trusted, private staging directory.
 * Request is UTF-8 JSON (<= 64 KiB); never accept a request from a profile.
 * A provider 401/403 includes code="access_denied" alongside error, not status.
 * After a push, restore access and check status before attempting another write.
 * Use cn_json_free on the returned status. NULL means invalid input/internal error. */
char *cn_profile_sync_json(const uint8_t *directory, size_t directory_len,
                           const uint8_t *request, size_t request_len);

/* Blocking, memory only. Encode one portable Clash YAML document as CNS1, or
 * authenticate and validate it when restore is true. No settings or baseline.
 * Input/output sizes differ by CN_PROFILE_BACKUP_OVERHEAD. YAML is 1 byte to
 * CN_MAX_PROFILE_BYTES; password is 1..1024 bytes. Supply non-overlapping
 * buffers. Returns bytes written, or 0 without touching output on failure. */
#define CN_PROFILE_BACKUP_OVERHEAD 61u
size_t cn_profile_backup(bool restore, const uint8_t *input, size_t input_len,
                         const uint8_t *password, size_t password_len,
                         uint8_t *out, size_t capacity);

#define CN_MAX_PREFERENCE_VAULT_BYTES 65620u
/* Memory only, worker thread. Input: local sparse settings JSON (<=64 KiB),
 * or a typed CNS1 preference object (restore, <=65620 bytes). selection is a
 * nonempty JSON array of unique portable keys (<=512 bytes); password 1..1024
 * bytes. Export writes CNS1, restore writes only the selected JSON overrides
 * (no trailing NUL). A 512-byte output buffer suffices for the current keys.
 * No aliasing. Returns 0 without writing on failure. Preview and confirm before
 * merging overrides; never replace all local preferences with the result. */
size_t cn_preferences_backup(bool restore, const uint8_t *input, size_t input_len,
                             const uint8_t *selection, size_t selection_len,
                             const uint8_t *password, size_t password_len,
                             uint8_t *out, size_t capacity);

/* Blocking HTTPS preference transfer, worker only. Request (1..65536 UTF-8
 * bytes): {storage: profile sync request with action push/pull, selection:
 * [keys], local: selected sparse JSON as a string, context: host revision,
 * expect_revision?: preview revision}. No directory or profile. Omitting
 * expect_revision is read-only. A pulled subset still needs the host's
 * checked local transaction. Never log the payload. Free with cn_json_free. */
char *cn_preferences_sync_json(const uint8_t *request, size_t request_len);

/* Returns the shared teaching sample profile (Clash YAML, fictional nodes, no secrets)
 * as static NUL-terminated UTF-8. Valid for the life of the process; do not free it.
 * Hosts load it as a separate profile named "示例配置 Sample" and never auto-connect. */
const char *cn_profile_sample(void);

/* Returns owned, NUL-terminated UTF-8 JSON for an offline inspection. Pass NULL/0
 * for an omitted destination. A supplied destination must be 1–255 UTF-8 bytes.
 * A NULL profile with length zero means an empty profile. NULL with a nonzero
 * length is an ABI error and returns NULL. Oversize profiles yield input_too_large
 * without reading profile bytes. Release each returned pointer with cn_json_free. */
char *cn_profile_inspect_json(uint32_t format, const uint8_t *profile, size_t len,
                              const uint8_t *destination, size_t destination_len);

/* Returns owned, NUL-terminated Contract v3 offline route trace JSON (`RouteTraceV2`,
 * `origin = "offline_profile"`). `destination` must be non-null (1–255 UTF-8 bytes),
 * `port` may be 0 when unspecified, and `is_udp` must be 0 (TCP) or 1 (UDP).
 * Release each non-null pointer with cn_json_free. */
char *cn_profile_trace_json(uint32_t format, const uint8_t *profile, size_t len,
                            const uint8_t *destination, size_t destination_len,
                            uint16_t port, int32_t is_udp);

/* Returns owned, NUL-terminated Contract v3 static profile diff JSON (`ProfileDiffV2`,
 * `origin = "offline_profile"`) comparing two profiles and built-in sample targets.
 * Release each non-null pointer with cn_json_free. */
char *cn_profile_diff_json(uint32_t old_format, const uint8_t *old_ptr, size_t old_len,
                           uint32_t new_format, const uint8_t *new_ptr, size_t new_len);

/* Up to 32 field paths and types, no profile values. Offset is zero-based.
 * Returns owned {fields:[{path,kind}],total,next}; next is null on the last page.
 * Pass 1..262144 UTF-8 bytes. Invalid input returns NULL. Free with cn_json_free. */
char *cn_profile_fields_json(const uint8_t *profile, size_t len, size_t offset);

/* Offline Clash YAML only (1..262144 bytes). Key 1..32, value 1..1024 UTF-8 bytes.
 * Keys: mode, mixed-port, allow-lan, ipv6, log-level, dns.enable, dns.ipv6,
 * dns.enhanced-mode, node.N.port, node.N.server, group.N.member.M and rule.N.
 * Indices are zero-based in source order, excluding implicit built-ins. Returns
 * {start,end,replacement}, a half-open UTF-8 byte range in this exact snapshot.
 * For explicit block rules, rule.list takes an offset and returns {rules,total,next}
 * with up to 32 {start,end} ranges, not values. rule.insert.N takes a rule,
 * rule.delete.N takes "delete", rule.move.N takes a final index. These return
 * {start,end,parts}: replace [start,end) with the concatenation of literal strings
 * and {start,end} ranges copied from the original draft, not a partially edited one.
 * NULL means invalid, unsupported, or unchanged. Free with cn_json_free.
 * Never publish without checking the original snapshot and confirming a diff. */
char *cn_profile_patch_json(const uint8_t *profile, size_t len,
                            const uint8_t *key, size_t key_len,
                            const uint8_t *value, size_t value_len);

/* Caller supplies an existing absolute app-private directory (1..4096 UTF-8 bytes).
 * A NULL/0 revision creates only; otherwise pass 64 lowercase SHA256 hex bytes.
 * Owned JSON status is saved (with revision), conflict, busy, invalid or io.
 * Never activates the document. Free with cn_json_free. */
char *cn_profile_save_json(const uint8_t *dir, size_t dir_len,
                           const uint8_t *profile, size_t len,
                           const uint8_t *expected, size_t expected_len);

/* Free an unmodified JSON result exactly once. NULL is accepted. */
void cn_json_free(char *json);

/* Writes a deterministic CNRB file with a SHA-256 payload digest. The compiler
 * emits v2 unless PROTOCOL, URL-REGEX, USER-AGENT or SUBNET occurs in a rule
 * (including a logical leaf), in which case it emits v3. */
uint32_t cn_compile_cnrb_file(uint32_t format, const uint8_t *profile, size_t profile_len,
                              const uint8_t *out_path, size_t out_path_len, uint32_t *rule_count);

/* Returns an owned decision JSON object from a SHA-256-verified CNRB v1-v3 file, or
 * NULL on failure. Keep the file stable during the call. Path is nonempty UTF-8 up to
 * CN_MAX_PROFILE_BYTES, destination 1–255 UTF-8 bytes, port 0 if
 * unspecified, is_udp 0 (TCP) or 1 (UDP). Release with cn_json_free. */
char *cn_cnrb_query_json(const uint8_t *path, size_t path_len, const uint8_t *destination,
                         size_t destination_len, uint16_t dst_port, int32_t is_udp);

typedef struct CNRuntimeHandle CNRuntimeHandle;

typedef struct {
    uint64_t total_connections;
    uint64_t rejected_connections;
    uint64_t bytes_uploaded;
    uint64_t bytes_downloaded;
    uint32_t active_connections;
    uint32_t rule_count;
} CNRuntimeStats;

/* Opens a reloadable dataplane runtime (optionally backed by a memory-mapped `CNRB` file and/or loopback Mixed listener). */
CNRuntimeHandle *cn_runtime_open(
    uint32_t format,
    const uint8_t *profile,
    size_t profile_len,
    const uint8_t *cnrb_path,
    size_t cnrb_path_len,
    int enable_dns,
    uint16_t listen_port,
    uint16_t *bound_port
);

/* UTF-8 JSON object mapping unique group names to members, at most 65536 bytes.
 * NULL/0 means no choices. Invalid choices fail before opening the listener. */
CNRuntimeHandle *cn_runtime_open_with_selections(uint32_t format, const uint8_t *profile,
    size_t profile_len, const uint8_t *cnrb_path, size_t cnrb_path_len, int enable_dns,
    uint16_t listen_port, uint16_t *bound_port, const uint8_t *selections, size_t selections_len);

uint32_t cn_runtime_select_group(
    const CNRuntimeHandle *handle,
    const uint8_t *group,
    size_t group_len,
    const uint8_t *member,
    size_t member_len
);

uint32_t cn_runtime_reload(
    const CNRuntimeHandle *handle,
    uint32_t format,
    const uint8_t *profile,
    size_t profile_len,
    const uint8_t *cnrb_path,
    size_t cnrb_path_len
);

/* Atomically switch subscription and replace all choices. NULL/0 restores defaults. */
uint32_t cn_runtime_reload_with_selections(const CNRuntimeHandle *handle, uint32_t format,
    const uint8_t *profile, size_t profile_len, const uint8_t *cnrb_path, size_t cnrb_path_len,
    const uint8_t *selections, size_t selections_len);

uint32_t cn_runtime_stats(const CNRuntimeHandle *handle, CNRuntimeStats *out);

uint32_t cn_runtime_get_mode(const CNRuntimeHandle *handle, uint32_t *out_mode);
uint32_t cn_runtime_set_mode(const CNRuntimeHandle *handle, uint32_t mode);
/* 1: explicit local opt-in for anonymous request summaries; 0: stop and erase.
 * Returns zero on success. Confirm via capabilities.requests on the live snapshot. */
uint32_t cn_runtime_set_request_capture(const CNRuntimeHandle *handle, uint32_t enabled);
/* Explicit opt-in on a live Mixed listener: probe automatic groups now and
 * 300s after each round. 0 stops, 1 starts; confirm capabilities.health_probes.
 * Group URLs may reach third parties or local addresses. Trust the profile first. */
uint32_t cn_runtime_set_health_probes(const CNRuntimeHandle *handle, uint32_t enabled);
/* Local trusted host only. Read {"op":"status"}, then submit arm/disarm/reset
 * or start/stop with the reviewed revision. Free the result with cn_json_free. */
char *cn_runtime_network_json(const CNRuntimeHandle *handle, const uint8_t *request, size_t len);
/* Interactive tests only. Private status, begin, cancel, clear, sanitized report.
 * Do not persist status or raw results. Free the response with cn_json_free. */
char *cn_runtime_measurements_json(const CNRuntimeHandle *handle, const uint8_t *request, size_t len);

/* Shrinks dynamic caches (such as Fake-IP mappings) under OS memory pressure. */
uint32_t cn_runtime_memory_warning(const CNRuntimeHandle *handle, size_t *evicted_entries);
/* Clear upstream DNS answers only. Keep Fake-IP bindings and current flows. */
int32_t cn_runtime_clear_dns_cache(const CNRuntimeHandle *handle);

/* Reports the host network to every runtime and TUN session, including ones opened later.
 * `json` is NUL-terminated UTF-8:
 *   {"ssid":"Home","bssid":"aa:bb:cc:dd:ee:ff","router":"192.168.1.1","kind":"wifi"}
 * Every key is optional; `kind` is "wifi", "wired" or "cellular". Pass NULL, "null" or "{}"
 * when the network is unknown: SUBNET rules then never match and ssid/subnet groups use
 * their default policy. Returns 0 on success, 1 on invalid JSON, 2 on internal failure. */
uint32_t cn_runtime_set_network_context(const char *json);

#define CN_RUNTIME_CONTRACT_SCHEMA_VERSION 3
#define CN_RUNTIME_CONTRACT_MIN_SUPPORTED 2
#define CN_CAP_TUN 1u
#define CN_CAP_SYSTEM_PROXY 2u
#define CN_SYSTEM_PROXY_ACTIVE 4u
/* Replace host declarations. TUN requires configuration and permission; ACTIVE
 * requires SYSTEM_PROXY. Local port and history come from the live runtime.
 * Returns 0 on success, 1 on invalid handle/flags, 2 on internal failure. */
uint32_t cn_runtime_set_capabilities(const CNRuntimeHandle *handle, uint32_t flags);

/* Returns owned NUL-terminated Contract v3 runtime snapshot JSON, or NULL on invalid handle.
 * Release with cn_json_free. */
char *cn_runtime_snapshot_json(const CNRuntimeHandle *handle);
/* Current local Mixed listener only, not TUN. Call off the UI thread.
 * status/revoke may pass NULL/0 for dir and profile. activate needs the
 * reviewed module directory and original Clash source. Operation JSON is
 * 1..1024 bytes. Release each non-NULL report with cn_json_free. */
char *cn_runtime_rewrite_json(const CNRuntimeHandle *handle, const uint8_t *dir, size_t dir_len,
    const uint8_t *profile, size_t profile_len, const uint8_t *operation, size_t operation_len);
/* Synchronous; call off the UI thread. kind: 1 = A, 28 = AAAA, 12 = local
 * Fake-IP reverse lookup. Never allocates a mapping. Release with cn_json_free. */
char *cn_runtime_dns_query_json(const CNRuntimeHandle *handle, const uint8_t *name, size_t len, uint8_t kind);

/* Returns owned NUL-terminated Contract v3 live route trace JSON, or NULL on invalid input.
 * Pass port 0 when unspecified. Release with cn_json_free. */
char *cn_runtime_trace_json(
    const CNRuntimeHandle *handle,
    const uint8_t *target_ptr,
    size_t target_len,
    uint16_t port
);

/* Routes a raw IPv4+UDP L3 packet through the runtime and writes the checksummed L3 reply frame. */
uint32_t cn_runtime_exchange_ipv4_udp(
    const CNRuntimeHandle *handle,
    const uint8_t *frame,
    size_t frame_len,
    uint16_t mtu,
    uint32_t timeout_ms,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

/* Stops any background listener, releases the runtime, and clears `*handle`. */
uint32_t cn_runtime_close(CNRuntimeHandle **handle);

typedef uint64_t CNTunHandle;

/* Bind aggregate traffic history at startup, off the UI thread. Use the same
 * existing absolute app-private directory (1..4096 UTF-8 bytes, no NUL) for
 * both modes, never a path from a profile. Keep the handle live until return.
 * 0 = attached; nonzero = not attached, continue with session statistics.
 * Check traffic.daily.persisted on subsequent snapshots for write failures. */
int32_t cn_runtime_history_dir(const CNRuntimeHandle *handle, const uint8_t *directory, size_t len);
int32_t cn_tun_history_dir(CNTunHandle handle, const uint8_t *directory, size_t len);

#if defined(__clang__)
typedef bool (* _Nullable CNSocketProtectFn)(void * _Nullable ctx, int32_t fd);
#else
typedef bool (*CNSocketProtectFn)(void *ctx, int32_t fd);
#endif

/* Opens a userspace L3 TUN runtime (`UserspaceTunEngine`). Disabled or invalid DNS,
 * or false auto-route, auto-detect-interface or strict-route, returns handle 0.
 * Check the live tun_active and dns_enabled flags before installing
 * system routes/resolvers. The optional UTF-8 CNRB path is NULL/0 when unused.
 * MTU must be 1280–9000, sniff must be 0 or 1. When `protect_fn` is non-null on Unix targets,
 * every outbound socket fd is passed to `protect_fn(protect_ctx, fd)` before connect/bind.
 * Returns 0 on failure. */
CNTunHandle cn_tun_open_with_protect(const uint8_t *profile, size_t profile_len,
                                     const uint8_t *cnrb_path, size_t cnrb_path_len,
                                     uint16_t mtu, uint8_t sniff,
                                     CNSocketProtectFn protect_fn, void *protect_ctx);

/* Same selection contract as cn_runtime_open_with_selections, before packet processing. */
CNTunHandle cn_tun_open_with_protect_and_selections(const uint8_t *profile, size_t profile_len,
    const uint8_t *cnrb_path, size_t cnrb_path_len, uint16_t mtu, uint8_t sniff,
    CNSocketProtectFn protect_fn, void *protect_ctx, const uint8_t *selections, size_t selections_len);

CNTunHandle cn_tun_open(const uint8_t *profile, size_t profile_len,
                        const uint8_t *cnrb_path, size_t cnrb_path_len,
                        uint16_t mtu, uint8_t sniff);

/* Status: 0 success, 1 would block, -1 invalid input or handle, -2 stopped/error.
 * Packets are raw IPv4/IPv6. Send copies the packet into a bounded queue.
 * Receive requires at least MTU bytes and modifies output only on success. */
int32_t cn_tun_send_packet(CNTunHandle handle, const uint8_t *packet, size_t len);
int32_t cn_tun_recv_packet(CNTunHandle handle, uint8_t *out, size_t cap, size_t *out_len);
int32_t cn_tun_set_mode(CNTunHandle handle, uint32_t mode);
/* Same consent and reset semantics as cn_runtime_set_request_capture. */
int32_t cn_tun_set_request_capture(CNTunHandle handle, uint32_t enabled);

/* Separate explicit host grant. One live TUN only, JSON request 1..512 bytes.
 * Status, start, stop, clear or export fixed TCP/UDP headers. Export contains
 * private packet metadata. Never log it. Release with cn_json_free. */
char *cn_tun_capture_json(CNTunHandle handle, const uint8_t *request, size_t len);
/* Same consent and ownership as cn_runtime_network_json, for this live TUN. */
char *cn_tun_network_json(CNTunHandle handle, const uint8_t *request, size_t len);
char *cn_tun_measurements_json(CNTunHandle handle, const uint8_t *request, size_t len);
/* Same consent semantics as cn_runtime_set_health_probes, for this TUN session. */
int32_t cn_tun_set_health_probes(CNTunHandle handle, uint32_t enabled);
int32_t cn_tun_select_group(CNTunHandle handle, const uint8_t *group_ptr, size_t group_len,
                            const uint8_t *member_ptr, size_t member_len);
/* Returns owned NUL-terminated Contract v3 live route trace JSON for a TUN session,
 * tracing either `conn_id != 0` or `target_ptr` (`1..=255` bytes). Release with cn_json_free. */
char *cn_runtime_trace_query_json(const CNRuntimeHandle *handle, const uint8_t *target_ptr,
                                  size_t target_len, uint16_t port, uint8_t udp, uint64_t conn_id);
char *cn_tun_trace_query_json(CNTunHandle handle, const uint8_t *target_ptr, size_t target_len,
                              uint16_t port, uint8_t udp, uint64_t conn_id);
char *cn_tun_trace_json(CNTunHandle handle, const uint8_t *target_ptr, size_t target_len,
                        uint16_t port, uint64_t conn_id);
int32_t cn_tun_memory_warning(CNTunHandle handle);
int32_t cn_tun_clear_dns_cache(CNTunHandle handle);
/* Returns owned NUL-terminated Contract v3 snapshot JSON (`tun_active: true`) for a live TUN
 * handle, or NULL on invalid/closed handle. Release with cn_json_free. */
char *cn_tun_snapshot_json(CNTunHandle handle);
char *cn_tun_dns_query_json(CNTunHandle handle, const uint8_t *name, size_t len, uint8_t kind);
/* Removes the handle and clears the caller's slot. A zero slot is already closed. */
int32_t cn_tun_close(CNTunHandle *handle);

#ifdef __cplusplus
}
#endif
#endif
