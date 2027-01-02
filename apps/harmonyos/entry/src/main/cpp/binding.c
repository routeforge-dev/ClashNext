#ifdef CN_NODE_HOST_TEST
#include <node_api.h>
#else
#include <napi/native_api.h>
#endif
#include "cn_profile.h"
#include "pump.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static napi_value error(napi_env env, const char *message) {
    napi_throw_error(env, NULL, message);
    return NULL;
}

static bool profile_arg(napi_env env, napi_value arg, void **data, size_t *length) {
    return napi_get_arraybuffer_info(env, arg, data, length) == napi_ok &&
           *data && *length && *length <= CN_MAX_PROFILE_BYTES;
}

static napi_value json_string(napi_env env, char *json) {
    napi_value value;
    napi_status status = napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &value);
    cn_json_free(json);
    return status == napi_ok ? value : NULL;
}

static napi_value owned_json(napi_env env, char *json) {
    if (!json) return error(env, "Native result unavailable");
    napi_value value = json_string(env, json);
    return value ? value : error(env, "Unable to return native result");
}

static napi_value inspect(napi_env env, napi_callback_info info) {
    napi_value args[1];
    size_t count = 1, length;
    void *bytes;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 1 ||
        !profile_arg(env, args[0], &bytes, &length)) return error(env, "Invalid Clash profile");
    return owned_json(env, cn_profile_inspect_json(CN_FORMAT_CLASH, bytes, length, NULL, 0));
}

// Validate restored pins against the exact Clash runtime without a listener, DNS or TUN.
static napi_value selection_preview(napi_env env, napi_callback_info info) {
    napi_value args[3];
    size_t count = 3, length, selections_len;
    void *bytes, *selections;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        !profile_arg(env, args[0], &bytes, &length) ||
        !profile_arg(env, args[1], &selections, &selections_len) || selections_len > 65536) {
        return error(env, "Invalid selection preview");
    }
    CNRuntimeHandle *runtime = cn_runtime_open_with_selections(CN_FORMAT_CLASH, bytes, length,
        NULL, 0, 0, 0, NULL, selections, selections_len);
    if (!runtime) return error(env, "Selection preview failed");
    char *json = cn_runtime_snapshot_json(runtime);
    cn_runtime_close(&runtime);
    return owned_json(env, json);
}

static napi_value profile_report(napi_env env, napi_callback_info info, bool include_profile) {
    napi_value args[3];
    size_t count = 3, length, settings_len;
    void *bytes, *settings;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        !profile_arg(env, args[0], &bytes, &length) ||
        !profile_arg(env, args[1], &settings, &settings_len) || settings_len > 65536) {
        return error(env, "Invalid runtime profile request");
    }
    if (include_profile) {
        return owned_json(env, cn_profile_runtime_json(CN_FORMAT_CLASH, bytes, length, settings, settings_len));
    }
    return owned_json(env, cn_profile_settings_json(CN_FORMAT_CLASH, bytes, length, settings, settings_len));
}

static napi_value runtime_profile(napi_env env, napi_callback_info info) {
    return profile_report(env, info, true);
}

static napi_value settings_profile(napi_env env, napi_callback_info info) {
    return profile_report(env, info, false);
}

static napi_value diff(napi_env env, napi_callback_info info) {
    napi_value args[2];
    size_t count = 2, old_len, new_len;
    void *before, *after;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        !profile_arg(env, args[0], &before, &old_len) ||
        !profile_arg(env, args[1], &after, &new_len)) return error(env, "Invalid comparison");
    return owned_json(env, cn_profile_diff_json(CN_FORMAT_CLASH, before, old_len,
                                                CN_FORMAT_CLASH, after, new_len));
}

static napi_value fields(napi_env env, napi_callback_info info) {
    napi_value args[3];
    size_t count = 3, length;
    void *bytes;
    double offset;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        !profile_arg(env, args[0], &bytes, &length) || length > 262144 ||
        napi_get_value_double(env, args[1], &offset) != napi_ok ||
        !(offset >= 0 && offset <= 262144) || offset != (size_t)offset) {
        return error(env, "Invalid field page");
    }
    return owned_json(env, cn_profile_fields_json(bytes, length, (size_t)offset));
}

static napi_value patch(napi_env env, napi_callback_info info) {
    napi_value args[4];
    size_t count = 4, length, key_len, value_len;
    void *bytes, *key, *value;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 3 ||
        !profile_arg(env, args[0], &bytes, &length) || length > 262144 ||
        !profile_arg(env, args[1], &key, &key_len) || key_len > 32 ||
        !profile_arg(env, args[2], &value, &value_len) || value_len > 1024) {
        return error(env, "Invalid field edit");
    }
    return owned_json(env, cn_profile_patch_json(bytes, length, key, key_len, value, value_len));
}

static napi_value save_profile(napi_env env, napi_callback_info info) {
    napi_value args[4];
    size_t count = 4, dir_len, length, expected_len;
    void *bytes;
    char dir[4097], expected[65];
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 3 ||
        napi_get_value_string_utf8(env, args[0], NULL, 0, &dir_len) != napi_ok ||
        !dir_len || dir_len >= sizeof(dir) ||
        napi_get_value_string_utf8(env, args[0], dir, sizeof(dir), &dir_len) != napi_ok ||
        dir[0] != '/' || strlen(dir) != dir_len || !profile_arg(env, args[1], &bytes, &length) ||
        napi_get_value_string_utf8(env, args[2], NULL, 0, &expected_len) != napi_ok ||
        (expected_len && expected_len != 64) ||
        napi_get_value_string_utf8(env, args[2], expected, sizeof(expected), &expected_len) != napi_ok ||
        strspn(expected, "0123456789abcdef") != expected_len) return error(env, "Invalid save request");
    return owned_json(env, cn_profile_save_json((const uint8_t *)dir, dir_len, bytes, length,
        expected_len ? (const uint8_t *)expected : NULL, expected_len));
}

static napi_value module_request(napi_env env, napi_callback_info info, bool remote) {
    napi_value args[5];
    size_t count = 5, dir_len, length, op_len, expected_len;
    char dir[4097], expected[65];
    void *profile, *operation;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 4 ||
        napi_get_value_string_utf8(env, args[0], NULL, 0, &dir_len) != napi_ok ||
        !dir_len || dir_len >= sizeof(dir) ||
        napi_get_value_string_utf8(env, args[0], dir, sizeof(dir), &dir_len) != napi_ok ||
        dir[0] != '/' || strlen(dir) != dir_len || !profile_arg(env, args[1], &profile, &length) ||
        !profile_arg(env, args[2], &operation, &op_len) || op_len > 2 * 1024 * 1024 ||
        napi_get_value_string_utf8(env, args[3], NULL, 0, &expected_len) != napi_ok ||
        (expected_len && expected_len != 64) ||
        napi_get_value_string_utf8(env, args[3], expected, sizeof(expected), &expected_len) != napi_ok ||
        strspn(expected, "0123456789abcdef") != expected_len) return error(env, "Invalid module request");
    const uint8_t *revision = expected_len ? (const uint8_t *)expected : NULL;
    if (remote) {
        return owned_json(env, cn_module_remote_json((const uint8_t *)dir, dir_len, profile, length,
            operation, op_len, revision, expected_len));
    }
    return owned_json(env, cn_module_library_json((const uint8_t *)dir, dir_len, profile, length,
        operation, op_len, revision, expected_len));
}

enum offline_kind { NODE_LIST, SUB_ARTIFACT, PROFILE_CONVERSION };

static napi_value offline_document(napi_env env, napi_callback_info info, enum offline_kind kind) {
    napi_value args[3];
    size_t count = 3, length, expected_len;
    char expected[65];
    void *request;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        napi_get_arraybuffer_info(env, args[0], &request, &length) != napi_ok ||
        !request || !length || length > 16 * 1024 * 1024 ||
        napi_get_value_string_utf8(env, args[1], NULL, 0, &expected_len) != napi_ok ||
        (expected_len && expected_len != 64) ||
        napi_get_value_string_utf8(env, args[1], expected, sizeof(expected), &expected_len) != napi_ok ||
        strspn(expected, "0123456789abcdef") != expected_len)
        return error(env, kind == NODE_LIST ? "Invalid node list request" : "Invalid offline document request");
    const uint8_t *revision = expected_len ? (const uint8_t *)expected : NULL;
    if (kind == SUB_ARTIFACT)
        return owned_json(env, cn_sub_artifact_json(request, length, revision, expected_len));
    if (kind == PROFILE_CONVERSION)
        return owned_json(env, cn_profile_conversion_json(request, length, revision, expected_len));
    return owned_json(env, cn_node_list_json(request, length, revision, expected_len));
}

static napi_value node_list(napi_env env, napi_callback_info info) {
    return offline_document(env, info, NODE_LIST);
}

static napi_value sub_artifact(napi_env env, napi_callback_info info) {
    return offline_document(env, info, SUB_ARTIFACT);
}

static napi_value profile_conversion(napi_env env, napi_callback_info info) {
    return offline_document(env, info, PROFILE_CONVERSION);
}

static napi_value module_library(napi_env env, napi_callback_info info) {
    return module_request(env, info, false);
}

// Keep blocking downloads behind a separate, explicit taskpool entry point.
static napi_value module_remote(napi_env env, napi_callback_info info) {
    return module_request(env, info, true);
}

// Blocking entry point, called exclusively by the ArkTS taskpool worker.
static napi_value directory_request(napi_env env, napi_callback_info info, bool certificate) {
    napi_value args[3];
    size_t count = 3, dir_len, length;
    char dir[4097];
    void *request;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        napi_get_value_string_utf8(env, args[0], NULL, 0, &dir_len) != napi_ok ||
        !dir_len || dir_len >= sizeof(dir) ||
        napi_get_value_string_utf8(env, args[0], dir, sizeof(dir), &dir_len) != napi_ok ||
        dir[0] != '/' || strlen(dir) != dir_len ||
        !profile_arg(env, args[1], &request, &length) || length > 65536)
        return error(env, "Invalid directory request");
    if (certificate) {
        return owned_json(env, cn_ca_manage_json((const uint8_t *)dir, dir_len, request, length));
    }
    return owned_json(env, cn_profile_sync_json((const uint8_t *)dir, dir_len, request, length));
}

static napi_value sync_profile(napi_env env, napi_callback_info info) {
    return directory_request(env, info, false);
}

static napi_value sync_preferences(napi_env env, napi_callback_info info) {
    napi_value args[2];
    size_t count = 2, length;
    void *request;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 1 ||
        !profile_arg(env, args[0], &request, &length) || length > 65536)
        return error(env, "Invalid preference request");
    return owned_json(env, cn_preferences_sync_json(request, length));
}

// Taskpool only. No path, URI or credential is ever returned to the caller.
static napi_value profile_backup(napi_env env, napi_callback_info info) {
    napi_value args[4], result;
    size_t count = 4, length, key_len;
    void *input, *key, *out;
    bool restore;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 3 ||
        napi_get_value_bool(env, args[0], &restore) != napi_ok ||
        napi_get_arraybuffer_info(env, args[1], &input, &length) != napi_ok || !input ||
        napi_get_arraybuffer_info(env, args[2], &key, &key_len) != napi_ok || !key || !key_len || key_len > 1024)
        return error(env, "Invalid backup input");
    const size_t header = CN_PROFILE_BACKUP_OVERHEAD;
    if (restore ? (length <= header || length > CN_MAX_PROFILE_BYTES + header) :
                  (!length || length > CN_MAX_PROFILE_BYTES)) return error(env, "Invalid backup size");
    size_t capacity = restore ? length - header : length + header;
    if (napi_create_arraybuffer(env, capacity, &out, &result) != napi_ok || !out ||
        cn_profile_backup(restore, input, length, key, key_len, out, capacity) != capacity)
        return error(env, "Backup unavailable");
    return result;
}

// The Rust vault accepts arbitrary bytes. Keep this text-only boundary strict
// without materializing a second, non-erasable JS string for the password.
static bool password_utf8(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n;) {
        uint8_t a = p[i++];
        if (a < 0x80) continue;
        if (a < 0xc2 || a > 0xf4) return false;
        size_t rest = a < 0xe0 ? 1 : a < 0xf0 ? 2 : 3;
        if (rest > n - i || (a == 0xe0 && p[i] < 0xa0) || (a == 0xed && p[i] >= 0xa0) ||
            (a == 0xf0 && p[i] < 0x90) || (a == 0xf4 && p[i] >= 0x90)) return false;
        for (size_t j = 0; j < rest; j++) if ((p[i++] & 0xc0) != 0x80) return false;
    }
    return true;
}

static napi_value preferences_backup(napi_env env, napi_callback_info info) {
    napi_value args[5], result;
    size_t count = 5, length, selection_len, key_len;
    void *input, *selection, *key, *out;
    bool restore;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 4 ||
        napi_get_value_bool(env, args[0], &restore) != napi_ok ||
        !profile_arg(env, args[1], &input, &length) || length > (restore ? 65620u : 65536u) ||
        !profile_arg(env, args[2], &selection, &selection_len) || selection_len > 512 ||
        !profile_arg(env, args[3], &key, &key_len) || key_len > 1024 || !password_utf8(key, key_len) ||
        input == selection || input == key || selection == key)
        return error(env, "Invalid preference input");
    uint8_t buffer[512];
    size_t used = cn_preferences_backup(restore, input, length, selection, selection_len,
                                        key, key_len, buffer, sizeof(buffer));
    if (!used || used > sizeof(buffer) || napi_create_arraybuffer(env, used, &out, &result) != napi_ok || !out)
        return error(env, "Preferences unavailable");
    memcpy(out, buffer, used);
    return result;
}

// ArkTS Stat does not expose st_dev. Never round identifiers through a JS number.
#define ID_LENGTH (2 * sizeof(uintmax_t) * 3 + 2)
static bool format_identity(const struct stat *st, char *out) {
    int n = snprintf(out, ID_LENGTH, "%ju:%ju", (uintmax_t)st->st_dev, (uintmax_t)st->st_ino);
    return n > 0 && (size_t)n < ID_LENGTH;
}

static napi_value file_identity(napi_env env, const struct stat *st) {
    char identity[ID_LENGTH];
    napi_value result;
    if (!format_identity(st, identity) || napi_create_string_utf8(env, identity, NAPI_AUTO_LENGTH, &result) != napi_ok)
        return error(env, "Document identity unavailable");
    return result;
}

// Borrow the same descriptor that supplies the authenticated bytes.
static napi_value document_identity(napi_env env, napi_callback_info info) {
    napi_value args[2];
    size_t count = 2;
    double fd;
    struct stat st;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 1 ||
        napi_get_value_double(env, args[0], &fd) != napi_ok || !(fd >= 0 && fd <= INT32_MAX) ||
        (int32_t)fd != fd || fstat((int32_t)fd, &st) != 0 || !S_ISREG(st.st_mode))
        return error(env, "Invalid document handle");
    return file_identity(env, &st);
}

static bool read_string(napi_env env, napi_value arg, char *out, size_t size) {
    size_t n, used;
    return napi_get_value_string_utf8(env, arg, NULL, 0, &n) == napi_ok && n && n < size &&
           napi_get_value_string_utf8(env, arg, out, size, &used) == napi_ok && used == n && strlen(out) == n;
}

static napi_value settings_folder(napi_env env, napi_callback_info info) {
    napi_value args[2];
    size_t count = 2;
    char path[4097];
    struct stat st;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 1 ||
        !read_string(env, args[0], path, sizeof(path)) || path[0] != '/' ||
        lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return error(env, "stale settings");
    return file_identity(env, &st);
}

static bool write_all(int fd, const uint8_t *bytes, size_t length) {
    while (length) {
        ssize_t written = write(fd, bytes, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;
        bytes += written;
        length -= (size_t)written;
    }
    return fsync(fd) == 0;
}

// Borrow a picker directory descriptor. A save picker may open an existing
// empty file; only exclusive creation can distinguish that from a new one.
static napi_value publish_nodes(napi_env env, napi_callback_info info) {
    napi_value args[4], result;
    size_t count = 4, length;
    double directory;
    char name[256];
    void *bytes;
    struct stat st;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 3 ||
        napi_get_value_double(env, args[0], &directory) != napi_ok || !(directory >= 0 && directory <= INT32_MAX) ||
        (int32_t)directory != directory || fstat((int)directory, &st) != 0 || !S_ISDIR(st.st_mode) ||
        !read_string(env, args[1], name, sizeof(name)) || name[0] == '.' || strchr(name, '/') || strchr(name, '\\') ||
        !profile_arg(env, args[2], &bytes, &length)) return error(env, "Invalid node list destination");
    int fd = openat((int)directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return error(env, "Cannot create node list");
    bool saved = write_all(fd, bytes, length);
    if (!saved) {
        // Never unlink a different entry if the selected folder changed while writing.
        struct stat target;
        if (fstat(fd, &st) == 0 && fstatat((int)directory, name, &target, AT_SYMLINK_NOFOLLOW) == 0 &&
            st.st_dev == target.st_dev && st.st_ino == target.st_ino) unlinkat((int)directory, name, 0);
    }
    if (close(fd) != 0 || !saved) return error(env, "Cannot write node list");
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}
// The caller holds the settings lock. Keep the temporary file, rename and
// cleanup relative to the same verified private directory, even if moved.
static bool write_settings(int dir, const uint8_t *bytes, size_t length) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return false;
    char temp[80];
    int n = snprintf(temp, sizeof(temp), ".preferences-%jd-%ld.tmp", (intmax_t)now.tv_sec, now.tv_nsec);
    if (n <= 0 || (size_t)n >= sizeof(temp)) return false;
    int fd = openat(dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
     if (fd < 0) return false;
     bool ok = write_all(fd, bytes, length);
    if (close(fd) == 0 && ok && renameat(dir, temp, dir, "dns-settings.json") == 0) return true;
    unlinkat(dir, temp, 0);
    return false;
}

static napi_value publish_preferences(napi_env env, napi_callback_info info) {
    napi_value args[5], result;
    size_t count = 5, length;
    char path[4097], expected[ID_LENGTH], identity[ID_LENGTH];
    void *data;
    bool restore_missing;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 4 ||
        !read_string(env, args[0], path, sizeof(path)) || path[0] != '/' ||
        !read_string(env, args[1], expected, sizeof(expected)) ||
        !profile_arg(env, args[2], &data, &length) || length > 65536 ||
        napi_get_value_bool(env, args[3], &restore_missing) != napi_ok ||
        (restore_missing && (length != 2 || memcmp(data, "{}", 2) != 0)))
        return error(env, "Invalid preference publication");
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return error(env, "stale settings");
    struct stat st;
    bool verified = fstat(dir, &st) == 0 && format_identity(&st, identity) && strcmp(identity, expected) == 0;
    bool saved = verified && (restore_missing ? unlinkat(dir, "dns-settings.json", 0) == 0 : write_settings(dir, data, length));
    close(dir);
    if (!verified) return error(env, "stale settings");
    if (!saved) return error(env, "Preference publication failed");
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}

static napi_value manage_ca(napi_env env, napi_callback_info info) {
    return directory_request(env, info, true);
}

static napi_value sample(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value value;
    const char *yaml = cn_profile_sample();
    return yaml && napi_create_string_utf8(env, yaml, NAPI_AUTO_LENGTH, &value) == napi_ok
        ? value : error(env, "Sample profile unavailable");
}

static napi_value trace(napi_env env, napi_callback_info info) {
    napi_value args[2];
    size_t count = 2, length, host_length;
    void *bytes;
    char host[256];
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        !profile_arg(env, args[0], &bytes, &length) ||
        napi_get_value_string_utf8(env, args[1], NULL, 0, &host_length) != napi_ok ||
        !host_length || host_length >= sizeof(host) ||
        napi_get_value_string_utf8(env, args[1], host, sizeof(host), &host_length) != napi_ok)
        return error(env, "Enter a destination of 1–255 UTF-8 bytes");
    return owned_json(env, cn_profile_trace_json(CN_FORMAT_CLASH, bytes, length,
                                                  (const uint8_t *)host, host_length, 0, 0));
}

static napi_value prepare(napi_env env, napi_callback_info info) {
    napi_value args[4], result;
    size_t count = 4, length, selections_len;
    void *bytes, *selections;
    double mtu;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 3 ||
        !profile_arg(env, args[0], &bytes, &length) ||
        !profile_arg(env, args[1], &selections, &selections_len) || selections_len > 65536 ||
        napi_get_value_double(env, args[2], &mtu) != napi_ok || !(mtu >= MIN_MTU && mtu <= MAX_MTU) ||
        mtu != (uint16_t)mtu || !pump_prepare(bytes, length, selections, selections_len, (uint16_t)mtu))
        return error(env, "Unable to prepare TUN runtime");
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}

// The extension awaits this worker before installing routes, starting the pump or closing.
static napi_value bind_history(napi_env env, napi_callback_info info) {
    napi_value args[2], result;
    size_t count = 2, length;
    char dir[4097];
    CNTunHandle handle = pump_prepared_handle();
    bool ok = handle && napi_get_cb_info(env, info, &count, args, NULL, NULL) == napi_ok && count == 1 &&
        napi_get_value_string_utf8(env, args[0], NULL, 0, &length) == napi_ok && length && length < sizeof(dir) &&
        napi_get_value_string_utf8(env, args[0], dir, sizeof(dir), &length) == napi_ok &&
        dir[0] == '/' && strlen(dir) == length && (mkdir(dir, 0700) == 0 || errno == EEXIST) &&
        cn_tun_history_dir(handle, (const uint8_t *)dir, length) == 0;
    return napi_get_boolean(env, ok, &result) == napi_ok ? result : NULL;
}

static napi_value start(napi_env env, napi_callback_info info) {
    napi_value arg, result;
    size_t count = 1;
    int32_t fd;
    if (napi_get_cb_info(env, info, &count, &arg, NULL, NULL) != napi_ok || count != 1 ||
        napi_get_value_int32(env, arg, &fd) != napi_ok || fd < 0 || !pump_start(fd))
        return error(env, "Unable to start TUN runtime");
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}

static napi_value snapshot(napi_env env, napi_callback_info info) {
    return owned_json(env, pump_snapshot());
}

static napi_value set_request_capture(napi_env env, napi_callback_info info) {
    napi_value arg, result;
    size_t count = 1;
    bool enabled;
    if (napi_get_cb_info(env, info, &count, &arg, NULL, NULL) != napi_ok || count != 1 ||
        napi_get_value_bool(env, arg, &enabled) != napi_ok)
        return error(env, "Expected a request capture switch");
    CNTunHandle handle = pump_running_handle();
    bool ok = handle && cn_tun_set_request_capture(handle, enabled ? 1u : 0u) == 0;
    return napi_get_boolean(env, ok, &result) == napi_ok ? result : NULL;
}

static char *name_arg(napi_env env, napi_value value, size_t *length) {
    if (napi_get_value_string_utf8(env, value, NULL, 0, length) != napi_ok ||
        !*length || *length > CN_MAX_PROFILE_BYTES) return NULL;
    char *text = malloc(*length + 1);
    if (text && napi_get_value_string_utf8(env, value, text, *length + 1, length) != napi_ok) {
        free(text);
        return NULL;
    }
    return text;
}

static napi_value select_group(napi_env env, napi_callback_info info) {
    napi_value args[2], result;
    size_t count = 2, glen, mlen;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2)
        return error(env, "Expected group and member");
    char *group = name_arg(env, args[0], &glen);
    char *member = name_arg(env, args[1], &mlen);
    bool ok = group && member && pump_select(group, glen, member, mlen);
    free(group);
    free(member);
    return napi_get_boolean(env, ok, &result) == napi_ok ? result : NULL;
}

static napi_value trace_connection(napi_env env, napi_callback_info info) {
    napi_value arg;
    size_t count = 1;
    double id;
    if (napi_get_cb_info(env, info, &count, &arg, NULL, NULL) != napi_ok || count != 1 ||
        napi_get_value_double(env, arg, &id) != napi_ok || !(id >= 1 && id <= 9007199254740991.0) ||
        (double)(uint64_t)id != id) return error(env, "Invalid connection ID");
    return owned_json(env, pump_trace((uint64_t)id));
}

typedef struct {
    napi_async_work work;
    napi_deferred deferred;
    CNTunHandle handle;
    uint8_t kind;
    char name[256];
    size_t length;
    char *json;
} DnsWork;

static void dns_execute(napi_env env, void *data) {
    (void)env;
    DnsWork *job = data;
    job->json = cn_tun_dns_query_json(job->handle, (const uint8_t *)job->name, job->length, job->kind);
}

static void dns_complete(napi_env env, napi_status status, void *data) {
    DnsWork *job = data;
    napi_value result = job->json ? json_string(env, job->json) : NULL;
    if (status == napi_ok && result) {
        napi_resolve_deferred(env, job->deferred, result);
    } else {
        napi_value reason;
        if (napi_create_string_utf8(env, "DNS query unavailable", NAPI_AUTO_LENGTH, &reason) == napi_ok)
            napi_reject_deferred(env, job->deferred, reason);
    }
    napi_delete_async_work(env, job->work);
    free(job);
}

// Taskpool only. The lab creates its own isolated engine, never a pump handle.
static napi_value dns_lab(napi_env env, napi_callback_info info) {
    napi_value args[3];
    size_t count = 3;
    bool fake_ip, capture;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        napi_get_value_bool(env, args[0], &fake_ip) != napi_ok ||
        napi_get_value_bool(env, args[1], &capture) != napi_ok) return error(env, "Invalid DNS lab request");
    return owned_json(env, cn_dns_lab_json(fake_ip ? 1u : 0u, capture ? 1u : 0u));
}

static napi_value bind_tun_capture(napi_env env, napi_callback_info info) {
    napi_value args[3], result;
    size_t count = 3;
    char directory[4097], id[37];
    bool ok = napi_get_cb_info(env, info, &count, args, NULL, NULL) == napi_ok && count == 2 &&
        read_string(env, args[0], directory, sizeof(directory)) && read_string(env, args[1], id, sizeof(id)) &&
        pump_bind_capture(directory, id);
    return napi_get_boolean(env, ok, &result) == napi_ok ? result : NULL;
}

typedef char *(*tun_request)(const char *, const char *, const uint8_t *, size_t);

static napi_value tun_command(napi_env env, napi_callback_info info, tun_request send_request) {
    size_t limit = send_request == pump_measurements_request ? MEASUREMENT_COMMAND_MAX : TUN_COMMAND_MAX;
    napi_value args[4], result;
    size_t count = 4, length;
    char directory[4097], id[37];
    void *request;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 3 ||
        !read_string(env, args[0], directory, sizeof(directory)) || !read_string(env, args[1], id, sizeof(id)) ||
        !profile_arg(env, args[2], &request, &length) || length > limit) return error(env, "Invalid TUN command");
    char *json = send_request(directory, id, request, length);
    if (!json) return error(env, "No current TUN channel");
    // The responder owns the Rust string. This side owns just the socket buffer.
    napi_status status = napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &result);
    free(json);
    return status == napi_ok ? result : error(env, "Cannot return TUN reply");
}

static napi_value tun_capture(napi_env env, napi_callback_info info) {
    return tun_command(env, info, pump_capture_request);
}

static napi_value tun_network(napi_env env, napi_callback_info info) {
    return tun_command(env, info, pump_network_request);
}

static napi_value tun_measurements(napi_env env, napi_callback_info info) {
    return tun_command(env, info, pump_measurements_request);
}

static napi_value clear_dns_cache(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value result;
    CNTunHandle handle = pump_running_handle();
    bool ok = handle && cn_tun_clear_dns_cache(handle) == 0;
    return napi_get_boolean(env, ok, &result) == napi_ok ? result : NULL;
}

static napi_value dns_query(napi_env env, napi_callback_info info) {
    napi_value args[3], label, promise;
    size_t count = 3, length;
    double kind;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        napi_get_value_string_utf8(env, args[0], NULL, 0, &length) != napi_ok || !length || length > 255 ||
        napi_get_value_double(env, args[1], &kind) != napi_ok || (kind != 1 && kind != 28 && kind != 12))
        return error(env, "Invalid DNS query");
    CNTunHandle handle = pump_running_handle();
    if (!handle) return error(env, "No live TUN session");
    DnsWork *job = calloc(1, sizeof(*job));
    if (!job) return error(env, "Cannot allocate DNS query");
    job->handle = handle;
    job->kind = (uint8_t)kind;
    if (napi_get_value_string_utf8(env, args[0], job->name, sizeof(job->name), &job->length) != napi_ok ||
        job->length != length || strlen(job->name) != length ||
        napi_create_string_utf8(env, "ClashNextDns", NAPI_AUTO_LENGTH, &label) != napi_ok ||
        napi_create_promise(env, &job->deferred, &promise) != napi_ok ||
        napi_create_async_work(env, NULL, label, dns_execute, dns_complete, job, &job->work) != napi_ok) {
        free(job);
        return error(env, "Cannot prepare DNS query");
    }
    if (napi_queue_async_work(env, job->work) != napi_ok) dns_complete(env, napi_generic_failure, job);
    return promise;
}

static napi_value stop(napi_env env, napi_callback_info info) {
    napi_value result;
    pump_stop();
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}

static napi_value init(napi_env env, napi_value exports) {
    const napi_property_descriptor methods[] = {
        { .utf8name = "inspect", .method = inspect },
        { .utf8name = "selectionPreview", .method = selection_preview },
        { .utf8name = "runtimeProfile", .method = runtime_profile },
        { .utf8name = "settingsProfile", .method = settings_profile },
        { .utf8name = "diff", .method = diff },
        { .utf8name = "fields", .method = fields },
        { .utf8name = "patch", .method = patch },
        { .utf8name = "saveProfile", .method = save_profile },
        { .utf8name = "moduleLibrary", .method = module_library },
        { .utf8name = "moduleRemote", .method = module_remote },
        { .utf8name = "nodeList", .method = node_list },
        { .utf8name = "subArtifact", .method = sub_artifact },
        { .utf8name = "profileConversion", .method = profile_conversion },
        { .utf8name = "publishNodes", .method = publish_nodes },
        { .utf8name = "syncProfile", .method = sync_profile },
        { .utf8name = "syncPreferences", .method = sync_preferences },
        { .utf8name = "profileBackup", .method = profile_backup },
        { .utf8name = "preferencesBackup", .method = preferences_backup },
        { .utf8name = "documentIdentity", .method = document_identity },
        { .utf8name = "settingsFolder", .method = settings_folder },
        { .utf8name = "publishPreferences", .method = publish_preferences },
        { .utf8name = "manageCa", .method = manage_ca },
        { .utf8name = "sample", .method = sample },
        { .utf8name = "trace", .method = trace },
        { .utf8name = "prepare", .method = prepare },
        { .utf8name = "bindHistory", .method = bind_history },
        { .utf8name = "start", .method = start },
        { .utf8name = "snapshot", .method = snapshot },
        { .utf8name = "setRequestCapture", .method = set_request_capture },
        { .utf8name = "tunNetwork", .method = tun_network },
        { .utf8name = "tunMeasurements", .method = tun_measurements },
        { .utf8name = "selectGroup", .method = select_group },
        { .utf8name = "traceConnection", .method = trace_connection },
        { .utf8name = "dnsQuery", .method = dns_query },
        { .utf8name = "dnsLab", .method = dns_lab },
        { .utf8name = "bindTunCapture", .method = bind_tun_capture },
        { .utf8name = "tunCapture", .method = tun_capture },
        { .utf8name = "clearDnsCache", .method = clear_dns_cache },
        { .utf8name = "stop", .method = stop },
    };
    return napi_define_properties(env, exports, sizeof(methods) / sizeof(methods[0]), methods) == napi_ok
        ? exports : error(env, "Cannot register native methods");
}

#ifdef CN_NODE_HOST_TEST
NAPI_MODULE(clashnext, init)
#else
static napi_module module = { .nm_version = 1, .nm_register_func = init, .nm_modname = "clashnext" };
__attribute__((constructor, visibility("default"))) void RegisterClashNext(void) {
    napi_module_register(&module);
}
#endif
