#include <jni.h>
#include <pthread.h>
#include <string.h>
#include "cn_profile.h"

#define METHOD(name) Java_zone_routeforge_clashnext_android_NativeProfile_##name

typedef struct { jbyteArray array; uint8_t *ptr; jsize len; } Bytes;
static Bytes borrow(JNIEnv *env, jbyteArray array, jsize max) {
    Bytes b = {.array = array};
    if (array && (b.len = (*env)->GetArrayLength(env, array)) > 0 && b.len <= max)
        b.ptr = (uint8_t *)(*env)->GetByteArrayElements(env, array, NULL);
    return b;
}
static void release(JNIEnv *env, Bytes b) {
    if (b.ptr) (*env)->ReleaseByteArrayElements(env, b.array, (jbyte *)b.ptr, JNI_ABORT);
}
static jbyteArray result(JNIEnv *env, char *json) {
    if (!json) return NULL;
    size_t n = strlen(json);
    jbyteArray out = n <= INT32_MAX ? (*env)->NewByteArray(env, (jsize)n) : NULL;
    if (out) (*env)->SetByteArrayRegion(env, out, 0, (jsize)n, (const jbyte *)json);
    cn_json_free(json);
    return out;
}
#ifdef CN_ENABLE_NATIVE_SCRIPTS
JNIEXPORT jbyteArray JNICALL Java_zone_routeforge_clashnext_android_CronBridge_tick(
        JNIEnv *env, jobject self, jbyteArray source, jbyteArray request, jbyteArray url) {
    Bytes js = borrow(env, source, 256 * 1024);
    Bytes data = js.ptr ? borrow(env, request, 256 * 1024) : (Bytes){0};
    Bytes allowed = data.ptr && url ? borrow(env, url, 8192) : (Bytes){0};
    char *json = NULL;
    if (allowed.ptr) {
        json = cn_script_cron_get_tick_json(js.ptr, js.len, data.ptr, data.len, allowed.ptr, allowed.len);
    } else if (data.ptr && !url) {
        json = cn_script_cron_tick_json(js.ptr, js.len, data.ptr, data.len);
    }
    release(env, allowed);
    release(env, data);
    release(env, js);
    return result(env, json);
}
#endif

// Underlay JSON contains only ASCII transport names and numeric gateway addresses.
JNIEXPORT jint JNICALL METHOD(setNetworkContext)(JNIEnv *env, jobject self, jstring json) {
    if (!json) return (jint)cn_runtime_set_network_context(NULL);
    const char *text = (*env)->GetStringUTFChars(env, json, NULL);
    if (!text) return 2;
    jint status = (jint)cn_runtime_set_network_context(text);
    (*env)->ReleaseStringUTFChars(env, json, text);
    return status;
}

static jbyteArray moduleRequest(JNIEnv *env, jbyteArray directory, jbyteArray profile,
                                jbyteArray request, jbyteArray expected, jboolean remote) {
    Bytes dir = borrow(env, directory, 4096);
    Bytes base = dir.ptr ? borrow(env, profile, CN_MAX_PROFILE_BYTES) : (Bytes){0};
    Bytes op = base.ptr ? borrow(env, request, 2 * 1024 * 1024) : (Bytes){0};
    Bytes rev = op.ptr ? borrow(env, expected, 64) : (Bytes){0};
    char *json = NULL;
    if (op.ptr && (!expected || (rev.ptr && rev.len == 64))) {
        json = (remote ? cn_module_remote_json : cn_module_library_json)(
            dir.ptr, dir.len, base.ptr, base.len, op.ptr, op.len, rev.ptr, rev.len);
    }
    release(env, rev);
    release(env, op);
    release(env, base);
    release(env, dir);
    return result(env, json);
}

JNIEXPORT jbyteArray JNICALL METHOD(moduleLibrary)(JNIEnv *env, jobject self, jbyteArray directory,
                                                   jbyteArray profile, jbyteArray request, jbyteArray expected) {
    return moduleRequest(env, directory, profile, request, expected, JNI_FALSE);
}

JNIEXPORT jbyteArray JNICALL METHOD(moduleRemote)(JNIEnv *env, jobject self, jbyteArray directory,
                                                  jbyteArray profile, jbyteArray request, jbyteArray expected) {
    return moduleRequest(env, directory, profile, request, expected, JNI_TRUE);
}

typedef char *(*DocumentRequest)(const uint8_t *, size_t, const uint8_t *, size_t);

static jbyteArray reviewedDocument(JNIEnv *env, jbyteArray request, jbyteArray expected, DocumentRequest process) {
    Bytes data = borrow(env, request, 16 * 1024 * 1024);
    Bytes rev = data.ptr ? borrow(env, expected, 64) : (Bytes){0};
    char *json = NULL;
    if (data.ptr && (!expected || (rev.ptr && rev.len == 64))) {
        json = process(data.ptr, data.len, rev.ptr, rev.len);
    }
    release(env, rev);
    release(env, data);
    return result(env, json);
}

JNIEXPORT jbyteArray JNICALL METHOD(nodeList)(JNIEnv *env, jobject self, jbyteArray request, jbyteArray expected) {
    return reviewedDocument(env, request, expected, cn_node_list_json);
}

JNIEXPORT jbyteArray JNICALL METHOD(subArtifact)(JNIEnv *env, jobject self, jbyteArray request, jbyteArray expected) {
    return reviewedDocument(env, request, expected, cn_sub_artifact_json);
}

JNIEXPORT jbyteArray JNICALL METHOD(profileConversion)(JNIEnv *env, jobject self, jbyteArray request, jbyteArray expected) {
    return reviewedDocument(env, request, expected, cn_profile_conversion_json);
}

JNIEXPORT jbyteArray JNICALL METHOD(manageCa)(JNIEnv *env, jobject self, jbyteArray directory, jbyteArray request) {
    Bytes dir = borrow(env, directory, 4096);
    Bytes data = dir.ptr ? borrow(env, request, 256) : (Bytes){0};
    char *json = data.ptr ? cn_ca_manage_json(dir.ptr, dir.len, data.ptr, data.len) : NULL;
    release(env, data);
    release(env, dir);
    return result(env, json);
}

JNIEXPORT jbyteArray JNICALL METHOD(syncProfile)(JNIEnv *env, jobject self, jbyteArray directory, jbyteArray request) {
    Bytes dir = borrow(env, directory, 4096);
    Bytes data = dir.ptr ? borrow(env, request, 65536) : (Bytes){0};
    char *json = data.ptr ? cn_profile_sync_json(dir.ptr, dir.len, data.ptr, data.len) : NULL;
    release(env, data);
    release(env, dir);
    return result(env, json);
}

JNIEXPORT jbyteArray JNICALL METHOD(syncPreferences)(JNIEnv *env, jobject self, jbyteArray request) {
    Bytes data = borrow(env, request, 65536);
    char *json = data.ptr ? cn_preferences_sync_json(data.ptr, data.len) : NULL;
    if (data.ptr) {
        // GetByteArrayElements may have made a native copy of the credentials.
        volatile uint8_t *p = data.ptr;
        for (jsize i = 0; i < data.len; ++i) p[i] = 0;
        release(env, data);
    }
    return result(env, json);
}

JNIEXPORT jbyteArray JNICALL METHOD(backup)(JNIEnv *env, jobject self, jboolean restore,
                                            jbyteArray input, jbyteArray password) {
    const jsize overhead = CN_PROFILE_BACKUP_OVERHEAD;
    Bytes data = borrow(env, input, CN_MAX_PROFILE_BYTES + (restore ? overhead : 0));
    Bytes key = data.ptr ? borrow(env, password, 1024) : (Bytes){0};
    jsize size = data.ptr ? data.len + (restore ? -overhead : overhead) : 0;
    jbyteArray out = key.ptr && size > 0 ? (*env)->NewByteArray(env, size) : NULL;
    jbyte *result = out ? (*env)->GetByteArrayElements(env, out, NULL) : NULL;
    bool ok = result && cn_profile_backup(restore == JNI_TRUE, data.ptr, data.len, key.ptr, key.len,
                                         (uint8_t *)result, size) == (size_t)size;
    if (result) (*env)->ReleaseByteArrayElements(env, out, result, ok ? 0 : JNI_ABORT);
    release(env, key);
    release(env, data);
    return ok ? out : NULL;
}

JNIEXPORT jbyteArray JNICALL METHOD(preferencesBackup)(JNIEnv *env, jobject self, jboolean restore,
                                                       jbyteArray input, jbyteArray selection, jbyteArray password) {
    Bytes data = borrow(env, input, restore ? 65620 : 65536);
    Bytes keys = data.ptr ? borrow(env, selection, 512) : (Bytes){0};
    Bytes key = keys.ptr ? borrow(env, password, 1024) : (Bytes){0};
    uint8_t buffer[512];
    size_t n = key.ptr ? cn_preferences_backup(restore == JNI_TRUE, data.ptr, data.len, keys.ptr, keys.len,
                                               key.ptr, key.len, buffer, sizeof(buffer)) : 0;
    release(env, key);
    release(env, keys);
    release(env, data);
    if (!n || n > sizeof(buffer)) return NULL;
    jbyteArray out = (*env)->NewByteArray(env, (jsize)n);
    if (out) (*env)->SetByteArrayRegion(env, out, 0, (jsize)n, (const jbyte *)buffer);
    return out;
}

JNIEXPORT jbyteArray JNICALL METHOD(inspect)(JNIEnv *env, jobject self, jint fmt, jbyteArray p) {
    Bytes b = borrow(env, p, CN_MAX_PROFILE_BYTES);
    char *json = b.ptr ? cn_profile_inspect_json(fmt, b.ptr, b.len, NULL, 0) : NULL;
    release(env, b);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(runtimeProfile)(JNIEnv *env, jobject self, jint format,
                                                   jbyteArray profile, jbyteArray settings, jboolean includeProfile) {
    Bytes p = borrow(env, profile, CN_MAX_PROFILE_BYTES);
    Bytes s = p.ptr ? borrow(env, settings, 65536) : (Bytes){0};
    char *json = NULL;
    if (s.ptr) {
        json = includeProfile ? cn_profile_runtime_json(format, p.ptr, p.len, s.ptr, s.len)
                              : cn_profile_settings_json(format, p.ptr, p.len, s.ptr, s.len);
    }
    release(env, s);
    release(env, p);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(save)(JNIEnv *env, jobject self, jbyteArray directory,
                                         jbyteArray profile, jbyteArray expected) {
    Bytes dir = borrow(env, directory, 4096);
    Bytes data = dir.ptr ? borrow(env, profile, CN_MAX_PROFILE_BYTES) : (Bytes){0};
    Bytes rev = data.ptr ? borrow(env, expected, 64) : (Bytes){0};
    char *json = data.ptr && (!expected || (rev.ptr && rev.len == 64))
        ? cn_profile_save_json(dir.ptr, dir.len, data.ptr, data.len, rev.ptr, rev.len) : NULL;
    release(env, rev); release(env, data); release(env, dir);
    return result(env, json);
}

JNIEXPORT jbyteArray JNICALL METHOD(fields)(JNIEnv *env, jobject self, jbyteArray profile, jint offset) {
    if (offset < 0) return NULL;
    Bytes p = borrow(env, profile, 256 * 1024);
    char *json = p.ptr ? cn_profile_fields_json(p.ptr, p.len, (size_t)offset) : NULL;
    release(env, p);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(patch)(JNIEnv *env, jobject self, jbyteArray profile,
                                          jbyteArray key, jbyteArray value) {
    Bytes p = borrow(env, profile, 256 * 1024);
    Bytes k = p.ptr ? borrow(env, key, 32) : (Bytes){0};
    Bytes v = k.ptr ? borrow(env, value, 1024) : (Bytes){0};
    char *json = v.ptr ? cn_profile_patch_json(p.ptr, p.len, k.ptr, k.len, v.ptr, v.len) : NULL;
    release(env, v); release(env, k); release(env, p);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(sample)(JNIEnv *env, jobject self) {
    const char *yaml = cn_profile_sample();
    size_t n = yaml ? strlen(yaml) : 0;
    jbyteArray out = n && n <= INT32_MAX ? (*env)->NewByteArray(env, (jsize)n) : NULL;
    if (out) (*env)->SetByteArrayRegion(env, out, 0, (jsize)n, (const jbyte *)yaml);
    return out;
}
JNIEXPORT jbyteArray JNICALL METHOD(diff)(JNIEnv *env, jobject self, jint old_fmt, jbyteArray old,
                                         jint new_fmt, jbyteArray next) {
    Bytes a = borrow(env, old, CN_MAX_PROFILE_BYTES);
    Bytes b = a.ptr ? borrow(env, next, CN_MAX_PROFILE_BYTES) : (Bytes){0};
    char *json = b.ptr ? cn_profile_diff_json(old_fmt, a.ptr, a.len, new_fmt, b.ptr, b.len) : NULL;
    release(env, a); release(env, b);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(estimate)(JNIEnv *env, jobject self, jint fmt, jbyteArray p,
                                              jbyteArray target, jint port, jboolean udp) {
    Bytes b = borrow(env, p, CN_MAX_PROFILE_BYTES);
    Bytes t = b.ptr ? borrow(env, target, 255) : (Bytes){0};
    char *json = t.ptr && port >= 0 && port <= UINT16_MAX ?
        cn_profile_trace_json(fmt, b.ptr, b.len, t.ptr, t.len, port, udp) : NULL;
    release(env, t); release(env, b);
    return result(env, json);
}

// Rust can finish asynchronous shutdown after close returns. A callback captures a
// generation number, never a pointer to freed memory or a thread-local JNIEnv.
static JavaVM *vm;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t generation;
static jobject service;
static jmethodID protect_fd;
static CNTunHandle current;
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *java_vm, void *reserved) {
    vm = java_vm;
    return JNI_VERSION_1_6;
}
static bool protect_socket(void *token, int32_t fd) {
    JNIEnv *env = NULL;
    jint state = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    bool attach = state == JNI_EDETACHED;
    if (attach && (*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return false;
    if (!attach && state != JNI_OK) return false;
    pthread_mutex_lock(&lock);
    jobject owner = service && generation == (uintptr_t)token ? (*env)->NewLocalRef(env, service) : NULL;
    jmethodID method = protect_fd;
    pthread_mutex_unlock(&lock);
    bool ok = owner && (*env)->CallBooleanMethod(env, owner, method, (jint)fd);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok = false; }
    if (owner) (*env)->DeleteLocalRef(env, owner);
    if (attach) (*vm)->DetachCurrentThread(vm);
    return ok;
}
JNIEXPORT jlong JNICALL METHOD(open)(JNIEnv *env, jobject self, jobject vpn, jbyteArray profile, jint mtu,
                                     jbyteArray selections) {
    Bytes p = borrow(env, profile, CN_MAX_PROFILE_BYTES);
    if (!p.ptr) return 0;
    Bytes saved = borrow(env, selections, 65536);
    if (selections && !saved.ptr) { release(env, p); return 0; }
    jclass cls = (*env)->GetObjectClass(env, vpn);
    jmethodID method = cls ? (*env)->GetMethodID(env, cls, "protect", "(I)Z") : NULL;
    uintptr_t token = 0;
    pthread_mutex_lock(&lock);
    if (method && !service && generation < UINTPTR_MAX && (service = (*env)->NewGlobalRef(env, vpn))) {
        protect_fd = method;
        token = ++generation;
    }
    pthread_mutex_unlock(&lock);
    // The composed profile carries sniffer.enable. The ABI flag forces it on
    // independently and would override both a saved off and an inherited off.
    CNTunHandle h = token ? cn_tun_open_with_protect_and_selections(
        p.ptr, p.len, NULL, 0, mtu, 0, protect_socket, (void *)token, saved.ptr, saved.len) : 0;
    release(env, saved);
    release(env, p);
    if (token) {
        pthread_mutex_lock(&lock);
        current = h;
        if (!h) { (*env)->DeleteGlobalRef(env, service); service = NULL; }
        pthread_mutex_unlock(&lock);
    }
    return (jlong)h;
}
JNIEXPORT void JNICALL METHOD(close)(JNIEnv *env, jobject self, jlong handle) {
    CNTunHandle h = (CNTunHandle)handle;
    pthread_mutex_lock(&lock);
    if (h && current == h) {
        (*env)->DeleteGlobalRef(env, service);
        service = NULL;
        current = 0;
    }
    pthread_mutex_unlock(&lock);
    cn_tun_close(&h);
}
JNIEXPORT jint JNICALL METHOD(send)(JNIEnv *env, jobject self, jlong h, jbyteArray buf, jint len) {
    uint8_t frame[9000];
    if (!buf || len < 1 || len > sizeof(frame) || len > (*env)->GetArrayLength(env, buf)) return -1;
    (*env)->GetByteArrayRegion(env, buf, 0, len, (jbyte *)frame);
    return cn_tun_send_packet(h, frame, len);
}
JNIEXPORT jint JNICALL METHOD(receive)(JNIEnv *env, jobject self, jlong h, jbyteArray buf) {
    uint8_t frame[9000]; size_t len = 0;
    jsize cap = buf ? (*env)->GetArrayLength(env, buf) : 0;
    if (cap < 1280 || cap > sizeof(frame)) return -1;
    int status = cn_tun_recv_packet(h, frame, cap, &len);
    if (status) return status == 1 ? 0 : status;
    if (len > cap || len == 0) return -1;
    (*env)->SetByteArrayRegion(env, buf, 0, (jsize)len, (jbyte *)frame);
    return (jint)len;
}
JNIEXPORT jbyteArray JNICALL METHOD(snapshot)(JNIEnv *env, jobject self, jlong h) {
    return result(env, cn_tun_snapshot_json(h));
}
JNIEXPORT jbyteArray JNICALL METHOD(observed)(JNIEnv *env, jobject self, jlong h, jboolean local, jlong id) {
    if (!h || id <= 0) return NULL;
    return result(env, local ? cn_runtime_trace_query_json((CNRuntimeHandle *)(intptr_t)h, NULL, 0, 0, 0, id)
                             : cn_tun_trace_json(h, NULL, 0, 0, id));
}
JNIEXPORT jint JNICALL METHOD(clearDnsCache)(JNIEnv *env, jobject self, jlong h, jboolean local) {
    return local ? cn_runtime_clear_dns_cache((CNRuntimeHandle *)(intptr_t)h) : cn_tun_clear_dns_cache(h);
}
JNIEXPORT jint JNICALL METHOD(historyDir)(JNIEnv *env, jobject self, jlong h, jboolean local, jbyteArray directory) {
    Bytes dir = borrow(env, directory, 4096);
    if (!dir.ptr) return -1;
    jint status = local ? cn_runtime_history_dir((CNRuntimeHandle *)(intptr_t)h, dir.ptr, dir.len)
                        : cn_tun_history_dir((CNTunHandle)h, dir.ptr, dir.len);
    release(env, dir);
    return status;
}
JNIEXPORT jbyteArray JNICALL METHOD(network)(JNIEnv *env, jobject self, jlong h, jboolean local, jbyteArray request) {
    if (!h) return NULL;
    Bytes command = borrow(env, request, 512);
    if (!command.ptr) return NULL;
    char *json = local ? cn_runtime_network_json((CNRuntimeHandle *)(intptr_t)h, command.ptr, command.len)
                       : cn_tun_network_json((CNTunHandle)h, command.ptr, command.len);
    release(env, command);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(measurements)(JNIEnv *env, jobject self, jlong h, jboolean local, jbyteArray request) {
    if (!h) return NULL;
    Bytes command = borrow(env, request, 4096);
    if (!command.ptr) return NULL;
    char *json = local ? cn_runtime_measurements_json((CNRuntimeHandle *)(intptr_t)h, command.ptr, command.len)
                       : cn_tun_measurements_json((CNTunHandle)h, command.ptr, command.len);
    release(env, command);
    return result(env, json);
}
JNIEXPORT jint JNICALL METHOD(setRequestCapture)(JNIEnv *env, jobject self, jlong h, jboolean enabled) {
    return cn_tun_set_request_capture((CNTunHandle)h, enabled ? 1u : 0u);
}
JNIEXPORT jint JNICALL METHOD(mode)(JNIEnv *env, jobject self, jlong h, jint mode) {
    return cn_tun_set_mode(h, mode);
}
JNIEXPORT jint JNICALL METHOD(select)(JNIEnv *env, jobject self, jlong h, jbyteArray group, jbyteArray member) {
    Bytes g = borrow(env, group, CN_MAX_PROFILE_BYTES);
    Bytes m = g.ptr ? borrow(env, member, CN_MAX_PROFILE_BYTES) : (Bytes){0};
    int status = m.ptr ? cn_tun_select_group(h, g.ptr, g.len, m.ptr, m.len) : -1;
    release(env, g); release(env, m);
    return status;
}
JNIEXPORT void JNICALL METHOD(trim)(JNIEnv *env, jobject self, jlong h) { cn_tun_memory_warning(h); }

JNIEXPORT jbyteArray JNICALL METHOD(tunCapture)(JNIEnv *env, jobject self, jlong h, jbyteArray request) {
    Bytes command = borrow(env, request, 512);
    char *json = command.ptr ? cn_tun_capture_json((CNTunHandle)h, command.ptr, command.len) : NULL;
    release(env, command);
    return result(env, json);
}

JNIEXPORT jbyteArray JNICALL METHOD(dnsLab)(JNIEnv *env, jobject self, jboolean fake_ip, jboolean capture) {
    return result(env, cn_dns_lab_json(fake_ip == JNI_TRUE, capture == JNI_TRUE));
}

// Session holds the handle and VPN protection context open until the lookup returns.
JNIEXPORT jbyteArray JNICALL METHOD(dnsQuery)(JNIEnv *env, jobject self, jlong h, jbyteArray name, jint kind) {
    if (!h || (kind != 1 && kind != 28 && kind != 12)) return NULL;
    Bytes query = borrow(env, name, 255);
    char *json = query.ptr ? cn_tun_dns_query_json(h, query.ptr, query.len, (uint8_t)kind) : NULL;
    release(env, query);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(localDnsQuery)(JNIEnv *env, jobject self, jlong h, jbyteArray name, jint kind) {
    if (!h || (kind != 1 && kind != 28 && kind != 12)) return NULL;
    Bytes query = borrow(env, name, 255);
    char *json = query.ptr ? cn_runtime_dns_query_json((CNRuntimeHandle *)(intptr_t)h,
                                                       query.ptr, query.len, (uint8_t)kind) : NULL;
    release(env, query);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(localRewrite)(JNIEnv *env, jobject self, jlong h, jbyteArray directory,
                                                  jbyteArray profile, jbyteArray operation) {
    if (!h || (!!directory != !!profile)) return NULL;
    Bytes op = borrow(env, operation, 4096);
    Bytes dir = op.ptr && directory ? borrow(env, directory, 4096) : (Bytes){0};
    Bytes base = dir.ptr ? borrow(env, profile, CN_MAX_PROFILE_BYTES) : (Bytes){0};
    char *json = op.ptr && (!directory || base.ptr)
        ? cn_runtime_rewrite_json((CNRuntimeHandle *)(intptr_t)h, dir.ptr, dir.len,
                                  base.ptr, base.len, op.ptr, op.len) : NULL;
    release(env, base);
    release(env, dir);
    release(env, op);
    return result(env, json);
}
// Validate the composed profile and every pin before accepting a subscription. A NULL
// bound_port instructs the core not to bind a listener. No TUN or Android grant is used.
JNIEXPORT jboolean JNICALL METHOD(validateSubscription)(JNIEnv *env, jobject self, jint format,
                                                        jbyteArray profile, jboolean dns, jbyteArray selections) {
    Bytes bytes = borrow(env, profile, CN_MAX_PROFILE_BYTES);
    Bytes saved = bytes.ptr ? borrow(env, selections, 65536) : (Bytes){0};
    CNRuntimeHandle *handle = bytes.ptr && (!selections || saved.ptr) ? cn_runtime_open_with_selections(
        format, bytes.ptr, bytes.len, NULL, 0, dns, 0, NULL, saved.ptr, saved.len) : NULL;
    release(env, saved);
    release(env, bytes);
    return handle && cn_runtime_close(&handle) == 0 ? JNI_TRUE : JNI_FALSE;
}
JNIEXPORT jlong JNICALL METHOD(localOpen)(JNIEnv *env, jobject self, jint format, jbyteArray profile,
                                          jboolean dnsEnabled, jint listenPort, jbyteArray selections) {
    if (listenPort < 0 || listenPort > UINT16_MAX) return 0;
    Bytes bytes = borrow(env, profile, CN_MAX_PROFILE_BYTES);
    Bytes saved = bytes.ptr ? borrow(env, selections, 65536) : (Bytes){0};
    uint16_t port = 0;
    CNRuntimeHandle *handle = bytes.ptr && (!selections || saved.ptr) ? cn_runtime_open_with_selections(
        format, bytes.ptr, bytes.len, NULL, 0, dnsEnabled, (uint16_t)listenPort, &port, saved.ptr, saved.len) : NULL;
    if (handle && (!port || (listenPort && port != listenPort))) {
        cn_runtime_close(&handle);
        handle = NULL;
    }
    release(env, saved);
    release(env, bytes);
    return (jlong)(intptr_t)handle;
}
JNIEXPORT jbyteArray JNICALL METHOD(localSnapshot)(JNIEnv *env, jobject self, jlong h) {
    return result(env, cn_runtime_snapshot_json((CNRuntimeHandle *)(intptr_t)h));
}
JNIEXPORT jint JNICALL METHOD(localSetRequestCapture)(JNIEnv *env, jobject self, jlong h, jboolean enabled) {
    return (jint)cn_runtime_set_request_capture((CNRuntimeHandle *)(intptr_t)h, enabled ? 1u : 0u);
}
JNIEXPORT jint JNICALL METHOD(localMode)(JNIEnv *env, jobject self, jlong h, jint mode) {
    return cn_runtime_set_mode((CNRuntimeHandle *)(intptr_t)h, mode);
}
JNIEXPORT jint JNICALL METHOD(localSelect)(JNIEnv *env, jobject self, jlong h, jbyteArray group, jbyteArray member) {
    Bytes g = borrow(env, group, CN_MAX_PROFILE_BYTES);
    Bytes m = g.ptr ? borrow(env, member, CN_MAX_PROFILE_BYTES) : (Bytes){0};
    int status = m.ptr ? cn_runtime_select_group((CNRuntimeHandle *)(intptr_t)h, g.ptr, g.len, m.ptr, m.len) : -1;
    release(env, g); release(env, m);
    return status;
}
JNIEXPORT void JNICALL METHOD(localClose)(JNIEnv *env, jobject self, jlong h) {
    CNRuntimeHandle *handle = (CNRuntimeHandle *)(intptr_t)h;
    cn_runtime_close(&handle);
}
