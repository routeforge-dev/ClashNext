#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "pump.h"
#include "cn_profile.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static pthread_mutex_t lifecycle = PTHREAD_MUTEX_INITIALIZER;
static pthread_t worker;
static atomic_bool running;
static CNTunHandle session;
static int tunnel = -1;

// The UI and extension share the entry sandbox, not necessarily a process.
// Only an inert socket inode is visible in cache. No command, revision or
// reply goes into a file, a Want, a public event or the VPN heartbeat.
static int listener = -1;
static struct sockaddr_un control;
static pthread_t responder;
static char owner[37];

static bool capture_address(struct sockaddr_un *address, const char *directory, const char *id) {
    struct stat st;
    if (strlen(id) != 36 || strspn(id, "0123456789abcdefABCDEF-") != 36 ||
        directory[0] != '/' || lstat(directory, &st) || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & S_IWOTH)) return false;
    address->sun_family = AF_UNIX;
    int n = snprintf(address->sun_path, sizeof(address->sun_path), "%s/.tun-control", directory);
    return n > 0 && (size_t)n < sizeof(address->sun_path);
}

static bool trusted_peer(int fd) {
    struct ucred peer;
    socklen_t length = sizeof(peer);
    struct timeval timeout = { .tv_sec = 1 };
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) == 0 &&
           length == sizeof(peer) && peer.uid == geteuid() &&
           setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0;
}

// Separate from packet forwarding. Each connection carries one exchange;
// the client checks the current session before sending anything sensitive.
static void *serve_capture(void *unused) {
    (void)unused;
    while (atomic_load(&running)) {
        int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0 && errno == EINTR) continue;
        if (fd < 0) break;
        // Capture keeps its original 36-byte hello. Never infer the service
        // from the JSON: status and clear have different meanings on each.
        char expected[37];
        ssize_t hello = trusted_peer(fd) ? recv(fd, expected, sizeof(expected), MSG_TRUNC) : -1;
        bool network = hello == 37 && expected[36] == 'N';
        bool measurements = hello == 37 && expected[36] == 'M';
        if ((hello == 36 || network || measurements) && !memcmp(expected, owner, 36) &&
            send(fd, "OK", 2, MSG_NOSIGNAL) == 2) {
            uint8_t request[MEASUREMENT_COMMAND_MAX];
            size_t limit = measurements ? MEASUREMENT_COMMAND_MAX : TUN_COMMAND_MAX;
            ssize_t n = recv(fd, request, limit, MSG_TRUNC);
            if (n > 0 && (size_t)n <= limit && atomic_load(&running)) {
                char *json = measurements ? cn_tun_measurements_json(session, request, (size_t)n)
                           : network ? cn_tun_network_json(session, request, (size_t)n)
                                     : cn_tun_capture_json(session, request, (size_t)n);
                if (json) {
                    if (atomic_load(&running)) send(fd, json, strlen(json), MSG_NOSIGNAL);
                    cn_json_free(json);
                }
            }
        }
        close(fd);
    }
    return NULL;
}

bool pump_bind_capture(const char *directory, const char *id) {
    bool bound = false;
    pthread_mutex_lock(&lifecycle);
    if (!atomic_load(&running) || listener >= 0 || !capture_address(&control, directory, id)) goto done;
    listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listener < 0) goto done;
    struct stat st;
    if (lstat(control.sun_path, &st) == 0) {
        // Reclaim only our own abandoned socket after an extension crash.
        if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) goto fail;
        int probe = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (probe < 0) goto fail;
        bool stale = connect(probe, (struct sockaddr *)&control, sizeof(control)) < 0 && errno == ECONNREFUSED;
        close(probe);
        if (!stale || unlink(control.sun_path)) goto fail;
    }
    if (bind(listener, (struct sockaddr *)&control, sizeof(control))) goto fail;
    memcpy(owner, id, sizeof(owner));
    if (chmod(control.sun_path, 0600) || listen(listener, 4) ||
        pthread_create(&responder, NULL, serve_capture, NULL)) {
        unlink(control.sun_path);
        goto fail;
    }
    bound = true;
    goto done;
fail:
    close(listener);
    listener = -1;
done:
    pthread_mutex_unlock(&lifecycle);
    return bound;
}

// UI taskpool only. Use the sandbox socket even if both abilities happen to
// share one process. No fallback to a prepared or replacement TUN handle.
static char *control_request(const char *directory, const char *id, const uint8_t *request, size_t length, char tag) {
    struct sockaddr_un address = {0};
    size_t limit = tag == 'M' ? MEASUREMENT_COMMAND_MAX : TUN_COMMAND_MAX;
    if (!capture_address(&address, directory, id) || !length || length > limit) return NULL;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    char ack[2], hello[37], *reply = NULL;
    memcpy(hello, id, 36);
    hello[36] = tag;
    const ssize_t size = tag ? 37 : 36;
    struct timeval timeout = { .tv_sec = 1 };
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) || !trusted_peer(fd) ||
        send(fd, hello, (size_t)size, MSG_NOSIGNAL) != size ||
        recv(fd, ack, sizeof(ack), MSG_TRUNC) != 2 || memcmp(ack, "OK", 2) ||
        send(fd, request, length, MSG_NOSIGNAL) != (ssize_t)length) goto done;
    ssize_t n = recv(fd, ack, sizeof(ack), MSG_PEEK | MSG_TRUNC);
    if (n <= 0 || n > 40000) goto done;
    reply = malloc((size_t)n + 1);
    if (!reply) goto done;
    if (recv(fd, reply, (size_t)n, MSG_TRUNC) != n) {
        free(reply);
        reply = NULL;
    } else {
        reply[n] = 0;
    }
done:
    close(fd);
    return reply;
}

char *pump_capture_request(const char *directory, const char *id, const uint8_t *request, size_t length) {
    return control_request(directory, id, request, length, 0);
}

char *pump_network_request(const char *directory, const char *id, const uint8_t *request, size_t length) {
    return control_request(directory, id, request, length, 'N');
}

char *pump_measurements_request(const char *directory, const char *id, const uint8_t *request, size_t length) {
    return control_request(directory, id, request, length, 'M');
}

static bool transient(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static void *forward(void *unused) {
    (void)unused;
    uint8_t inbound[MAX_MTU], outbound[MAX_MTU];
    size_t incoming = 0, outgoing = 0;
    while (atomic_load(&running)) {
        if (!outgoing) {
            int rc = cn_tun_recv_packet(session, outbound, sizeof(outbound), &outgoing);
            if (rc < 0) break;
        }
        struct pollfd p = { .fd = tunnel, .events = (incoming ? 0 : POLLIN) | (outgoing ? POLLOUT : 0) };
        int rc = poll(&p, 1, 10); // Rust's egress queue has no pollable descriptor.
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL))) break;
        if (p.revents & POLLIN) {
            ssize_t n = read(tunnel, inbound, sizeof(inbound));
            if (n == 0 || (n < 0 && !transient())) break;
            if (n > 0) incoming = (size_t)n;
        }
        if (incoming) {
            rc = cn_tun_send_packet(session, inbound, incoming);
            if (rc == -2) break;
            if (rc != 1) incoming = 0; // Drop malformed frames, retain on backpressure.
        }
        if (p.revents & POLLOUT) {
            ssize_t n = write(tunnel, outbound, outgoing);
            if (n < 0 && transient()) continue;
            if (n != (ssize_t)outgoing) break; // A partial frame cannot be resumed.
            outgoing = 0;
        }
    }
    atomic_store(&running, false);
    return NULL;
}

bool pump_prepare(const uint8_t *profile, size_t length, const uint8_t *selections, size_t selections_len, uint16_t mtu) {
    pthread_mutex_lock(&lifecycle);
    // VpnConfig excludes this bundle, so no per-socket protection callback is needed.
    bool prepared = !session && (session = cn_tun_open_with_protect_and_selections(
        profile, length, NULL, 0, mtu, 0, NULL, NULL, selections, selections_len)) != 0;
    pthread_mutex_unlock(&lifecycle);
    return prepared;
}

bool pump_start(int fd) {
    bool started = false;
    pthread_mutex_lock(&lifecycle);
    if (!session || tunnel >= 0) goto done;
    tunnel = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (tunnel < 0) goto done;
    int flags = fcntl(tunnel, F_GETFL);
    if (flags < 0 || fcntl(tunnel, F_SETFL, flags | O_NONBLOCK) < 0) goto fail;
    atomic_store(&running, true);
    if (pthread_create(&worker, NULL, forward, NULL) != 0) {
        atomic_store(&running, false);
        goto fail;
    }
    started = true;
    goto done;
fail:
    close(tunnel);
    tunnel = -1;
done:
    pthread_mutex_unlock(&lifecycle);
    return started;
}

uint64_t pump_prepared_handle(void) {
    pthread_mutex_lock(&lifecycle);
    CNTunHandle handle = tunnel < 0 ? session : 0;
    pthread_mutex_unlock(&lifecycle);
    return handle;
}

// Capture the numeric ID before queuing work. Rust retains the matching session
// during the call, or rejects a closed ID; a restart cannot retarget the query.
uint64_t pump_running_handle(void) {
    pthread_mutex_lock(&lifecycle);
    CNTunHandle handle = atomic_load(&running) ? session : 0;
    pthread_mutex_unlock(&lifecycle);
    return handle;
}

char *pump_snapshot(void) {
    pthread_mutex_lock(&lifecycle);
    // A prepared session can be inspected before the system installs routes.
    bool available = session && (tunnel < 0 || atomic_load(&running));
    char *json = available ? cn_tun_snapshot_json(session) : NULL;
    pthread_mutex_unlock(&lifecycle);
    return json;
}

bool pump_select(const char *group, size_t glen, const char *member, size_t mlen) {
    pthread_mutex_lock(&lifecycle);
    bool ok = atomic_load(&running) && cn_tun_select_group(session, (const uint8_t *)group, glen,
                                                           (const uint8_t *)member, mlen) == 0;
    pthread_mutex_unlock(&lifecycle);
    return ok;
}

char *pump_trace(uint64_t id) {
    pthread_mutex_lock(&lifecycle);
    char *json = atomic_load(&running) ? cn_tun_trace_json(session, NULL, 0, 0, id) : NULL;
    pthread_mutex_unlock(&lifecycle);
    return json;
}

void pump_stop(void) {
    pthread_mutex_lock(&lifecycle);
    if (session) {
        if (tunnel >= 0) {
            atomic_store(&running, false);
            if (listener >= 0) {
                unlink(control.sun_path);
                shutdown(listener, SHUT_RDWR);
                pthread_join(responder, NULL);
                close(listener);
                listener = -1;
            }
            pthread_join(worker, NULL);
            close(tunnel);
            tunnel = -1;
        }
        cn_tun_close(&session);
    }
    pthread_mutex_unlock(&lifecycle);
}
