package zone.routeforge.clashnext.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.FileDescriptor
import java.util.concurrent.ArrayBlockingQueue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal enum class Phase { Offline, Starting, Live, Stopping }
internal enum class ConnectionPrompt(val label: String, val detail: String) {
    Review("待确认", "请在首页核对配置和接管方式后连接。"),
    Permission("待授权", "请在首页连接并授权系统 VPN。"),
    Declined("已取消", "已取消 VPN 授权，仍可离线检查配置。"),
    Cancelled("已取消", "已取消连接。"),
    Revoked("授权已撤销", "系统已撤销 VPN 授权，连接已停止。"),
}
internal data class VpnState(val phase: Phase = Phase.Offline, val snapshot: JSONObject? = null,
                             val observed: String? = null, val note: String = "", val capture: RequestCapture? = null,
                             val probes: HealthProbes? = null, val prompt: ConnectionPrompt? = null,
                             val sessionId: String? = null, val historyNote: String = "",
                             val network: NetworkControls? = null, val guardPending: Command.Guard? = null,
                             val guardFailed: Boolean = false)
internal class HealthProbes(val session: Session, val enabled: Boolean, val pending: Command.Probes? = null,
                            val failed: Boolean = false)
private class ProbeAuthorizationFailure : Exception()
internal val VpnState.liveMode: String?
    get() = if (phase == Phase.Live) routingMode(snapshot?.opt("mode")) else null

internal sealed interface Command {
    data class Mode(val index: Int) : Command
    data class Select(val group: String, val member: String) : Command
    data class Trace(val id: Long) : Command
    class Capture(val enabled: Boolean) : Command
    sealed class Network(val before: NetworkControls, val operation: String) : Command
    class Probes(before: NetworkControls, val enabled: Boolean) : Network(before, if (enabled) "start" else "stop")
    class Guard(before: NetworkControls) : Network(before, when (before.guard) {
        KernelGuard.Off -> "arm"
        KernelGuard.Armed -> "disarm"
        KernelGuard.Blocked -> "reset"
        else -> error("Unconfirmed guard")
    })
    data object Trim : Command
}
internal const val TUN_IPV4 = "192.0.2.2"
internal const val TUN_IPV6 = "2001:2:0:1::2"
internal const val MODE_REJECTED = "路由模式切换未生效，仍在使用原模式。"
internal const val MODE_UNCONFIRMED = "路由模式切换后回读不一致，请核对当前模式。"
// The status only says whether the core took the command. The mode in use still comes from the next snapshot.
internal fun modeNote(status: Int) = if (status == 0) "" else MODE_REJECTED
internal enum class DnsKind(val code: Int, val label: String) { A(1, "A"), AAAA(28, "AAAA"), Reverse(12, "反查") }

private fun dnsSourceTitle(source: String) = when (source) {
    "local" -> "本地记录"
    "cache" -> "DNS 缓存"
    "nameserver_policy" -> "域名策略"
    "direct" -> "直连 DNS"
    "magic_dns" -> "MagicDNS"
    "upstream" -> "默认上游"
    "aaaa_disabled" -> "已关闭 AAAA 解析"
    "fake_ip_pool" -> "Fake-IP 地址池"
    else -> "未知来源"
}

internal fun dnsSummary(kind: DnsKind, result: JSONObject): String {
    val status = result.getString("status")
    val title = when (status) {
        "ok" -> if (kind == DnsKind.Reverse) {
            val domain = result.opt("domain") as? String
            return "Fake-IP 反查 / ${domain ?: "未找到映射"}\n来源 / ${dnsSourceTitle(result.getString("source"))}"
        } else "解析成功"
        "blocked" -> "当前 DNS 策略已禁用 AAAA"
        "no_records" -> "没有此类型的记录"
        "dns_unavailable" -> return "当前连接未启用 DNS。"
        "timeout" -> return "DNS 查询超时，请重试。"
        "resolution_failed" -> return "解析失败，请检查当前 DNS 设置。"
        "invalid_query" -> return if (kind == DnsKind.Reverse) "请输入有效的 IP 地址。" else "请输入有效的域名。"
        else -> return "无法识别 DNS 查询结果。"
    }
    val type = result.getString("type")
    if (type != kind.name) return "DNS 返回的记录类型不匹配。"
    return buildString {
        append("$type / $title")
        val addresses = result.getJSONArray("addresses")
        for (i in 0 until addresses.length()) append("\n真实地址 / ${addresses.getString(i)}")
        append("\nFake-IP / ${result.opt("fake_ip") as? String ?: "未映射"}")
        append("\n来源 / ${dnsSourceTitle(result.getString("source"))}   耗时 / ${result.getLong("elapsed_ms")} ms")
        append("\nTTL / ")
        append(if (result.isNull("ttl")) "无上游 TTL" else "${result.getLong("ttl")} s")
    }
}

internal class Session(val profile: Profile, val local: Boolean = false) {
    // PendingIntents can outlive both a connection and its process.
    val id = java.util.UUID.randomUUID().toString()
    var stopPrompt: ConnectionPrompt? = null
    val commands = ArrayBlockingQueue<Command>(32)
    @Volatile var startupNetwork: RuntimeSettings? = null
        private set
    @Volatile var verifiedAt: Long? = null
        private set
    @Volatile var savedMode: String? = null
    @Volatile var stopping = false

    // Only background workers acquire this monitor. Neither the packet pump nor
    // Tunnel.stop waits for DNS or rewrite operations; close drains the active borrow.
    private var nativeHandle = 0L
    @Synchronized fun adoptHandle(handle: Long, runtime: RuntimeProfile): Long {
        if (handle == 0L && local && runtime.localPort != 0) throw LocalStartupFailure()
        if (handle == 0L && !runtime.selections.members.isNullOrEmpty()) throw SelectionFailure()
        check(handle != 0L)
        nativeHandle = handle
        return handle
    }

    private var historyBound = false

    // Both modes share one owner-only directory, never the profile or subscription location.
    @Synchronized fun bindHistory(root: java.io.File) {
        val dir = java.io.File(root, "traffic-history").path
        try {
            Os.mkdir(dir, OsConstants.S_IRWXU)
        } catch (error: ErrnoException) {
            // Rust rejects non-directories, links and unsafe ownership or permissions.
            if (error.errno != OsConstants.EEXIST) return
        }
        historyBound = try {
            NativeProfile.historyDir(nativeHandle, local, dir.encodeToByteArray()) == 0
        } catch (_: UnsatisfiedLinkError) { false }
    }

    fun historyNote(snapshot: JSONObject): String = when {
        !historyBound -> "流量历史不可用，仅统计本次会话。"
        snapshot.optJSONObject("traffic")?.optJSONObject("daily")?.opt("persisted") == false ->
            "最新流量统计未保存，断开后可能丢失。"
        else -> ""
    }

    // Only the handle-owning worker runs commands and samples their readback, in order.
    fun applyCapture(command: Command.Capture): String {
        if (stopping) return ""
        val status = if (local) NativeProfile.localSetRequestCapture(nativeHandle, command.enabled)
            else NativeProfile.setRequestCapture(nativeHandle, command.enabled)
        return if (status == 0) "" else "内核拒绝更改请求摘要。"
    }

    // All mutations and snapshot reads run in order on this session's owner thread.
    // Reuse a ticket across ordinary samples, never across a change or an expired review.
    private var network: NetworkControls? = null
    fun controlsFor(snapshot: JSONObject, probes: Boolean?): NetworkControls? {
        if (stopping || nativeHandle == 0L || Tunnel.session !== this || probes == null) return null
        val takeover = snapshot.optJSONObject("takeover") ?: return null
        if (takeover.opt("tun_active") != !local || (local && takeover.opt("proxy_listening") != true)) return null
        val cached = network
        if (cached != null && Tunnel.state.value.network === cached && cached.matches(takeover, probes)) return cached
        network = NetworkControls.read(nativeHandle, local)?.takeIf { it.matches(takeover, probes) }
        return network
    }

    fun applyNetwork(command: Command.Network): String {
        // offer() can wake the worker before changeGuard/changeProbes has
        // published the pending ticket. Join that transaction, not the JNI call.
        val approved = synchronized(Tunnel) {
            if (stopping || nativeHandle == 0L || Tunnel.session !== this) return "本次连接已结束。"
            val current = Tunnel.state.value
            val pending = current.guardPending ?: current.probes?.pending
            pending === command && current.network === command.before
        }
        val result = if (approved) NetworkControls.read(nativeHandle, local, command) else null
        // Even a refusal/conflict consumes the review. Never replay the operation with a new UUID.
        network = NetworkControls.read(nativeHandle, local)
        return if (result != null && result.confirms(command) && result.sameReading(network)) ""
            else "操作未确认，请重新核对当前连接。"
    }
    @Synchronized fun closeHandle() {
        val handle = nativeHandle
        nativeHandle = 0L
        if (handle != 0L) {
            if (local) NativeProfile.localClose(handle) else NativeProfile.close(handle)
        }
    }

    fun observed(id: Long): String = try {
        "连接 #$id\n" + NativeProfile.observed(nativeHandle, local, id).contract(2, "live_runtime").also {
            check(it.getJSONObject("input").getLong("connection_id") == id)
        }.traceSummary()
    } catch (_: org.json.JSONException) { "无法读取连接链路。" }
      catch (_: IllegalStateException) { "这条连接已结束。" }

    fun isLiveTun(): Boolean {
        val current = Tunnel.state.value
        return !local && verifiedAt != null && !stopping && Tunnel.session === this &&
            current.phase == Phase.Live && current.sessionId == id &&
            current.snapshot?.optJSONObject("takeover")?.opt("tun_active") == true
    }

    // Background borrow only. Never pass a loopback pointer, broadcast a command, or attach
    // the private reply to VpnState. A stale snapshot can still release this session's grant.
    @Synchronized fun tunCapture(request: JSONObject): ByteArray? {
        if (local || stopping || nativeHandle == 0L || Tunnel.session !== this) return null
        if (!isLiveTun() && request.opt("op") != "clear") return null
        val bytes = request.toString().encodeToByteArray()
        return try { NativeProfile.tunCapture(nativeHandle, bytes) } finally { bytes.fill(0) }
    }

    // A stale ticket can only discard its own batch. Never use a replacement handle or
    // put the private status (including the engine revision) on the public state flow.
    @Synchronized fun measurements(ticket: NetworkControls, request: JSONObject): ByteArray? {
        if (stopping || nativeHandle == 0L || Tunnel.session !== this) return null
        Tunnel.expireSnapshot()
        if (request.opt("op") != "clear" && measurementTicket(Tunnel.state.value) !== ticket) return null
        val input = request.toString().encodeToByteArray()
        return try { NativeProfile.measurements(nativeHandle, local, input) } finally { input.fill(0) }
    }

    suspend fun clearDnsCache(): Boolean = withContext(Dispatchers.IO) {
        synchronized(this@Session) {
            !stopping && nativeHandle != 0L && NativeProfile.clearDnsCache(nativeHandle, local) == 0
        }
    }

    suspend fun queryDns(name: String, kind: DnsKind): String? = withContext(Dispatchers.IO) {
        val bytes = name.encodeToByteArray()
        if (bytes.size !in 1..255) return@withContext "查询内容须为 1 至 255 字节。"
        try {
            val reply = synchronized(this@Session) {
                ensureActive()
                if (stopping || nativeHandle == 0L) return@withContext null
                if (local) NativeProfile.localDnsQuery(nativeHandle, bytes, kind.code)
                else NativeProfile.dnsQuery(nativeHandle, bytes, kind.code)
            } ?: return@withContext "无法读取内核的 DNS 查询结果。"
            if (stopping) null else dnsSummary(kind, JSONObject(reply.decodeToString()))
        } catch (_: org.json.JSONException) {
            "无法读取内核的 DNS 查询结果。"
        } catch (_: LinkageError) {
            "运行库不可用。"
        }
    }

    fun rewriteStatus() = rewrite(JSONObject().put("op", "status"))

    fun activateRewrite(review: RewriteApproval): RewriteState {
        require(review.before.session === this && review.rules.available)
        val request = JSONObject().put("op", "activate").put("generation", review.before.generation)
            .put("revision", review.revision)
        return rewrite(request, review.location).also { check(it.enabled && it.rules == review.rules) }
    }

    fun revokeRewrite(before: RewriteState): RewriteState {
        require(before.session === this && before.enabled)
        return rewrite(JSONObject().put("op", "revoke").put("generation", before.generation))
            .also { check(!it.enabled) }
    }

    @Synchronized private fun rewrite(request: JSONObject, location: ByteArray? = null): RewriteState {
        check(local && startupNetwork != null && !stopping && nativeHandle != 0L)
        val base = if (location == null) null else profile.moduleBase ?: profile.bytes
        val bytes = checkNotNull(NativeProfile.localRewrite(nativeHandle, location, base, request.toString().encodeToByteArray()))
        val result = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
        return when (result.get("status")) {
            "ok" -> RewriteState(this, result)
            "conflict" -> throw SettingsConflict()
            "invalid" -> throw IllegalArgumentException()
            else -> error("Local rewrite unavailable")
        }
    }

    private class LocalStartupFailure : Exception()
    fun failureNote(error: Exception): String = when (error) {
        is LocalStartupFailure -> "无法启动本地代理，请检查端口占用和策略组选择，或恢复端口继承。"
        is CaptureFailure -> "无法确认请求摘要已关闭，已结束本次连接。"
        is ProbeAuthorizationFailure -> "定期测速状态与授权不符，已结束本次连接。"
        is LossyConversion -> "此配置格式无法无损套用本机设置。请恢复继承或改用 Clash YAML 配置。"
        is LanAccessRequired -> LAN_WARNING
        is VpnRouteRequired -> error.warning
        is SelectionFailure -> SELECTION_WARNING
        else -> if (local) "本地端口启动或运行失败。" else "VPN 连接已结束，请检查系统授权和配置。"
    }

    fun verifyStartup(runtime: RuntimeProfile, snapshot: JSONObject) {
        check(routingMode(snapshot.opt("mode")) == runtime.mode)
        if (local) {
            val address = snapshot.getJSONObject("takeover").getString("listen_addr")
            val port = address.substringAfterLast(':').toInt()
            check(port in 1..65535 && address == "127.0.0.1:$port")
            check(runtime.localPort == 0 || runtime.localPort == port)
        }
        if (runtime.selections.members?.all { (group, member) -> snapshot.currentMember(group) == member } != true)
            throw SelectionFailure()
        startupNetwork = runtime.networkSettings
        savedMode = runtime.mode
        verifiedAt = SystemClock.elapsedRealtime()
    }
}

// The VPN samples every second, loopback every half second. Five missed VPN intervals
// invalidate the reading, not the session or its command/authorization state.
internal const val SNAPSHOT_LIFETIME_MS = 5_000L

// Process-local handoff: profile bytes never enter Intent extras, saved state, logs or disk.
internal object Tunnel {
    val state = MutableStateFlow(VpnState())
    @Volatile var session: Session? = null
        private set
    // Returning to Offline does not make a pre-connection review valid again.
    @Volatile var generation = 0L
        private set
    private val timer = Handler(Looper.getMainLooper())
    private var expiresAt = 0L
    private val timeout = object : Runnable {
        override fun run() {
            synchronized(Tunnel) {
                val now = SystemClock.elapsedRealtime()
                expireSnapshot(now)
                if (expiresAt > now) timer.postDelayed(this, expiresAt - now)
            }
        }
    }

    // Handler deadlines use uptime. Also check elapsed time on resume after device sleep.
    @Synchronized fun expireSnapshot(now: Long = SystemClock.elapsedRealtime()) {
        if (expiresAt == 0L || now < expiresAt) return
        clearDeadline()
        state.value = state.value.copy(snapshot = null, observed = null, historyNote = "", network = null)
    }

    private fun clearDeadline() {
        expiresAt = 0L
        timer.removeCallbacks(timeout)
    }

    @Synchronized fun begin(profile: Profile, local: Boolean = false): Session? {
        if (session != null) return null
        generation++
        return Session(profile, local).also { session = it; state.value = VpnState(Phase.Starting, sessionId = it.id) }
    }
    @Synchronized fun stop(s: Session) {
        if (s !== session || s.stopping) return
        if (state.value.phase == Phase.Starting) s.stopPrompt = ConnectionPrompt.Cancelled
        s.stopping = true
        clearDeadline()
        state.value = VpnState(Phase.Stopping, sessionId = s.id)
    }
    @Synchronized fun stopFromShortcut(expected: Phase, sessionId: String?) {
        val active = session ?: return
        if (active.id == sessionId && state.value.phase == expected) stop(active)
    }
    @Synchronized fun revoke(s: Session) {
        if (s !== session || s.stopping) return
        stop(s)
        s.stopPrompt = ConnectionPrompt.Revoked
    }
    private fun canChange(s: Session, current: VpnState, before: NetworkControls) =
        session === s && !s.stopping && current.phase == Phase.Live && current.sessionId == s.id &&
            current.network === before && current.guardPending == null && current.probes?.pending == null &&
            current.capture?.pending == null

    @Synchronized fun changeGuard(s: Session, before: NetworkControls): Boolean {
        val current = state.value
        if (!canChange(s, current, before)) return false
        val command = Command.Guard(before)
        if (!s.commands.offer(command)) return false
        state.value = current.copy(guardPending = command, guardFailed = false)
        return true
    }
    @Synchronized fun changeProbes(s: Session, enabled: Boolean, before: NetworkControls? = state.value.network): Boolean {
        val current = state.value
        val probes = current.probes ?: return false
        if (before == null || !canChange(s, current, before) || probes.enabled == enabled ||
            (enabled && before.guard == KernelGuard.Blocked)) return false
        val command = Command.Probes(before, enabled)
        if (!s.commands.offer(command)) return false
        state.value = current.copy(probes = HealthProbes(s, probes.enabled, command))
        return true
    }
    @Synchronized fun changeCapture(s: Session, enabled: Boolean): Boolean {
        val current = state.value
        val capture = current.capture ?: return false
        if (session !== s || s.stopping || capture.pending != null || current.probes?.pending != null ||
            current.guardPending != null || capture.enabled == enabled) return false
        val command = Command.Capture(enabled)
        if (!s.commands.offer(command)) return false
        // Remove history immediately, including while a pre-stop sample is still in flight.
        state.value = current.copy(capture = RequestCapture(s, capture.enabled, pending = command))
        return true
    }
    fun publish(s: Session, snapshot: JSONObject, trace: String?, note: String,
                command: Command? = null, readStartedAt: Long? = null) {
        if (s !== session || s.stopping) return
        val caps = snapshot.capabilities
        // Never hold the UI's Tunnel lock during JNI.
        val network = s.controlsFor(snapshot, caps.healthProbes)
        publishSample(s, snapshot, trace, note, command, readStartedAt, caps, network)
    }
    @Synchronized private fun publishSample(s: Session, snapshot: JSONObject, trace: String?, note: String,
                                           command: Command?, readStartedAt: Long?, caps: RuntimeCapabilities,
                                           network: NetworkControls?) {
        if (s !== session || s.stopping) return
        val previous = state.value.capture
        val change = command as? Command.Capture
        val oldProbes = state.value.probes
        val probeChange = command as? Command.Probes
        val guardChange = command as? Command.Guard
        if (previous?.pending !== change || oldProbes?.pending !== probeChange || state.value.guardPending !== guardChange) return
        val failed = command is Command.Network && (note.isNotEmpty() || network?.confirms(command) != true)
        val guardFailed = if (guardChange == null) state.value.guardFailed else failed
        val enabled = caps.requests
        val actual = caps.healthProbes
        if ((actual == true && oldProbes?.enabled != true && (probeChange?.enabled != true || failed)) ||
            (actual == null && (oldProbes?.enabled == true || probeChange?.enabled == true))) throw ProbeAuthorizationFailure()
        val probes = when {
            actual == null -> null
            probeChange == null && oldProbes?.enabled == actual -> oldProbes
            else -> HealthProbes(s, actual, failed = probeChange != null && (actual != probeChange.enabled || failed))
        }
        // Never retain an unexpectedly active collector, including after a rejected stop.
        if (enabled && ((change?.enabled ?: previous?.enabled) != true || (change != null && note.isNotEmpty())))
            throw CaptureFailure()
        val rows = snapshot.remove("requests") as? org.json.JSONArray
        val capture = RequestCapture(s, enabled, rows = if (enabled) recentRequests(rows) else emptyList(),
            failed = if (change != null) change.enabled != enabled || note.isNotEmpty() else previous?.failed == true)
        val feedback = when {
            command is Command.Mode && note.isEmpty() && routingMode(snapshot.opt("mode")) != routingModes.getOrNull(command.index) ->
                MODE_UNCONFIRMED
            command is Command.Select && snapshot.currentMember(command.group) != command.member ->
                "策略组切换后回读不一致，请核对当前成员。"
            change != null || command is Command.Network -> ""
            else -> note
        }
        // Both continuous readers timestamp before JNI. A slow read (or VPN establishment)
        // cannot make an old sample new again. One timer follows the latest accepted sample.
        if (readStartedAt != null) {
            val now = SystemClock.elapsedRealtime()
            val deadline = readStartedAt + SNAPSHOT_LIFETIME_MS
            val sampleTime = snapshot.countValue("sampled_unix_ms")
            if (deadline <= now || (sampleTime != null && System.currentTimeMillis() - sampleTime !in 0L until SNAPSHOT_LIFETIME_MS)) {
                clearDeadline()
                state.value = VpnState(Phase.Live, note = feedback, capture = capture, probes = probes, sessionId = s.id,
                    guardFailed = guardFailed || guardChange != null)
                return
            }
            if (expiresAt == 0L) timer.postDelayed(timeout, deadline - now)
            expiresAt = deadline
        }
        state.value = VpnState(Phase.Live, snapshot, trace, feedback, capture, probes, sessionId = s.id,
            historyNote = s.historyNote(snapshot), network = network, guardFailed = guardFailed)
    }
    @Synchronized fun prompt(prompt: ConnectionPrompt) {
        if (session == null) state.value = VpnState(prompt = prompt)
    }
    @Synchronized fun reject(note: String) {
        if (session == null) state.value = VpnState(note = note)
    }
    @Synchronized fun dismissFailure(note: String) {
        if (session == null && state.value.note == note) state.value = VpnState()
    }
    @Synchronized fun finish(s: Session, note: String) {
        if (s !== session) return
        clearDeadline()
        session = null
        state.value = if (s.stopPrompt != null) VpnState(prompt = s.stopPrompt) else VpnState(note = note)
    }
}

internal const val TUNNEL_CHANNEL = "tunnel"
internal const val CONNECTION_FEEDBACK_ID = 2

// Keep the standard Android notification template. SystemUI owns layout, font scale and tint.
internal fun connectionNotice(context: Context, status: ConnectionStatus): Notification {
    val offline = status.phase == Phase.Offline
    val text = when {
        status.failed -> "连接失败，请打开应用查看原因。"
        status.blocked -> "内核已阻断（含直连），排障后请手动重置。"
        status.phase == Phase.Live && status.scope == null -> status.summary
        status.phase == Phase.Live -> "${status.label} / ${status.summary}"
        else -> status.label
    }
    val public = Notification.Builder(context, TUNNEL_CHANNEL).setSmallIcon(R.drawable.ic_connection_tile)
        .setContentTitle("ClashNext").setContentText("打开应用查看连接状态").build()
    val builder = Notification.Builder(context, TUNNEL_CHANNEL).setSmallIcon(R.drawable.ic_connection_tile)
        .setContentTitle("ClashNext").setContentText("系统 VPN · $text")
        .setOnlyAlertOnce(true).setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(public)
        .setCategory(Notification.CATEGORY_SERVICE).setShowWhen(false)
        .setContentIntent(openConnection(context)).setOngoing(!offline).setAutoCancel(offline)
    if (!offline) {
        if (Build.VERSION.SDK_INT >= 31) builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        builder.addAction(0, "路由模式", openRouting(context))
    }
    if (!offline || status.failed) {
        connectionActionIntent(context, status)?.let { intent ->
            val action = Notification.Action.Builder(null, status.action, connectionAction(context, intent))
            if (Build.VERSION.SDK_INT >= 31) action.setAuthenticationRequired(true)
            builder.addAction(action.build())
        }
    }
    return builder.build()
}

class InstrumentVpnService : VpnService() {
    companion object {
        const val START = "zone.routeforge.clashnext.android.START"
    }
    private val main = Handler(Looper.getMainLooper())
    private val notices = MainScope()
    @Volatile private var owner: Session? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val s = Tunnel.session
        if (s == null || s.local || intent == null || intent.identifier != s.id) {
            if (owner == null) stopSelf(startId)
            return START_NOT_STICKY
        }
        if (owner != null) return START_NOT_STICKY
        val approved = try { prepare(this) == null } catch (_: RuntimeException) { false }
        if (intent.action != START || !approved) {
            Tunnel.finish(s, "VPN 授权不可用，请重新授权。"); stopSelf(startId); return START_NOT_STICKY
        }
        owner = s
        try {
            checkNotNull(getSystemService(NotificationManager::class.java)).createNotificationChannel(
                NotificationChannel(TUNNEL_CHANNEL, "VPN 连接", NotificationManager.IMPORTANCE_LOW))
            val initial = connectionStatus(Tunnel.state.value)
            startForeground(1, connectionNotice(this, initial))
            notices.launch {
                // The first Live value follows both establish() and successful Tunnel.publish().
                Tunnel.state.map(::connectionStatus).distinctUntilChanged().collect { status ->
                    if (status.sessionId == s.id && status != initial) notifyStatus(1, status)
                }
            }
            Thread({ serve(s) }, "cn-android-tun").start()
        } catch (_: RuntimeException) {
            finishConnection(s, "无法启动前台 VPN 服务。")
        }
        return START_NOT_STICKY
    }

    private fun notifyStatus(id: Int, status: ConnectionStatus) {
        try {
            getSystemService(NotificationManager::class.java)?.notify(id, connectionNotice(this, status))
        } catch (_: SecurityException) {
            // The user can disable notifications without revoking VPN consent.
        }
    }

    private fun finishConnection(s: Session, note: String) {
        notices.cancel()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        Tunnel.finish(s, note)
        val result = Tunnel.state.value
        if (result.phase == Phase.Offline && (result.note.isNotEmpty() || result.prompt != null)) {
            notifyStatus(CONNECTION_FEEDBACK_ID, connectionStatus(result))
        }
    }

    private fun serve(s: Session) {
        var note = ""
        val underlay = UnderlayMonitor(this)
        try {
            if (s.stopping) return
            // Recheck the exact composition used by JNI, even after a successful consent preflight.
            val runtime = RuntimePreferences(noBackupFilesDir).compose(s.profile, vpn = true)
            if (s.stopping) return
            underlay.refresh(SystemClock.elapsedRealtime())
            val mtu = runtime.vpnMtu
            val handle = s.adoptHandle(NativeProfile.open(this, runtime.bytes, mtu, runtime.selections.data), runtime)
            s.bindHistory(noBackupFilesDir)
            val firstRead = SystemClock.elapsedRealtime()
            val first = snapshot(handle)
            s.verifyStartup(runtime, first)
            val builder = Builder().setSession("ClashNext").setMtu(mtu).setBlocking(false)
                .addAddress(TUN_IPV4, 24).addAddress(TUN_IPV6, 64)
                .addRoute("0.0.0.0", 0).addRoute("::", 0)
                .addDnsServer("192.0.2.53").addDnsServer("2001:2:0:1::53")
            if (s.stopping) return
            checkNotNull(builder.establish()).use { tun ->
                if (s.stopping) return
                Tunnel.publish(s, first, null, "", readStartedAt = firstRead)
                pump(s, handle, tun.fileDescriptor, underlay, mtu)
            }
        } catch (failure: Exception) {
            note = s.failureNote(failure)
            if (failure !is CaptureFailure && failure !is SelectionFailure && failure !is LossyConversion && failure !is LanAccessRequired && failure !is VpnRouteRequired) {
                // Record only the failure type and code location, never profile or packet data.
                val frame = failure.stackTrace.firstOrNull { it.className == javaClass.name }
                android.util.Log.w("ClashNextVPN", "${failure.javaClass.simpleName} at ${frame?.methodName}:${frame?.lineNumber}")
            }
        }
        catch (_: LinkageError) { note = "无法加载代理内核。" }
        finally {
            // A failed pump is no longer live even while native cleanup drains an active borrow.
            if (Tunnel.state.value.phase == Phase.Live) Tunnel.stop(s)
            underlay.stop()
            s.closeHandle()
            main.post { finishConnection(s, note) }
        }
    }

    private fun snapshot(h: Long) = NativeProfile.snapshot(h).contract(2, "live_runtime").also {
        val takeover = it.getJSONObject("takeover")
        check(takeover.get("tun_active") == true && takeover.get("dns_enabled") == true)
    }

    // Each side retains one complete packet across EAGAIN. Short writes are fatal for L3.
    private fun pump(s: Session, h: Long, fd: FileDescriptor, underlay: UnderlayMonitor, mtu: Int) {
        val up = ByteArray(mtu); val down = ByteArray(mtu)
        var send = 0; var write = 0; var nextSample = 0L
        var idleDelayMs = 1L
        var trace: String? = null; var note = ""
        while (!s.stopping) {
            val cmd = s.commands.poll()
            if (cmd != null) {
                note = ""
                when (cmd) {
                    is Command.Capture -> note = s.applyCapture(cmd)
                    is Command.Network -> note = s.applyNetwork(cmd)
                    is Command.Mode -> note = modeNote(NativeProfile.mode(h, cmd.index))
                    is Command.Select -> if (NativeProfile.select(h, cmd.group.encodeToByteArray(), cmd.member.encodeToByteArray()) != 0) note = "策略组切换失败"
                    is Command.Trace -> trace = s.observed(cmd.id)
                    Command.Trim -> NativeProfile.trim(h)
                }
                nextSample = 0
            }
            val now = SystemClock.elapsedRealtime()
            underlay.refresh(now)
            if (now >= nextSample) {
                Tunnel.publish(s, snapshot(h), trace, note, cmd, readStartedAt = now)
                if (cmd is Command.Capture || cmd is Command.Network) note = ""
                nextSample = now + 1000
            }
            var progressed = false
            if (send == 0) send = nonblocking { Os.read(fd, up, 0, up.size).also { check(it > 0) } }
            if (send > 0) when (NativeProfile.send(h, up, send)) {
                0 -> { send = 0; progressed = true }
                1 -> Unit
                else -> error("Packet queue closed")
            }
            if (write == 0) write = NativeProfile.receive(h, down).also { check(it >= 0) }
            if (write > 0 && nonblocking { Os.write(fd, down, 0, write).also { check(it == write) } } > 0) {
                write = 0; progressed = true
            }
            if (progressed) idleDelayMs = 1L else {
                SystemClock.sleep(idleDelayMs)
                idleDelayMs = minOf(32L, idleDelayMs * 2)
            }
        }
    }

    private inline fun nonblocking(io: () -> Int): Int = try { io() } catch (e: ErrnoException) {
        if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) 0 else throw e
    }
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        // Opening Android's document picker hides the UI; that is not memory pressure.
        if (level != android.content.ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN) owner?.commands?.offer(Command.Trim)
    }
    override fun onRevoke() { owner?.let(Tunnel::revoke); super.onRevoke() }
    override fun onDestroy() { notices.cancel(); owner?.let(Tunnel::stop); super.onDestroy() }
}
