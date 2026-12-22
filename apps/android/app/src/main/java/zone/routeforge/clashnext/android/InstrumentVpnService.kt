package zone.routeforge.clashnext.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.FileDescriptor
import java.util.concurrent.ArrayBlockingQueue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal enum class Phase { Offline, Starting, Live, Stopping }
internal data class VpnState(val phase: Phase = Phase.Offline, val snapshot: JSONObject? = null,
                             val observed: String? = null, val note: String = "", val capture: RequestCapture? = null,
                             val probes: HealthProbes? = null)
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
    class Probes(val enabled: Boolean) : Command
    data object Trim : Command
}
internal const val MODE_REJECTED = "路由模式切换未生效，仍在使用原模式。"
// The status only says whether the core took the command. The mode in use still comes from the next snapshot.
internal fun modeNote(status: Int) = if (status == 0) "" else MODE_REJECTED
internal enum class DnsKind(val code: Int, val label: String) { A(1, "A"), AAAA(28, "AAAA"), Reverse(12, "反查") }

internal fun dnsSummary(kind: DnsKind, result: JSONObject): String {
    val status = result.getString("status")
    val title = when (status) {
        "ok" -> if (kind == DnsKind.Reverse) {
            val domain = result.opt("domain") as? String
            return "Fake-IP 反查 / ${domain ?: "未找到映射"}\n来源 / ${result.getString("source")}"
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
        append("\n来源 / ${result.getString("source")}   耗时 / ${result.getLong("elapsed_ms")} ms")
        append("\nTTL / ")
        append(if (result.isNull("ttl")) "无上游 TTL" else "${result.getLong("ttl")} s")
    }
}

internal class Session(val profile: Profile, val local: Boolean = false) {
    val commands = ArrayBlockingQueue<Command>(32)
    @Volatile var startupNetwork: RuntimeSettings? = null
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

    // Only the handle-owning worker runs commands and samples their readback, in order.
    fun applyCapture(command: Command.Capture): String {
        if (stopping) return ""
        val status = if (local) NativeProfile.localSetRequestCapture(nativeHandle, command.enabled)
            else NativeProfile.setRequestCapture(nativeHandle, command.enabled)
        return if (status == 0) "" else "内核拒绝更改请求摘要。"
    }

    fun applyProbes(command: Command.Probes): String {
        if (stopping) return ""
        return if (NativeProfile.healthProbes(nativeHandle, local, command.enabled) == 0) "" else "内核拒绝定期测速。"
    }
    @Synchronized fun closeHandle() {
        val handle = nativeHandle
        nativeHandle = 0L
        if (handle != 0L) {
            if (local) NativeProfile.localClose(handle) else NativeProfile.close(handle)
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
        else -> if (local) "本地端口启动或运行失败。" else "VPN session ended. Check permission and profile settings."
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
    }
}

// Process-local handoff: profile bytes never enter Intent extras, saved state, logs or disk.
internal object Tunnel {
    val state = MutableStateFlow(VpnState())
    @Volatile var session: Session? = null
        private set
    // Returning to Offline does not make a pre-connection review valid again.
    @Volatile var generation = 0L
        private set
    @Synchronized fun begin(profile: Profile, local: Boolean = false): Session? {
        if (session != null) return null
        generation++
        return Session(profile, local).also { session = it; state.value = VpnState(Phase.Starting) }
    }
    @Synchronized fun stop(s: Session) {
        if (s === session) { s.stopping = true; state.value = VpnState(Phase.Stopping) }
    }
    @Synchronized fun changeProbes(s: Session, enabled: Boolean): Boolean {
        val current = state.value
        val probes = current.probes ?: return false
        if (session !== s || s.stopping || current.phase != Phase.Live || probes.pending != null ||
            current.capture?.pending != null || probes.enabled == enabled) return false
        val command = Command.Probes(enabled)
        if (!s.commands.offer(command)) return false
        state.value = current.copy(probes = HealthProbes(s, probes.enabled, command))
        return true
    }
    @Synchronized fun changeCapture(s: Session, enabled: Boolean): Boolean {
        val current = state.value
        val capture = current.capture ?: return false
        if (session !== s || s.stopping || capture.pending != null || current.probes?.pending != null || capture.enabled == enabled) return false
        val command = Command.Capture(enabled)
        if (!s.commands.offer(command)) return false
        // Remove history immediately, including while a pre-stop sample is still in flight.
        state.value = current.copy(capture = RequestCapture(s, capture.enabled, pending = command))
        return true
    }
    @Synchronized fun publish(s: Session, snapshot: JSONObject, trace: String?, note: String,
                              command: Command? = null) {
        if (s !== session || s.stopping) return
        val previous = state.value.capture
        val change = command as? Command.Capture
        val oldProbes = state.value.probes
        val probeChange = command as? Command.Probes
        if (previous?.pending !== change || oldProbes?.pending !== probeChange) return
        val caps = snapshot.capabilities
        val enabled = caps.requests
        val actual = caps.healthProbes
        if (actual == true && oldProbes?.enabled != true && (probeChange?.enabled != true || note.isNotEmpty()))
            throw ProbeAuthorizationFailure()
        val probes = when {
            actual == null -> null
            probeChange == null && oldProbes?.enabled == actual -> oldProbes
            else -> HealthProbes(s, actual, failed = probeChange != null && (actual != probeChange.enabled || note.isNotEmpty()))
        }
        // Never retain an unexpectedly active collector, including after a rejected stop.
        if (enabled && ((change?.enabled ?: previous?.enabled) != true || (change != null && note.isNotEmpty())))
            throw CaptureFailure()
        val rows = snapshot.remove("requests") as? org.json.JSONArray
        val capture = RequestCapture(s, enabled, rows = if (enabled) recentRequests(rows) else emptyList(),
            failed = if (change != null) change.enabled != enabled || note.isNotEmpty() else previous?.failed == true)
        val feedback = when {
            command is Command.Select && snapshot.currentMember(command.group) != command.member ->
                "策略组切换后回读不一致，请核对当前成员。"
            change != null || probeChange != null -> ""
            else -> note
        }
        state.value = VpnState(Phase.Live, snapshot, trace, feedback, capture, probes)
    }
    @Synchronized fun reject(note: String) {
        if (session == null) state.value = VpnState(note = note)
    }
    @Synchronized fun dismissFailure(note: String) {
        if (session == null && state.value.note == note) state.value = VpnState()
    }
    @Synchronized fun finish(s: Session, note: String) {
        if (s === session) { session = null; state.value = VpnState(note = note) }
    }
}

class InstrumentVpnService : VpnService() {
    companion object {
        const val START = "zone.routeforge.clashnext.android.START"
        const val STOP = "zone.routeforge.clashnext.android.STOP"
    }
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var owner: Session? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val s = Tunnel.session
        if (s == null || s.local) { stopSelf(startId); return START_NOT_STICKY }
        if (intent?.action == STOP) { Tunnel.stop(s); return START_NOT_STICKY }
        if (owner != null) return START_NOT_STICKY
        if (intent?.action != START || prepare(this) != null) {
            Tunnel.finish(s, "VPN permission required."); stopSelf(startId); return START_NOT_STICKY
        }
        owner = s
        try {
            val channel = "tunnel"
            checkNotNull(getSystemService(NotificationManager::class.java)).createNotificationChannel(
                NotificationChannel(channel, "VPN connection", NotificationManager.IMPORTANCE_LOW))
            startForeground(1, connectionNotice("正在连接"))
            Thread({ serve(s) }, "cn-android-tun").start()
        } catch (_: RuntimeException) {
            Tunnel.finish(s, "Foreground VPN could not start."); stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun connectionNotice(status: String): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1, Intent(this, javaClass).setAction(STOP), flags)
        return Notification.Builder(this, "tunnel").setSmallIcon(R.drawable.ic_connection_tile)
            .setContentTitle("ClashNext / 增强模式").setContentText("系统 VPN · $status")
            .setOnlyAlertOnce(true).setVisibility(Notification.VISIBILITY_PRIVATE)
            .setContentIntent(open).setOngoing(true).addAction(0, "路由模式", openRouting(this))
            .addAction(0, "断开", stop).build()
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
            val first = snapshot(handle)
            s.verifyStartup(runtime, first)
            val builder = Builder().setSession("ClashNext").setMtu(mtu).setBlocking(false)
                .addAddress("192.0.2.2", 24).addAddress("2001:2:0:1::2", 64)
                .addRoute("0.0.0.0", 0).addRoute("::", 0)
                .addDnsServer("192.0.2.53").addDnsServer("2001:2:0:1::53")
            if (s.stopping) return
            checkNotNull(builder.establish()).use { tun ->
                if (s.stopping) return
                try {
                    getSystemService(NotificationManager::class.java)?.notify(1, connectionNotice("已连接"))
                } catch (_: SecurityException) {
                    // Notification permission can change while the VPN is establishing.
                }
                Tunnel.publish(s, first, null, "")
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
        catch (_: LinkageError) { note = "Native library unavailable." }
        finally {
            underlay.stop()
            s.closeHandle()
            main.post {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                Tunnel.finish(s, note)
            }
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
                    is Command.Probes -> note = s.applyProbes(cmd)
                    is Command.Mode -> note = modeNote(NativeProfile.mode(h, cmd.index))
                    is Command.Select -> if (NativeProfile.select(h, cmd.group.encodeToByteArray(), cmd.member.encodeToByteArray()) != 0) note = "策略组切换失败"
                    is Command.Trace -> trace = try {
                        "Connection #${cmd.id}\n" + NativeProfile.observed(h, cmd.id).contract(2, "live_runtime").also {
                            check(it.getJSONObject("input").getLong("connection_id") == cmd.id)
                        }.traceSummary()
                    } catch (_: Exception) { "Connection no longer available" }
                    Command.Trim -> NativeProfile.trim(h)
                }
                nextSample = 0
            }
            val now = SystemClock.elapsedRealtime()
            underlay.refresh(now)
            if (now >= nextSample) {
                Tunnel.publish(s, snapshot(h), trace, note, cmd)
                if (cmd is Command.Capture || cmd is Command.Probes) note = ""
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
    override fun onTrimMemory(level: Int) { super.onTrimMemory(level); owner?.commands?.offer(Command.Trim) }
    override fun onRevoke() { owner?.let(Tunnel::stop); super.onRevoke() }
    override fun onDestroy() { owner?.let(Tunnel::stop); super.onDestroy() }
}
