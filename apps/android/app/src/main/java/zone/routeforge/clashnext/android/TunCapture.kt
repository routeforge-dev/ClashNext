package zone.routeforge.clashnext.android

import android.content.ContentResolver
import android.net.InetAddresses
import android.net.Uri
import android.system.ErrnoException
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject

internal enum class HeaderProtocol(val wire: String) { TCP("tcp"), UDP("udp") }
internal enum class HeaderDirection(val wire: String, val label: String) {
    Out("out", "出站"), In("in", "入站"), Both("both", "双向")
}

// Kept in memory only. Neither the peer nor the engine's revision belongs in toString().
internal class HeaderTarget private constructor(val peer: String, val port: Int, val protocol: HeaderProtocol,
                                              val direction: HeaderDirection) {
    companion object {
        fun parse(peer: String, port: String, protocol: HeaderProtocol, direction: HeaderDirection): HeaderTarget? {
            if (peer.length !in 2..45 || peer.any { it !in "0123456789abcdefABCDEF:." } ||
                !InetAddresses.isNumericAddress(peer)) return null
            val address = InetAddresses.parseNumericAddress(peer)
            if (address.isAnyLocalAddress || address.isMulticastAddress || address.hostAddress == "255.255.255.255" ||
                (':' !in peer && address.hostAddress != peer)) return null
            if (port.length !in 1..5 || port.any { it !in '0'..'9' }) return null
            val number = port.toInt()
            if (number !in 1..65535) return null
            return HeaderTarget(peer, number, protocol, direction)
        }
    }
}

internal enum class HeaderPhase { Idle, Recording, Stopped }
internal class HeaderReading(val phase: HeaderPhase, val revision: String, val packets: Int, val reason: String?) {
    val exportable get() = phase == HeaderPhase.Stopped && packets > 0
}
internal class HeaderReview(val before: HeaderReading, val target: HeaderTarget)

internal val revisionPattern = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
private fun JSONObject.readHeaders(): HeaderReading? {
    val revision = opt("revision") as? String ?: return null
    if (!revisionPattern.matches(revision) || has("pcap_hex")) return null
    val packets = countValue("packets")?.takeIf { it <= 256 }?.toInt() ?: return null
    val reason = if (isNull("reason")) null else (opt("reason") as? String ?: return null)
    val phase = when (opt("status")) {
        "idle" -> if (packets == 0 && reason == null) HeaderPhase.Idle else return null
        "recording" -> if (packets < 256 && reason == null) HeaderPhase.Recording else return null
        "stopped" -> if (reason == null || reason == "user" || reason == "timeout" || (reason == "limit" && packets == 256))
            HeaderPhase.Stopped else return null
        else -> return null
    }
    return HeaderReading(phase, revision, packets, reason)
}

// Reject a full packet, a truncated record or a lab PCAP even if it has a valid RAW file header.
internal fun decodeTunHeaders(hex: String, count: Int): ByteArray {
    require(count in 1..256)
    val file = rawPcap(hex, 24 + count * (16 + 60))
    val bytes = file.array()
    fun octet(i: Int) = bytes[i].toInt() and 255
    fun word(i: Int) = (octet(i) shl 8) or octet(i + 1)
    require(file.getInt(16) == 60)
    var offset = 24
    repeat(count) {
        require(bytes.size - offset >= 16)
        val included = file.getInt(offset + 8)
        val original = file.getInt(offset + 12)
        offset += 16
        require(included in 28..60 && included <= bytes.size - offset && original >= included)
        val ipv4 = octet(offset) == 0x45
        val ip = if (ipv4) 20 else 40
        if (ipv4) {
            require(word(offset + 2) == original && (word(offset + 6) and 0xbfff) == 0)
        } else {
            require(octet(offset) shr 4 == 6 && word(offset + 4) + 40 == original)
        }
        when (octet(offset + if (ipv4) 9 else 6)) {
            17 -> require(included == ip + 8 && word(offset + ip + 4) == original - ip)
            6 -> require(included == ip + 20 && (octet(offset + ip + 12) shr 4) * 4 in 20..(original - ip))
            else -> throw IllegalArgumentException()
        }
        offset += included
    }
    require(offset == bytes.size)
    return bytes
}

private const val CHANGED = "抓包已失效或会话已更改。请刷新状态，重新核对后再操作。"
private const val SAVE_FAILED = "无法确认保存。请检查本地文件权限并选择新文件，不要覆盖已有文件。"

// One protected dialog, one non-transferable Session. Only the IO worker borrows the handle;
// the UI stores a packet count, never a packet buffer or the raw response.
internal class TunCapture(private val session: Session, private val resolver: ContentResolver) {
    var reading by mutableStateOf<HeaderReading?>(null)
        private set
    var review by mutableStateOf<HeaderReview?>(null)
        private set
    var message by mutableStateOf("")
        private set
    var busy by mutableStateOf(false)
        private set
    var saving by mutableStateOf(false)
        private set
    private var approved: HeaderReading? = null
    @Volatile private var closed = false
    private var owned: String? = null // guarded by session, including late start replies

    private fun call(op: String, revision: String? = null, target: HeaderTarget? = null): JSONObject? {
        val request = JSONObject().put("op", op)
        if (revision != null) request.put("revision", revision)
        if (target != null) request.put("peer", target.peer).put("port", target.port)
            .put("protocol", target.protocol.wire).put("direction", target.direction.wire)
        val bytes = try { session.tunCapture(request) } catch (_: LinkageError) { null } ?: return null
        return try { JSONObject(bytes.decodeToString()) } catch (_: JSONException) { null } finally { bytes.fill(0) }
    }

    private fun available() = !closed && !busy && !saving && session.isLiveTun()

    fun prepare(target: HeaderTarget) {
        val current = reading ?: return
        if (available() && review == null && current.phase == HeaderPhase.Idle) {
            message = ""
            review = HeaderReview(current, target)
        }
    }

    fun cancelReview() { review = null }

    suspend fun confirm(shown: HeaderReview) {
        if (!available() || review !== shown || reading !== shown.before) return
        review = null
        update("start", shown.before, shown.target)
    }

    suspend fun refresh() = update("status")
    suspend fun stop(shown: HeaderReading) {
        if (reading === shown && shown.phase == HeaderPhase.Recording) update("stop", shown)
    }
    suspend fun clear(shown: HeaderReading) {
        if (reading === shown && shown.phase != HeaderPhase.Idle) update("clear", shown)
    }

    private suspend fun update(op: String, before: HeaderReading? = null, target: HeaderTarget? = null) {
        if (!available() || review != null) return
        busy = true
        try {
            var failure = CHANGED
            val next = withContext(Dispatchers.IO) {
                synchronized(session) {
                    ensureActive()
                    if (closed) return@synchronized null
                    val result = call(op, before?.revision, target)
                    val value = result?.readHeaders()
                    if (value == null) failure = when (result?.opt("status")) {
                        "invalid" -> "内核拒绝了目标。请刷新后检查 IP 和端口。"
                        "clock" -> "无法读取系统时间，请检查后刷新。"
                        "unavailable" -> "当前连接没有可用的 TUN，可改用隔离样例。"
                        else -> CHANGED
                    }
                    if (op == "start" && value?.phase == HeaderPhase.Recording) owned = value.revision
                    if (op == "clear" && value?.phase == HeaderPhase.Idle) owned = null
                    value
                }
            }
            if (closed) return
            if (!session.isLiveTun()) { invalidate(); return }
            val previous = reading
            reading = next?.takeIf {
                when (op) {
                    "start" -> it.phase == HeaderPhase.Recording && it.revision != before?.revision
                    "stop" -> it.phase == HeaderPhase.Stopped && it.revision == before?.revision
                    "clear" -> it.phase == HeaderPhase.Idle && it.revision != before?.revision
                    else -> true
                }
            }
            message = when {
                reading == null -> failure
                op == "status" && previous != null && previous.revision != next?.revision -> CHANGED
                op == "clear" -> "已清除本次抓包。"
                else -> ""
            }
        } finally { busy = false }
    }

    fun approve(shown: HeaderReading): Boolean {
        if (!available() || reading !== shown || !shown.exportable) return false
        approved = shown
        saving = true
        message = ""
        return true
    }

    fun pickerFailed() {
        approved = null
        saving = false
        message = "无法打开系统文件选择器，请重试。"
    }

    private fun valid(shown: HeaderReading): Boolean {
        if (closed || !session.isLiveTun()) return false
        val current = call("status")?.readHeaders() ?: return false
        return current.revision == shown.revision && current.exportable && current.packets == shown.packets &&
            !closed && session.isLiveTun()
    }

    suspend fun save(uri: Uri?) {
        val shown = approved ?: return
        approved = null
        try {
            if (uri == null) { message = "已取消导出。"; return }
            val saved = withContext(Dispatchers.IO) {
                if (!valid(shown)) return@withContext false
                val result = call("export", shown.revision) ?: return@withContext false
                if (result.opt("status") != "exported" || result.countValue("packets") != shown.packets.toLong())
                    return@withContext false
                val file = decodeTunHeaders(result.opt("pcap_hex") as? String ?: return@withContext false, shown.packets)
                try {
                    // Opening the destination may block. Check the engine again with the new FD held.
                    BackupDocuments.write(resolver, uri, file) { if (!valid(shown)) throw Expired() }
                    true
                } finally { file.fill(0) }
            }
            if (closed) return
            if (saved && session.isLiveTun()) message = "已新建并回读 PCAP 文件。" else invalidate()
        } catch (e: CancellationException) { throw e }
        catch (_: Expired) { invalidate() }
        catch (_: IOException) { message = SAVE_FAILED }
        catch (_: ErrnoException) { message = SAVE_FAILED }
        catch (_: SecurityException) { message = SAVE_FAILED }
        catch (_: IllegalArgumentException) { message = SAVE_FAILED }
        catch (_: IllegalStateException) { message = SAVE_FAILED }
        catch (_: UnsupportedOperationException) { message = SAVE_FAILED }
        finally {
            saving = false
            if (closed) message = ""
        }
    }

    private class Expired : Exception()
    private fun invalidate() { reading = null; message = CHANGED }

    fun close(): Job? {
        if (closed) return null
        closed = true
        review = null
        approved = null
        reading = null
        saving = false
        message = ""
        // This cleanup must outlive the composition. Serialize behind any start still inside JNI;
        // a newer recording or a replacement VPN cannot be cleared with the old revision.
        return CoroutineScope(Dispatchers.IO).launch {
            synchronized(session) {
                owned?.let { call("clear", it) }
                owned = null
            }
        }
    }
}
