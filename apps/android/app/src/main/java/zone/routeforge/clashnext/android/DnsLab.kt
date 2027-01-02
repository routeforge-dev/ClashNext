package zone.routeforge.clashnext.android

import android.content.ContentResolver
import android.net.InetAddresses
import android.net.Uri
import android.system.ErrnoException
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject

internal enum class LabMode(val label: String, val key: String) {
    RedirHost("Redir-Host", "redir-host"), FakeIp("Fake-IP", "fake-ip")
}

internal class LabReading(val mode: LabMode, val address: String, val elapsedUs: Long, val packets: Int)
private class LabRun(val reading: LabReading, val capture: ByteArray?)

internal fun rawPcap(hex: String, maxBytes: Int): ByteBuffer {
    require(hex.length in 48..(2 * maxBytes) && hex.length % 2 == 0)
    val bytes = ByteArray(hex.length / 2) { i ->
        (hex[2 * i].digitToInt(16) * 16 + hex[2 * i + 1].digitToInt(16)).toByte()
    }
    val file = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    require(file.getInt(0) == 0xa1b2c3d4.toInt() && file.getInt(4) == 0x00040002 && file.getInt(20) == 101)
    return file
}

// Accept only the lab's two complete RAW IPv4 UDP records, never arbitrary bytes as a PCAP.
private fun decodeCapture(hex: String): ByteArray {
    val file = rawPcap(hex, 56 + 2 * 65535)
    val bytes = file.array()
    var offset = 24
    repeat(2) {
        require(bytes.size - offset >= 16)
        val size = file.getInt(offset + 8)
        require(size == file.getInt(offset + 12))
        offset += 16
        require(size in 40..(bytes.size - offset) && bytes[offset].toInt() ushr 4 == 4 && bytes[offset + 9].toInt() == 17)
        offset += size
    }
    require(offset == bytes.size)
    return bytes
}

private fun runLab(mode: LabMode, capture: Boolean): LabRun? {
    val bytes = NativeProfile.dnsLab(mode == LabMode.FakeIp, capture) ?: return null
    val result = JSONObject(bytes.decodeToString())
    if (result.opt("status") != "ok" || result.opt("mode") != mode.key) return null
    val address = result.opt("address") as? String ?: return null
    if (':' in address || !InetAddresses.isNumericAddress(address)) return null
    val elapsed = result.countValue("elapsed_us") ?: return null
    val packets = result.countValue("packets") ?: return null
    if (packets != (if (capture) 2L else 0L) || result.has("pcap_hex") != capture) return null
    val file = if (capture) decodeCapture(result.getString("pcap_hex")) else null
    return LabRun(LabReading(mode, address, elapsed, packets.toInt()), file)
}

internal class DnsLab(private val resolver: ContentResolver, private val scope: CoroutineScope) {
    var mode by mutableStateOf(LabMode.RedirHost)
        private set
    private var result by mutableStateOf<LabRun?>(null)
    val reading get() = result?.reading
    private var test by mutableStateOf<Job?>(null)
    val running get() = test != null
    var message by mutableStateOf("")
        private set
    var saving by mutableStateOf(false)
        private set
    private var approved: LabRun? = null
    @Volatile private var closed = false

    fun clear() {
        if (saving) return
        // Cancellation prevents delivery on return from blocking JNI, including after a new run.
        test?.cancel()
        test = null
        result = null
        message = ""
    }

    fun close() {
        closed = true
        approved = null
        saving = false
        clear()
    }

    fun select(next: LabMode) {
        if (closed || saving || next == mode) return
        clear()
        mode = next
    }

    fun start(capture: Boolean): Job? {
        if (closed || saving || running) return null
        clear()
        val selected = mode
        val job = scope.launch(start = CoroutineStart.LAZY) {
            val answer = try { withContext(Dispatchers.IO) { runLab(selected, capture) } }
            catch (_: JSONException) { null }
            catch (_: IllegalArgumentException) { null }
            catch (_: LinkageError) { null }
            ensureActive()
            test = null
            result = answer
            if (answer == null) message = "本地 DNS 自测失败，请重试。"
        }
        test = job
        job.start()
        return job
    }

    fun approve(shown: LabReading): Boolean {
        val current = result ?: return false
        if (closed || saving || current.reading !== shown || current.capture == null) return false
        approved = current
        saving = true
        message = ""
        return true
    }

    fun pickerFailed() {
        approved = null
        saving = false
        message = "无法打开系统文件选择器，请重试。"
    }

    suspend fun save(uri: Uri?) {
        val file = approved?.capture ?: return
        approved = null
        val failure = "无法确认保存。请检查文件权限并选择新文件，不要覆盖已有文件。"
        try {
            if (uri == null) { message = "已取消导出。"; return }
            withContext(Dispatchers.IO) { BackupDocuments.write(resolver, uri, file) { check(!closed) } }
            message = "已新建并回读 PCAP 文件。"
        } catch (e: CancellationException) { throw e }
        catch (_: IOException) { message = failure }
        catch (_: ErrnoException) { message = failure }
        catch (_: SecurityException) { message = failure }
        catch (_: IllegalArgumentException) { message = failure }
        catch (_: IllegalStateException) { message = failure }
        catch (_: UnsupportedOperationException) { message = failure }
        finally { saving = false }
    }
}
