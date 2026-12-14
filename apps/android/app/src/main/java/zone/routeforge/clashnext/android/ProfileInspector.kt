package zone.routeforge.clashnext.android

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.net.VpnService
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal object NativeProfile {
    init { System.loadLibrary("cn_profile_jni") }
    external fun inspect(format: Int, profile: ByteArray): ByteArray?
    external fun patch(profile: ByteArray, key: ByteArray, value: ByteArray): ByteArray?
    /** Shared teaching sample (fictional nodes, no secrets); never connects on its own. */
    external fun sample(): ByteArray?
    external fun diff(oldFormat: Int, old: ByteArray, newFormat: Int, next: ByteArray): ByteArray?
    external fun estimate(format: Int, profile: ByteArray, target: ByteArray, port: Int, udp: Boolean): ByteArray?
    external fun open(service: VpnService, profile: ByteArray, mtu: Int): Long
    external fun close(handle: Long)
    external fun send(handle: Long, packet: ByteArray, length: Int): Int
    external fun receive(handle: Long, packet: ByteArray): Int
    external fun snapshot(handle: Long): ByteArray?
    external fun mode(handle: Long, value: Int): Int
    external fun select(handle: Long, group: ByteArray, member: ByteArray): Int
    external fun observed(handle: Long, id: Long): ByteArray?
    external fun trim(handle: Long)
}

internal class RuntimeCapabilities(json: JSONObject?) {
    private val takeover = json?.optJSONObject("takeover")
    val tun = takeover?.optBoolean("tun") == true
    val systemProxy = takeover?.optBoolean("system_proxy") == true
    val localPort = takeover?.optBoolean("local_port") == true
    val requests = json?.optBoolean("requests") == true
    val modules = json?.optBoolean("modules") == true
    val rewrite = json?.optBoolean("rewrite") == true
    val scripts = json?.optBoolean("scripts") == true
    val mitm = json?.optBoolean("mitm") == true
    val subscriptions = json?.optBoolean("subscriptions") == true
    val trafficHistory = json?.optBoolean("traffic_history") == true
    val pathProbe = json?.optBoolean("path_probe") == true
}

internal val JSONObject.capabilities get() = RuntimeCapabilities(optJSONObject("capabilities"))

internal fun ByteArray?.contract(version: Int, origin: String): JSONObject =
    JSONObject(checkNotNull(this).decodeToString()).also {
        val schema = it.getInt("schema_version")
        check(schema == version || (version == 2 && schema == 3))
        check(it.getString("origin") == origin && it.getString("status") == "ok")
    }
internal fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }
internal fun JSONArray.strings() = (0 until length()).map { getString(it) }
internal fun JSONObject.field(key: String) = if (isNull(key)) "—" else getString(key)
internal fun JSONObject.traceSummary(): String = buildList {
    add("DNS · ${optJSONObject("dns_step")?.field("status") ?: "—"}")
    optJSONObject("rule_step")?.let { add("Rule · ${it.field("status")}  ${it.field("kind")} #${it.field("rule_index")}") }
    getJSONArray("group_hops").objects().forEach { add("${it.field("group")} → ${it.field("selected")}") }
    getJSONArray("outbound_chain").objects().forEach { add("${it.field("node")} · ${it.field("protocol")}") }
    add("Action · ${field("final_action")}")
}.joinToString("\n")

internal class Profile(val format: Int, val bytes: ByteArray, val counts: JSONObject)
private class InputFailure(val feedback: String) : Exception()
private const val LIMIT = 8 * 1024 * 1024
internal const val EDIT_LIMIT = 256 * 1024

internal fun patchedDraft(source: String, key: String, value: String): String {
    require(source.length in 1..EDIT_LIMIT && key.length in 1..16 && value.length in 1..16)
    val bytes = source.encodeToByteArray(throwOnInvalidSequence = true)
    val field = key.encodeToByteArray(throwOnInvalidSequence = true)
    val replacement = value.encodeToByteArray(throwOnInvalidSequence = true)
    require(bytes.size <= EDIT_LIMIT && field.size <= 16 && replacement.size <= 16)
    val json = checkNotNull(NativeProfile.patch(bytes, field, replacement))
    val patch = JSONObject(json.decodeToString(throwOnInvalidSequence = true))
    val start = patch.get("start") as Int
    val end = patch.get("end") as Int
    check(patch.get("replacement") == value && start >= 0 && start < end && end <= bytes.size)
    val size = bytes.size - (end - start) + replacement.size
    check(size in 1..EDIT_LIMIT)
    val next = ByteArray(size)
    bytes.copyInto(next, 0, 0, start)
    replacement.copyInto(next, start)
    bytes.copyInto(next, start + replacement.size, end)
    return next.decodeToString(throwOnInvalidSequence = true).also { check(it != source) }
}

internal fun editedProfile(old: Profile, source: String): Pair<Profile, JSONObject> {
    require(source.isNotBlank() && source.length <= EDIT_LIMIT)
    val bytes = source.encodeToByteArray(throwOnInvalidSequence = true)
    require(bytes.size <= EDIT_LIMIT && !bytes.contentEquals(old.bytes))
    val counts = NativeProfile.inspect(old.format, bytes).contract(1, "offline_profile").getJSONObject("counts")
    val diff = NativeProfile.diff(old.format, old.bytes, old.format, bytes).contract(2, "offline_profile")
    return Profile(old.format, bytes, counts) to diff
}

internal class ProfileInspector(application: Application) : AndroidViewModel(application) {
    var profile by mutableStateOf<Profile?>(null)
        private set
    var comparison by mutableStateOf<JSONObject?>(null)
        private set
    private var candidate: Profile? = null
    var estimate by mutableStateOf<String?>(null)
        private set
    var feedback by mutableStateOf("Choose a Clash YAML, Surge conf or sing-box JSON file (up to 8 MiB).")
    var busy by mutableStateOf(false)
        private set

    private fun work(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        viewModelScope.launch {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: InputFailure) { feedback = e.feedback }
            catch (_: LinkageError) { feedback = "Native library unavailable." }
            catch (_: Exception) { feedback = "Could not read or process this input." }
            finally { busy = false }
        }
    }

    fun inspect(uri: Uri) = work {
        if (draft != null || comparison != null || Tunnel.session != null) return@work
        val old = profile
        val (next, diff) = withContext(Dispatchers.IO) {
            val resolver = getApplication<Application>().contentResolver
            if (uri.scheme != ContentResolver.SCHEME_CONTENT) throw InputFailure("Choose a document from the system picker.")
            val bytes = resolver.openInputStream(uri)?.use { input ->
                val output = ByteArrayOutputStream()
                val chunk = ByteArray(65536)
                while (true) {
                    val n = input.read(chunk)
                    if (n == -1) break
                    if (n == 0) throw InputFailure("Document could not be read.")
                    if (output.size() + n > LIMIT) throw InputFailure("Document exceeds 8 MiB.")
                    output.write(chunk, 0, n)
                }
                output.toByteArray()
            } ?: throw InputFailure("Document could not be opened.")
            if (bytes.isEmpty()) throw InputFailure("Document is empty.")
            val extension = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0)?.substringAfterLast('.')?.lowercase() else null
            }
            val format = when (extension) {
                "json" -> 2
                "conf" -> 1
                else -> 0
            }
            val counts = NativeProfile.inspect(format, bytes).contract(1, "offline_profile").getJSONObject("counts")
            Profile(format, bytes, counts) to old?.let {
                NativeProfile.diff(it.format, it.bytes, format, bytes).contract(2, "offline_profile")
            }
        }
        comparison = diff
        if (diff == null) profile = next else candidate = next
        feedback = if (diff == null) "Profile parsed" else "Review changes before replacing the offline profile."
    }

    /** Loads the teaching sample through the same diff-and-confirm path as a file import. */
    fun openSample() = work {
        if (draft != null || comparison != null || Tunnel.session != null) return@work
        val old = profile
        val (next, diff) = withContext(Dispatchers.Default) {
            val bytes = NativeProfile.sample() ?: throw InputFailure("Sample profile unavailable.")
            val counts = NativeProfile.inspect(0, bytes).contract(1, "offline_profile").getJSONObject("counts")
            Profile(0, bytes, counts) to old?.let {
                NativeProfile.diff(it.format, it.bytes, 0, bytes).contract(2, "offline_profile")
            }
        }
        comparison = diff
        if (diff == null) profile = next else candidate = next
        feedback = if (diff == null) "已打开示例配置：节点是虚构的，不会连接。"
            else "示例配置不会自动替换当前配置；确认差异后再应用。"
    }

    var draft by mutableStateOf<String?>(null)
        private set

    val connectableProfile: Profile?
        get() = if (busy || draft != null || comparison != null) null else profile

    fun beginEdit() {
        val old = profile ?: return
        if (busy || draft != null || comparison != null || Tunnel.session != null) return
        if (old.bytes.size > EDIT_LIMIT) {
            feedback = "源文本编辑上限为 256 KiB。"
            return
        }
        draft = runCatching { old.bytes.decodeToString(throwOnInvalidSequence = true) }.getOrNull()
        feedback = if (draft == null) "配置不是有效的 UTF-8 文本。" else "仅编辑当前会话，不修改原文件。"
    }

    fun updateDraft(value: String?) {
        if (busy || draft == null) return
        if (value != null && value.length > EDIT_LIMIT) {
            feedback = "源文本编辑上限为 256 KiB。"
            return
        }
        draft = value
        feedback = if (value == null) "已放弃编辑。" else "仅编辑当前会话，不修改原文件。"
    }

    fun patchDraft(key: String, value: String) = work {
        val old = profile ?: return@work
        val source = draft ?: return@work
        if (old.format != 0 || comparison != null || Tunnel.session != null) return@work
        val next = withContext(Dispatchers.Default) {
            try { patchedDraft(source, key, value) }
            catch (_: Exception) { throw InputFailure("字段缺失、值未变化或无法安全替换，草稿已保留。") }
        }
        if (profile !== old || draft != source || comparison != null || Tunnel.session != null) return@work
        draft = next
        feedback = "已更新草稿，请校验并比较。"
    }

    fun previewEdit() = work {
        val old = profile ?: return@work
        val source = draft ?: return@work
        if (comparison != null || Tunnel.session != null) return@work
        val (next, diff) = withContext(Dispatchers.Default) {
            if (source.encodeToByteArray().size > EDIT_LIMIT) throw InputFailure("源文本编辑上限为 256 KiB。")
            if (source == old.bytes.decodeToString()) throw InputFailure("配置未修改。")
            try { editedProfile(old, source) }
            catch (_: Exception) { throw InputFailure("配置校验失败，原配置未更改。") }
        }
        if (profile !== old || draft != source || comparison != null || Tunnel.session != null) return@work
        candidate = next
        comparison = diff
        draft = null
        feedback = "配置已校验，等待确认。仅替换当前会话配置。"
    }

    fun resolve(apply: Boolean) {
        if (busy || comparison == null || (apply && Tunnel.session != null)) return
        if (apply) { profile = candidate ?: return; estimate = null }
        candidate = null
        comparison = null
        feedback = if (apply) "Profile replaced" else "Current profile retained"
    }

    fun trace(target: String, port: Int, udp: Boolean) = work {
        val p = profile ?: return@work
        estimate = null
        estimate = withContext(Dispatchers.Default) {
            NativeProfile.estimate(p.format, p.bytes, target.trim().encodeToByteArray(), port, udp)
                .contract(2, "offline_profile").traceSummary()
        }
    }
}
