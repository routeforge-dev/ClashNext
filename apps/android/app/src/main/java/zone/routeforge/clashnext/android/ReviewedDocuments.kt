package zone.routeforge.clashnext.android

import android.content.ContentResolver
import android.net.Uri
import android.os.SystemClock
import android.system.ErrnoException
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject

internal enum class DocumentTool(val title: String, val caption: String, val limit: Int) {
    Artifact("模板产物", "TEMPLATE OUTPUT", 2 * LIMIT),
    Conversion("完整配置转换", "PROFILE CONVERSION", LIMIT)
}

internal enum class ProfileSyntax(val wire: String, val label: String) {
    Clash("clash", "Clash"), Surge("surge", "Surge"), SingBox("singbox", "sing-box")
}

internal data class DocumentCounts(val type: String, val suffix: String, val nodes: Int, val groups: Int?,
                                   val rules: Int, val bytes: Int) {
    val summary get() = buildString {
        if (groups == null) append("节点 $nodes") else append("节点（含内置） $nodes\n策略组 $groups")
        append(" / 规则 $rules\n输出 $bytes 字节")
    }
}

// The UI gets neither the native revision nor an identifier derived from the source.
internal class DocumentReview(val counts: DocumentCounts, val expires: Long)
internal class DocumentPick(val review: DocumentReview?)

private const val EXPIRED = "预览已失效，请重新选择文件。"
private class DocumentNotice(val feedback: String) : Exception()

private fun lossLabel(category: Any?) = when (category) {
    "source_options" -> "来源选项"
    "providers" -> "外部提供者"
    "encoding" -> "目标格式编码"
    "size" -> "输出大小"
    "readback" -> "回读校验"
    "nodes" -> "节点"
    "groups" -> "策略组"
    "rules" -> "规则"
    "dns" -> "DNS"
    "takeover" -> "接管或嗅探"
    else -> "配置设置"
}

private fun DocumentTool.reply(request: ByteArray, expected: ByteArray?): JSONObject {
    val bytes = checkNotNull(when (this) {
        DocumentTool.Artifact -> NativeProfile.subArtifact(request, expected)
        DocumentTool.Conversion -> NativeProfile.profileConversion(request, expected)
    })
    val reply = try { JSONObject(bytes.decodeToString(throwOnInvalidSequence = true)) }
        finally { bytes.fill(0) }
    when (reply.opt("status")) {
        "conflict" -> throw DocumentNotice(EXPIRED)
        "unsupported" -> throw DocumentNotice("无法无损转换：${lossLabel(reply.opt("category"))}。请检查来源或更换目标格式。")
        "invalid" -> throw DocumentNotice(if (this == DocumentTool.Artifact) "模板无效，请检查类型、版本及必填字段。"
            else "配置无效，请检查来源格式及文件内容。")
    }
    check(reply.opt("status") == (if (expected == null) "preview" else "rendered"))
    return reply
}

private class DocumentOptions(val tool: DocumentTool, val from: ProfileSyntax, val to: ProfileSyntax) {
    fun counts(reply: JSONObject): DocumentCounts {
        val (type, suffix) = when (tool) {
            DocumentTool.Artifact -> when (reply.opt("kind")) {
                "rule-set" -> "规则集" to "rules"
                "module" -> "模块" to "conf"
                "subscription" -> "订阅配置 / Clash" to "yaml"
                else -> error("Unknown artifact")
            }
            DocumentTool.Conversion -> ("${from.label} → ${to.label}") to (if (to == ProfileSyntax.Clash) "yaml" else "json")
        }
        val groups = if (tool == DocumentTool.Conversion) reply.getInt("groups") else null
        return DocumentCounts(type, suffix, reply.getInt("nodes"), groups, reply.getInt("rules"), reply.getInt("bytes")).also {
            check(it.nodes >= 0 && (groups == null || groups >= 0) && it.rules >= 0 && it.bytes in 1..LIMIT)
        }
    }

    fun prepare(resolver: ContentResolver, source: Uri, now: () -> Long): PreparedDocument {
        val raw = BackupDocuments.read(resolver, source, tool.limit)
        // A template is the entire native request. Do not parse and reserialize its JSON.
        val fingerprint = if (tool == DocumentTool.Conversion) syncRevision(raw) else null
        val request = if (tool == DocumentTool.Artifact) raw else try {
            val text = raw.decodeToString(throwOnInvalidSequence = true)
            reviewedRequest { json ->
                json.beginObject().name("from").value(from.wire).name("to").value(to.wire)
                    .name("profile").value(text).endObject()
            }
        } finally { raw.fill(0) }
        var retained = false
        try {
            val reply = tool.reply(request, null)
            check(!reply.has("document"))
            val revision = reply.getString("revision")
            check(revision.length == 64 && revision.all { it in '0'..'9' || it in 'a'..'f' })
            val review = DocumentReview(counts(reply), now() + 120_000L)
            return PreparedDocument(this, source, fingerprint, request, revision.encodeToByteArray(), review)
                .also { retained = true }
        } finally { if (!retained) request.fill(0) }
    }
}

private class PreparedDocument(private val options: DocumentOptions, private val source: Uri,
                               private val fingerprint: String?, private val request: ByteArray,
                               private val revision: ByteArray, val review: DocumentReview) {
    suspend fun export(resolver: ContentResolver, target: Uri, validate: () -> Unit) {
        if (target == source) throw DocumentNotice("不能覆盖来源文件。")
        validate()
        val reply = options.tool.reply(request, revision)
        check(reply.getString("revision") == revision.decodeToString() && options.counts(reply) == review.counts)
        val document = (reply.get("document") as String).encodeToByteArray(throwOnInvalidSequence = true)
        try {
            check(document.size == review.counts.bytes)
            validate()
            BackupDocuments.write(resolver, target, document) {
                // Reopening a provider may block. Check the source and the grant with the destination held.
                val current = BackupDocuments.read(resolver, source, options.tool.limit)
                val same = try {
                    if (fingerprint == null) current.contentEquals(request) else syncRevision(current) == fingerprint
                } finally { current.fill(0) }
                if (!same) throw DocumentNotice("来源文件已更改，请重新预览。")
                validate()
            }
        } finally { document.fill(0) }
    }

    fun clear() { request.fill(0); revision.fill(0) }
}

/** One foreground dialog. Each picker callback belongs to exactly one operation, even for identical counts. */
internal class ReviewedDocuments(val tool: DocumentTool, private val resolver: ContentResolver,
                                 private val now: () -> Long = SystemClock::elapsedRealtime) {
    var from by mutableStateOf(ProfileSyntax.Clash)
        private set
    var to by mutableStateOf(ProfileSyntax.SingBox)
        private set
    var picker by mutableStateOf<DocumentPick?>(null)
        private set
    var review by mutableStateOf<DocumentReview?>(null)
        private set
    var message by mutableStateOf("")
        private set
    var busy by mutableStateOf(false)
        private set
    private var prepared: PreparedDocument? = null
    private var closed = false
    @Volatile private var generation = 0L

    fun cancel(note: String = "") {
        generation++
        picker = null
        review = null
        prepared?.clear()
        prepared = null
        message = note
    }

    fun close() { closed = true; cancel() }

    fun configure(source: ProfileSyntax, target: ProfileSyntax) {
        if (closed || tool != DocumentTool.Conversion || target == ProfileSyntax.Surge || (from == source && to == target)) return
        cancel()
        from = source
        to = target
    }

    fun choose() {
        if (closed || busy || picker != null || review != null) return
        message = ""
        picker = DocumentPick(null)
    }

    fun expire(shown: DocumentReview) {
        if (review === shown && now() >= shown.expires) cancel(EXPIRED)
    }

    fun approve(shown: DocumentReview) {
        expire(shown)
        if (closed || busy || picker != null || review !== shown) return
        picker = DocumentPick(shown)
    }

    suspend fun complete(pick: DocumentPick, uri: Uri?) {
        if (closed || busy || picker !== pick) return
        picker = null
        val shown = pick.review
        if (uri == null) { cancel(if (shown == null) "已取消选择。" else "已取消导出，请重新预览。"); return }
        val attempt = generation
        val ticket = prepared
        prepared = null // Busy operations own their buffers until JNI and file IO return.
        var next: PreparedDocument? = null
        busy = true
        val failure = if (shown == null) "无法预览，请选择非空的 UTF-8 本地文件并检查大小。"
            else "无法确认保存，请检查权限并选择新的本地文件。"
        try {
            if (shown == null) {
                val options = DocumentOptions(tool, from, to)
                withContext(Dispatchers.IO) { next = options.prepare(resolver, uri, now) }
                if (generation != attempt) return
                prepared = checkNotNull(next)
                review = prepared?.review
                next = null
            } else {
                check(ticket != null && ticket.review === shown)
                withContext(Dispatchers.IO) {
                    ticket.export(resolver, uri) {
                        ensureActive()
                        if (generation != attempt || now() >= shown.expires) throw DocumentNotice(EXPIRED)
                    }
                }
                if (generation == attempt) message = "已新建并回读文件，未应用到当前配置。"
            }
        } catch (e: CancellationException) { throw e }
        catch (e: DocumentNotice) { if (generation == attempt) message = e.feedback }
        catch (e: NodeFailure) { if (generation == attempt) message = e.reason }
        catch (_: LinkageError) { if (generation == attempt) message = "本机转换库不可用。" }
        catch (e: Exception) {
            when (e) {
                is IOException, is ErrnoException, is JSONException, is SecurityException, is IllegalArgumentException,
                is IllegalStateException, is UnsupportedOperationException -> if (generation == attempt) message = failure
                else -> throw e
            }
        } finally {
            next?.clear()
            ticket?.clear()
            if (shown != null) review = null
            busy = false
        }
    }
}
