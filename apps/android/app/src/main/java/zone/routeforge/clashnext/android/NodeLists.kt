package zone.routeforge.clashnext.android

import android.content.ContentResolver
import android.net.Uri
import android.system.ErrnoException
import android.util.JsonWriter
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import okio.Buffer
import okio.ForwardingSink
import okio.buffer
import org.json.JSONException
import org.json.JSONObject

internal enum class NodeFormat(val wire: String, val label: String) {
    Links("uri-list", "URI 列表（含 Base64）"), Clash("clash", "Clash"),
    Surge("surge-list", "Surge 列表"), SingBox("singbox", "sing-box"), Auto("auto", "逐文件自动识别"),
    SurgeMac("surge-mac", "Surge Mac"), Loon("loon", "Loon"), Qx("qx", "Quantumult X"), Surfboard("surfboard", "Surfboard"),
    Egern("egern", "Egern"), Shadowrocket("shadowrocket", "Shadowrocket"), Stash("stash", "Stash"),
    Mihomo("mihomo", "Clash.Meta / Mihomo"), Json("json", "JSON"), V2ray("v2ray", "V2Ray / Base64");

    companion object {
        val sources = listOf(Links, Clash, Surge, SingBox, Auto, Qx, Loon)
        val primary = listOf(Clash, SingBox, Links, Surge)
        val additional = entries.filterNot { it == Auto || it in primary }
    }
}

internal data class NodeOptions(
    val from: NodeFormat = NodeFormat.Links, val to: NodeFormat = NodeFormat.Clash,
    val filter: String = "", val exclude: String = "", val sort: Boolean = false, val deduplicate: Boolean = false
) {
    override fun toString() = "NodeOptions"
}

internal data class NodeStepCounts(val number: Int, val op: NodeOperation, val before: Int, val removed: Int,
                                   val changed: Int, val after: Int) {
    val summary get() = "第 $number 步 / ${op.title} / $before → $after\n新增 ${after - before + removed} / 移除 $removed / 改动 $changed"
}

internal data class NodeCounts(val sources: Int, val nodes: Int, val filtered: Int, val duplicates: Int, val bytes: Int,
                               val steps: List<NodeStepCounts> = emptyList()) {
    val summary get() = "来源 $sources / 节点 $nodes\n已过滤 $filtered / 已去重 $duplicates\n输出 $bytes 字节"
}

private class NodeInput(val uri: Uri, val text: String, val size: Int)
internal class NodeFailure(val reason: String) : Exception()

private fun JSONObject.failure(operations: List<NodeOperation>): NodeFailure {
    val number = optInt("step")
    val op = operations.getOrNull(number - 1)
    val location = buildString {
        if (op != null) append("第 $number 步 / ${op.title} / ")
        optInt("input").takeIf { it > 0 }?.let { append("列表 $it / ") }
        optInt("line").takeIf { it > 0 }?.let { append("第 $it 行 / ") }
        optInt("node").takeIf { it > 0 }?.let { append("节点 $it / ") }
    }
    val reason = if (opt("status") == "conflict") "预览已失效，请重新预览。" else when (opt("reason")) {
        "filter" -> "请检查包含和排除的正则表达式。"
        "size" -> "输入或输出过大，请减少节点。"
        "link" -> "链接无效或不受支持。"
        "input" -> "列表无效，请检查来源格式。"
        "duplicate" -> "节点重名。仅完全相同的节点可去重。"
        "empty" -> "未选中节点，请调整筛选条件。"
        "recipe" -> op?.failure ?: "处理链无效，请检查步骤和数量。"
        "unsupported" -> "目标格式不支持此节点。"
        "lossy_conversion" -> "转换会改变节点或依赖关系，请更换目标格式。"
        else -> "无法转换，请检查格式和输入。"
    }
    return NodeFailure(location + reason)
}

private fun nodeReply(request: ByteArray, revision: ByteArray?, operations: List<NodeOperation>): JSONObject {
    val bytes = checkNotNull(NativeProfile.nodeList(request, revision))
    return try {
        val reply = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
        val expected = if (revision == null) "preview" else "rendered"
        if (reply.opt("status") != expected) throw reply.failure(operations)
        reply
    } finally { bytes.fill(0) }
}

private fun JSONObject.counts(operations: List<NodeOperation>): NodeCounts {
    val nodes = getInt("nodes")
    val receipts = optJSONArray("steps")
    check((receipts?.length() ?: 0) == operations.size)
    var previous: Int? = null
    val steps = operations.mapIndexed { index, op ->
        val item = checkNotNull(receipts).getJSONObject(index)
        val receipt = NodeStepCounts(item.getInt("step"), op, item.getInt("before"), item.getInt("removed"),
            item.getInt("changed"), item.getInt("after"))
        check(receipt.number == index + 1 && (previous == null || previous == receipt.before))
        check(receipt.after in 1..receipt.before && receipt.removed == receipt.before - receipt.after &&
            receipt.changed in 0..receipt.after)
        previous = receipt.after
        receipt
    }
    check(previous == null || previous == nodes)
    return NodeCounts(getInt("sources"), nodes, getInt("filtered"), getInt("duplicates"), getInt("bytes"), steps)
}

// Keep the exact UTF-8 request, not a recipe for rebuilding it from mutable form fields or files.
private class PreparedNodes(val request: ByteArray, val revision: ByteArray, val counts: NodeCounts) {
    fun render(): ByteArray {
        val operations = counts.steps.map { it.op }
        val reply = nodeReply(request, revision, operations)
        check(reply.getString("revision") == revision.decodeToString() && reply.counts(operations) == counts)
        return (reply.get("document") as String).encodeToByteArray(throwOnInvalidSequence = true).also {
            check(it.size == counts.bytes)
        }
    }

    fun clear() { request.fill(0); revision.fill(0) }
}

// Stream escaping and enforce the shared JNI limit before retaining a private request.
internal fun reviewedRequest(write: (JsonWriter) -> Unit): ByteArray {
    val buffer = Buffer()
    val bounded = object : ForwardingSink(buffer) {
        override fun write(source: Buffer, byteCount: Long) {
            if (buffer.size + byteCount > 2L * LIMIT) throw NodeFailure("转换请求超过 16 MiB，请减少输入。")
            super.write(source, byteCount)
        }
    }
    JsonWriter(bounded.buffer().outputStream().writer(Charsets.UTF_8)).use(write)
    return buffer.readByteArray()
}

private fun prepareNodes(inputs: List<NodeInput>, options: NodeOptions, steps: List<NodeStep>): PreparedNodes {
    if (options.from == NodeFormat.Links && inputs.any { it.size > LIMIT / 2 }) {
        throw NodeFailure("每份 URI 列表不能超过 4 MiB。")
    }
    val request = reviewedRequest { json ->
        json.beginObject().name("from").value(options.from.wire).name("to").value(options.to.wire)
        json.name("inputs").beginArray()
        for (input in inputs) json.value(input.text)
        json.endArray()
        if (options.filter.isNotEmpty()) json.name("filter").value(options.filter)
        if (options.exclude.isNotEmpty()) json.name("exclude").value(options.exclude)
        if (steps.isNotEmpty()) json.name("recipe").recipe(steps)
        json.name("sort").value(steps.isEmpty() && options.sort).name("deduplicate").value(options.deduplicate).endObject()
    }
    var retained = false
    try {
        val operations = steps.map { it.op }
        val reply = nodeReply(request, null, operations)
        val revision = reply.getString("revision")
        check(revision.length == 64 && revision.all { it in '0'..'9' || it in 'a'..'f' })
        val counts = reply.counts(operations)
        check(counts.sources == inputs.size && counts.nodes > 0 && counts.filtered >= 0 && counts.duplicates >= 0 &&
            counts.bytes in 1..LIMIT && !reply.has("document"))
        return PreparedNodes(request, revision.encodeToByteArray(), counts).also { retained = true }
    } finally { if (!retained) request.fill(0) }
}

/** One secure dialog owns this state. Only counts and built-in operation labels cross into the preview UI. */
internal class NodeLists(private val resolver: ContentResolver, root: File) {
    private val recipes = NodeRecipeFiles(root)
    var steps by mutableStateOf(emptyList<NodeStep>())
        private set
    var recipeEnabled by mutableStateOf(false)
        private set
    var savedNames by mutableStateOf(emptyList<String>())
        private set
    private var inputs by mutableStateOf(emptyList<NodeInput>())
    val count get() = inputs.size
    fun sizeAt(index: Int) = inputs[index].size
    var options by mutableStateOf(NodeOptions())
        private set
    private var prepared by mutableStateOf<PreparedNodes?>(null)
    val preview get() = prepared?.counts
    private var approved: PreparedNodes? = null
    val saving get() = approved != null
    var busy by mutableStateOf(false)
        private set
    var message by mutableStateOf("")
        private set
    @Volatile private var closed = false

    fun cancel(note: String = "") {
        prepared?.clear()
        approved?.clear()
        prepared = null
        approved = null
        message = note
    }

    fun close() {
        closed = true
        cancel()
        inputs = emptyList()
        options = NodeOptions()
        steps = emptyList()
        recipeEnabled = false
        savedNames = emptyList()
    }

    fun enableRecipe(enabled: Boolean) {
        if (busy || closed || steps.isEmpty()) return
        cancel()
        recipeEnabled = enabled
    }

    fun putStep(index: Int, step: NodeStep): Boolean {
        if (busy || closed || index !in 0..steps.size) return false
        cancel()
        step.problem()?.let { message = "第 ${index + 1} 步 / $it"; return false }
        val next = steps.toMutableList()
        if (index == next.size) next.add(step) else next[index] = step
        try { recipeBytes(next).fill(0) }
        catch (e: NodeFailure) { message = e.reason; return false }
        if (steps.isEmpty()) recipeEnabled = true
        steps = next
        return true
    }

    fun moveStep(from: Int, to: Int) {
        if (busy || closed || from !in steps.indices || to !in steps.indices) return
        cancel()
        steps = steps.toMutableList().apply { add(to, removeAt(from)) }
    }

    fun removeStep(index: Int) {
        if (busy || closed || index !in steps.indices) return
        cancel()
        steps = steps.toMutableList().apply { removeAt(index) }
        if (steps.isEmpty()) recipeEnabled = false
    }

    fun clearRecipe() {
        if (busy || closed) return
        cancel()
        steps = emptyList()
        recipeEnabled = false
    }

    suspend fun listRecipes() {
        if (busy || closed) return
        operate("无法读取本机处理链列表。") {
            val names = withContext(Dispatchers.IO) { recipes.names() }
            if (!closed) savedNames = names
        }
    }

    suspend fun saveRecipe(name: String) {
        if (busy || closed || steps.isEmpty()) return
        val snapshot = steps
        operate("无法确认保存，请检查本机存储空间。") {
            withContext(Dispatchers.IO) {
                val context = coroutineContext
                recipes.create(name, snapshot) { context.ensureActive(); check(!closed) }
            }
            if (!closed) {
                savedNames = (savedNames + name).sorted()
                message = "已新建并回读本机处理链。"
            }
        }
    }

    suspend fun loadRecipe(name: String): Boolean {
        if (busy || closed) return false
        cancel()
        var loaded = false
        operate("无法读取本机处理链，请检查版本和内容。") {
            val next = withContext(Dispatchers.IO) { recipes.load(name) }
            if (!closed) {
                steps = next
                recipeEnabled = true
                loaded = true
            }
        }
        return loaded
    }

    fun configure(next: NodeOptions) {
        if (busy || closed || next == options) return
        cancel()
        options = next
    }

    fun remove(index: Int) {
        if (busy || closed || index !in inputs.indices) return
        cancel()
        inputs = inputs.toMutableList().apply { removeAt(index) }
    }

    fun moveUp(index: Int) {
        if (busy || closed || index !in 1 until count) return
        cancel()
        inputs = inputs.toMutableList().apply { add(index - 1, removeAt(index)) }
    }

    fun clearInputs() {
        if (busy || closed) return
        cancel()
        inputs = emptyList()
    }

    private suspend fun operate(failure: String, block: suspend () -> Unit) {
        busy = true
        message = ""
        try { block() }
        catch (e: CancellationException) { throw e }
        catch (e: NodeFailure) { message = e.reason }
        catch (_: LinkageError) { message = "本机转换库不可用。" }
        catch (_: IOException) { message = failure }
        catch (_: ErrnoException) { message = failure }
        catch (_: SelectionFailure) { message = failure }
        catch (_: JSONException) { message = failure }
        catch (_: SecurityException) { message = failure }
        catch (_: IllegalArgumentException) { message = failure }
        catch (_: IllegalStateException) { message = failure }
        catch (_: UnsupportedOperationException) { message = failure }
        finally { busy = false }
    }

    suspend fun append(uri: Uri?) {
        if (busy || closed) return
        cancel()
        if (uri == null) return
        val remaining = LIMIT - inputs.sumOf { it.size }
        operate("无法读取，请选择非空的 UTF-8 本地文件，合计不超过 8 MiB。") {
            val source = withContext(Dispatchers.IO) {
                val data = BackupDocuments.read(resolver, uri, remaining)
                try { NodeInput(uri, data.decodeToString(throwOnInvalidSequence = true), data.size) }
                finally { data.fill(0) }
            }
            if (!closed) inputs = inputs + source
        }
    }

    suspend fun prepare() {
        if (busy || closed || inputs.isEmpty()) return
        cancel()
        val sources = inputs
        val configuration = options
        val active = if (recipeEnabled) steps else emptyList()
        operate("无法预览，请检查列表内容和格式。") {
            val result = withContext(Dispatchers.Default) { prepareNodes(sources, configuration, active) }
            if (closed) result.clear() else prepared = result
        }
    }

    // Consume this particular review, even when the document picker is cancelled.
    fun approve(review: NodeCounts): Boolean {
        val current = prepared ?: return false
        if (closed || busy || current.counts !== review) return false
        approved = current
        prepared = null
        return true
    }

    suspend fun save(uri: Uri?) {
        val ticket = approved ?: return
        approved = null
        try {
            if (uri == null) { message = "已取消导出，请重新预览。"; return }
            if (inputs.any { it.uri == uri }) { message = "不能覆盖来源文件。"; return }
            operate("无法确认保存。请检查文件权限和内容，并选择新文件，不要覆盖已有文件。") {
                withContext(Dispatchers.IO) {
                    val document = ticket.render()
                    try {
                        ensureActive()
                        BackupDocuments.write(resolver, uri, document) { check(!closed) }
                    } finally { document.fill(0) }
                }
                message = "已新建并回读节点列表，未应用到配置。"
            }
        } finally { ticket.clear() }
    }
}
