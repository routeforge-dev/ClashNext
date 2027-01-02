package zone.routeforge.clashnext.android

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.JsonWriter
import java.io.ByteArrayOutputStream
import java.io.File
import okio.utf8Size
import org.json.JSONObject

internal const val MAX_NODE_STEPS = 32
private const val RECIPE_LIMIT = 64 * 1024
internal val nodeRegions = setOf("HK", "TW", "SG", "JP", "US", "KR", "GB", "DE", "CA", "FR", "AU", "CN")

internal enum class NodeOperation(val title: String) {
    Keep("保留匹配节点"), Remove("移除匹配节点"), Prefix("添加前缀"), Suffix("添加后缀"),
    Rename("替换名称"), Priority("优先排列"), Sort("排序"), Set("设置 UDP / TFO"),
    Flag("地区旗帜"), Deduplicate("按配置去重");

    val wire = name.lowercase()
    val conditional get() = this == Keep || this == Remove || this == Set
    val failure get() = when (this) {
        Keep, Remove -> "请检查正则和筛选条件，不能移除其他节点依赖的节点。"
        Set -> "请检查匹配条件和正则，至少设置一项。"
        Priority -> "请检查各行的正则表达式及复杂度。"
        Sort -> "请重新选择排序字段。"
        Flag -> "请检查旗帜处理后的名称，不能重名、留空、过长或使用保留名称。"
        Deduplicate -> "请检查去重后的节点依赖，节点不能引用自身。"
        Prefix, Suffix, Rename -> "请检查正则和名称，结果不能重名、留空、过长或使用保留名称。"
    }
}

internal enum class NodeSortKey(val title: String) {
    Name("名称"), Protocol("协议"), Port("端口"), Source("来源");
    val wire = name.lowercase()
}

// Editable text is not a wire type. In particular an invalid number must never become a missing condition.
internal data class NodeStep(
    val op: NodeOperation,
    val pattern: String = "", val text: String = "", val priority: String = "",
    val protocols: String = "", val minPort: String = "", val maxPort: String = "", val source: String = "",
    val tls: Boolean? = null, val udp: Boolean? = null, val ipv6: Boolean? = null,
    val regions: String = "", val endpointValid: Boolean? = null,
    val remove: Boolean = false, val keepLast: Boolean = false,
    val setUdp: Boolean? = null, val setTfo: Boolean? = null,
    val by: NodeSortKey = NodeSortKey.Name, val descending: Boolean = false
) {
    override fun toString() = "NodeStep($op)"

    private fun String.items() = split(',', '，', limit = 33).map { it.trim() }

    fun problem(): String? {
        fun String.plain() = utf8Size() <= 256 && none { it.isISOControl() }
        fun String.regexSize() = isNotEmpty() && utf8Size() <= 1024
        fun String.port() = isEmpty() || (toIntOrNull() ?: 0) in 1..65535
        if (op.conditional) {
            if (pattern.isEmpty() && protocols.isBlank() && minPort.isEmpty() && maxPort.isEmpty() && source.isEmpty() &&
                tls == null && udp == null && ipv6 == null && regions.isBlank() && endpointValid == null)
                return "请至少选择一个条件。"
            if (regions.isNotEmpty()) {
                val values = regions.items()
                if (values.size > 32 || values.any { code ->
                    code.length != 2 || code.any { it !in 'a'..'z' && it !in 'A'..'Z' } || code.uppercase() !in nodeRegions
                }) return "请填写 1 至 32 个支持的地区代码，用逗号分隔。"
            }
            if (protocols.isNotEmpty()) {
                val values = protocols.items()
                if (values.size > 32 || values.any { it.isEmpty() || !it.plain() }) return "请填写 1 至 32 个协议标记，用逗号分隔。"
            }
            if (!minPort.port() || !maxPort.port() || (minPort.toIntOrNull() ?: 1) > (maxPort.toIntOrNull() ?: 65535))
                return "端口范围为 1 至 65535，最小端口不能大于最大端口。"
            if (source.isNotEmpty() && (source.toLongOrNull() ?: 0L) < 1L) return "来源列表编号从 1 开始。"
            if (op == NodeOperation.Set && setUdp == null && setTfo == null) return "请设置 UDP 或 TFO。"
        }
        if ((op == NodeOperation.Rename || pattern.isNotEmpty()) && !pattern.regexSize()) return "正则表达式须为 1 至 1024 字节。"
        if (op == NodeOperation.Priority) {
            val lines = priority.lineSequence().take(17).toList()
            if (lines.size > 16 || lines.any { !it.regexSize() }) return "请填写 1 至 16 行正则，每行 1 至 1024 字节。"
        }
        if ((op == NodeOperation.Prefix || op == NodeOperation.Suffix) && text.isEmpty()) return "请输入要添加的文字。"
        if (!text.plain()) return "文字不能超过 256 字节或含控制字符。"
        return null
    }

    fun write(json: JsonWriter) {
        json.beginObject().name("op").value(op.wire)
        if (op.conditional) {
            json.name("when").beginObject()
            if (pattern.isNotEmpty()) json.name("name").value(pattern)
            fun writeItems(key: String, text: String) {
                if (text.isEmpty()) return
                json.name(key).beginArray()
                for (item in text.items()) json.value(item)
                json.endArray()
            }
            writeItems("protocols", protocols)
            if (minPort.isNotEmpty()) json.name("min_port").value(minPort.toLong())
            if (maxPort.isNotEmpty()) json.name("max_port").value(maxPort.toLong())
            if (source.isNotEmpty()) json.name("source").value(source.toLong())
            tls?.let { json.name("tls").value(it) }
            udp?.let { json.name("udp").value(it) }
            ipv6?.let { json.name("ipv6").value(it) }
            writeItems("regions", regions)
            endpointValid?.let { json.name("endpoint_valid").value(it) }
            json.endObject()
        }
        when (op) {
            NodeOperation.Keep, NodeOperation.Remove -> Unit
            NodeOperation.Set -> {
                setUdp?.let { json.name("udp").value(it) }
                setTfo?.let { json.name("tfo").value(it) }
            }
            NodeOperation.Sort -> json.name("by").value(by.wire).name("descending").value(descending)
            NodeOperation.Flag -> json.name("remove").value(remove)
            NodeOperation.Deduplicate -> json.name("keep_last").value(keepLast)
            NodeOperation.Rename -> json.name("pattern").value(pattern).name("replacement").value(text)
            NodeOperation.Prefix, NodeOperation.Suffix -> json.name("text").value(text)
            NodeOperation.Priority -> {
                json.name("patterns").beginArray()
                for (rule in priority.lineSequence()) json.value(rule)
                json.endArray()
            }
        }
        json.endObject()
    }
}

private fun JSONObject.step(): NodeStep {
    val operation = getString("op")
    val op = requireNotNull(NodeOperation.entries.find { it.wire == operation })
    fun JSONObject.strings(key: String, separator: String): String {
        val values = getJSONArray(key)
        return (0 until values.length()).joinToString(separator) { values.getString(it) }
    }
    if (op.conditional) {
        val match = getJSONObject("when")
        return NodeStep(op, pattern = match.optString("name"),
            protocols = if (match.has("protocols")) match.strings("protocols", ", ") else "",
            minPort = match.optString("min_port"), maxPort = match.optString("max_port"), source = match.optString("source"),
            tls = match.opt("tls") as? Boolean, udp = match.opt("udp") as? Boolean, ipv6 = match.opt("ipv6") as? Boolean,
            regions = if (match.has("regions")) match.strings("regions", ", ") else "",
            endpointValid = match.opt("endpoint_valid") as? Boolean,
            setUdp = opt("udp") as? Boolean, setTfo = opt("tfo") as? Boolean)
    }
    return when (op) {
        NodeOperation.Sort -> {
            val key = getString("by")
            NodeStep(op, by = requireNotNull(NodeSortKey.entries.find { it.wire == key }), descending = getBoolean("descending"))
        }
        NodeOperation.Flag -> NodeStep(op, remove = getBoolean("remove"))
        NodeOperation.Deduplicate -> NodeStep(op, keepLast = getBoolean("keep_last"))
        NodeOperation.Rename -> NodeStep(op, pattern = getString("pattern"), text = getString("replacement"))
        NodeOperation.Priority -> NodeStep(op, priority = strings("patterns", "\n"))
        else -> NodeStep(op, text = getString("text"))
    }
}

internal fun JsonWriter.recipe(steps: List<NodeStep>) {
    beginObject().name("version").value(1L).name("steps").beginArray()
    for (step in steps) step.write(this)
    endArray().endObject()
}

internal fun recipeBytes(steps: List<NodeStep>): ByteArray {
    if (steps.size !in 1..MAX_NODE_STEPS) throw NodeFailure("处理链须有 1 至 32 步。")
    val bytes = ByteArrayOutputStream()
    JsonWriter(bytes.writer(Charsets.UTF_8)).use { it.recipe(steps) }
    if (bytes.size() > RECIPE_LIMIT) throw NodeFailure("处理链超过 64 KiB，请减少步骤或缩短文字。")
    return bytes.toByteArray()
}

/** Only local, explicitly named recipes in the app's no-backup directory. Never load subscription data. */
internal class NodeRecipeFiles(root: File) {
    private val directory = File(root, "node-recipes")

    private fun folder(): File {
        if (!directory.exists()) check(directory.mkdir())
        check(directory.isDirectory && directory.canonicalFile == File(checkNotNull(directory.parentFile).canonicalFile, directory.name))
        return directory
    }

    private fun valid(name: String) = name.length in 1..40 && name.all { it.isLetterOrDigit() || it == '-' || it == '_' }
    private fun file(name: String): File {
        if (!valid(name)) throw NodeFailure("名称限 1 至 40 个汉字、字母、数字、短横线或下划线。")
        return File(folder(), "$name.json")
    }

    fun names(): List<String> = checkNotNull(folder().list()).mapNotNull {
        if (it.endsWith(".json")) it.removeSuffix(".json").takeIf(::valid) else null
    }.sorted()

    fun create(name: String, steps: List<NodeStep>, validate: () -> Unit) {
        val target = file(name)
        val bytes = recipeBytes(steps)
        try {
            // Android can forbid hard links. Write only to our exclusive
            // descriptor, never reopen an existing path for writing.
            validate()
            val fd = try {
                Os.open(target.path, OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_NOFOLLOW or
                    OsConstants.O_WRONLY, OsConstants.S_IRUSR or OsConstants.S_IWUSR)
            } catch (e: ErrnoException) {
                if (e.errno != OsConstants.EEXIST) throw e
                throw NodeFailure("同名处理链已存在，请换一个名称。")
            }
            var published = false
            try {
                var offset = 0
                while (offset < bytes.size) {
                    validate()
                    val n = Os.write(fd, bytes, offset, bytes.size - offset)
                    check(n > 0)
                    offset += n
                }
                Os.fsync(fd)
                val checked = checkNotNull(target.bounded(RECIPE_LIMIT))
                try { check(bytes.contentEquals(checked)) } finally { checked.fill(0) }
                validate()
                published = true
            } finally {
                try {
                    if (!published) {
                        val reserved = Os.fstat(fd)
                        val current = Os.lstat(target.path)
                        if (current.st_dev == reserved.st_dev && current.st_ino == reserved.st_ino) Os.remove(target.path)
                    }
                } finally { Os.close(fd) }
            }
        } finally { bytes.fill(0) }
    }

    fun load(name: String): List<NodeStep> {
        val bytes = checkNotNull(file(name).bounded(RECIPE_LIMIT))
        try {
            val recipe = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
            require(recipe.getInt("version") == 1)
            val steps = recipe.getJSONArray("steps")
            require(steps.length() in 1..MAX_NODE_STEPS)
            val decoded = List(steps.length()) { i ->
                steps.getJSONObject(i).step().also { step ->
                    step.problem()?.let { throw NodeFailure("第 ${i + 1} 步 / $it") }
                }
            }
            // We only read documents we wrote. Reject unknown fields, coercions and trailing data.
            val canonical = recipeBytes(decoded)
            try { require(bytes.contentEquals(canonical)) } finally { canonical.fill(0) }
            return decoded
        } finally { bytes.fill(0) }
    }
}
