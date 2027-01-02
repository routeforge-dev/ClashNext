package zone.routeforge.clashnext.android

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.net.VpnService
import android.os.SystemClock
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.ByteArrayOutputStream
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal object NativeProfile {
    init { System.loadLibrary("cn_profile_jni") }
    external fun inspect(format: Int, profile: ByteArray): ByteArray?
    external fun validateSubscription(format: Int, profile: ByteArray, dns: Boolean, selections: ByteArray?): Boolean
    external fun nodeList(request: ByteArray, expected: ByteArray?): ByteArray?
    external fun subArtifact(request: ByteArray, expected: ByteArray?): ByteArray?
    external fun profileConversion(request: ByteArray, expected: ByteArray?): ByteArray?
    external fun runtimeProfile(format: Int, profile: ByteArray, settings: ByteArray, includeProfile: Boolean): ByteArray?
    external fun syncProfile(directory: ByteArray, request: ByteArray): ByteArray?
    external fun syncPreferences(request: ByteArray): ByteArray?
    external fun backup(restore: Boolean, input: ByteArray, password: ByteArray): ByteArray?
    external fun preferencesBackup(restore: Boolean, input: ByteArray, selection: ByteArray, password: ByteArray): ByteArray?
    external fun manageCa(directory: ByteArray, request: ByteArray): ByteArray?
    external fun moduleLibrary(directory: ByteArray, profile: ByteArray, request: ByteArray, expected: ByteArray?): ByteArray?
    external fun moduleRemote(directory: ByteArray, profile: ByteArray, request: ByteArray, expected: ByteArray?): ByteArray?
    external fun save(directory: ByteArray, profile: ByteArray, expected: ByteArray?): ByteArray?
    external fun fields(profile: ByteArray, offset: Int): ByteArray?
    external fun patch(profile: ByteArray, key: ByteArray, value: ByteArray): ByteArray?
    /** Shared teaching sample (fictional nodes, no secrets); never connects on its own. */
    external fun sample(): ByteArray?
    external fun diff(oldFormat: Int, old: ByteArray, newFormat: Int, next: ByteArray): ByteArray?
    external fun estimate(format: Int, profile: ByteArray, target: ByteArray, port: Int, udp: Boolean): ByteArray?
    external fun setNetworkContext(json: String?): Int
    external fun localOpen(format: Int, profile: ByteArray, dnsEnabled: Boolean, listenPort: Int, selections: ByteArray?): Long
    external fun localDnsQuery(handle: Long, name: ByteArray, kind: Int): ByteArray?
    external fun localRewrite(handle: Long, directory: ByteArray?, profile: ByteArray?, operation: ByteArray): ByteArray?
    external fun localSnapshot(handle: Long): ByteArray?
    external fun localSetRequestCapture(handle: Long, enabled: Boolean): Int
    external fun localMode(handle: Long, value: Int): Int
    external fun localSelect(handle: Long, group: ByteArray, member: ByteArray): Int
    external fun localClose(handle: Long)
    external fun open(service: VpnService, profile: ByteArray, mtu: Int, selections: ByteArray?): Long
    external fun close(handle: Long)
    external fun send(handle: Long, packet: ByteArray, length: Int): Int
    external fun receive(handle: Long, packet: ByteArray): Int
    external fun snapshot(handle: Long): ByteArray?
    external fun setRequestCapture(handle: Long, enabled: Boolean): Int
    external fun historyDir(handle: Long, local: Boolean, directory: ByteArray): Int
    external fun network(handle: Long, local: Boolean, request: ByteArray): ByteArray?
    external fun measurements(handle: Long, local: Boolean, request: ByteArray): ByteArray?
    external fun tunCapture(handle: Long, request: ByteArray): ByteArray?
    external fun dnsLab(fakeIp: Boolean, capture: Boolean): ByteArray?
    external fun dnsQuery(handle: Long, name: ByteArray, kind: Int): ByteArray?
    external fun mode(handle: Long, value: Int): Int
    external fun select(handle: Long, group: ByteArray, member: ByteArray): Int
    external fun observed(handle: Long, local: Boolean, id: Long): ByteArray?
    external fun clearDnsCache(handle: Long, local: Boolean): Int
    external fun trim(handle: Long)
}

internal class RuntimeCapabilities(json: JSONObject?) {
    private val takeover = json?.optJSONObject("takeover")
    val tun = takeover?.optBoolean("tun") == true
    val systemProxy = takeover?.optBoolean("system_proxy") == true
    val localPort = takeover?.optBoolean("local_port") == true
    val requests = json?.opt("requests") == true
    val healthProbes = json?.opt("health_probes") as? Boolean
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
    val dns = when (val code = optJSONObject("dns_step")?.field("status")) {
        "numeric_ip" -> "IP 地址"
        "domain_passthrough" -> "域名透传"
        "fake_ip_recovered" -> "已还原 Fake-IP 对应的域名"
        "fake_ip_cached" -> "已缓存 Fake-IP"
        "dns_resolved" -> "已解析"
        "estimated" -> "离线估算"
        else -> code ?: "—"
    }
    add("DNS / $dns")
    optJSONObject("rule_step")?.let { step ->
        val status = when (val code = step.field("status")) {
            "matched" -> "已命中"
            "bypassed_by_mode" -> "按路由模式跳过"
            "needs_address" -> "需要解析 IP"
            "no_match" -> "未命中"
            else -> code
        }
        val kind = step.opt("kind") as? String
        val index = step.countValue("rule_index")
        add(buildString {
            append("规则 / $status")
            if (index != null) append(" No.${index + 1}")
            if (kind != null) append(" $kind")
            (step.opt("target") as? String)?.let { append(" → $it") }
        })
    }
    getJSONArray("group_hops").objects().forEach { add("${it.field("group")} → ${it.field("selected")}") }
    getJSONArray("outbound_chain").objects().forEach { add("${it.field("node")} / ${protocolLabel(it.field("protocol"))}") }
    val action = when (val code = field("final_action")) {
        "direct" -> "直连"
        "proxy" -> "代理"
        "reject" -> "拒绝"
        "reject_drop" -> "丢弃"
        else -> code
    }
    add("最终动作 / $action")
}.joinToString("\n")

internal class Profile(val format: Int, val bytes: ByteArray, val counts: JSONObject,
    val sampleOnly: Boolean = false, val managedRevision: String? = null, val sourceId: String? = null,
    val managedSourceId: String? = if (managedRevision != null) sourceId else null,
    val moduleBase: ByteArray? = null, val documentName: String? = null)
internal class SelectionEdit(val before: SelectionSnapshot, val choice: Command.Select?, val session: Session?)
private class EditReview(val source: Profile, report: JSONObject, val generation: Long, val undo: Boolean) {
    val before = report.getString("old_profile_id")
    val after = report.getString("new_profile_id")
}
private class InputFailure(val feedback: String) : Exception()
internal const val LIMIT = 8 * 1024 * 1024
internal const val EDIT_LIMIT = 256 * 1024
internal const val FIELD_PAGE_SIZE = 32
private val rootKinds = mapOf("mode" to "mode", "mixed-port" to "port", "allow-lan" to "bool",
    "ipv6" to "bool", "log-level" to "level")

internal class DraftField(val path: String, val kind: String, val label: String)
internal class FieldPage(val offset: Int, val total: Int, val next: Int?, val nested: List<DraftField>)

private fun nestedField(item: JSONObject): DraftField? {
    val path = item.get("path") as String
    val kind = item.get("kind") as String
    require(path.length in 1..32)
    rootKinds[path]?.let { require(kind == it); return null }
    val parts = path.split('.')
    fun ordinal(i: Int): Int {
        val n = parts[i].toInt()
        require(n in 0 until EDIT_LIMIT && n.toString() == parts[i])
        return n + 1
    }
    val label = when {
        path == "dns.enable" && kind == "bool" -> "DNS 开关"
        path == "dns.ipv6" && kind == "bool" -> "DNS · IPv6 开关"
        path == "dns.enhanced-mode" && kind == "dns-mode" -> "DNS 解析模式"
        parts.size == 3 && parts[0] == "node" && parts[2] == kind && kind in listOf("server", "port") ->
            "节点 ${ordinal(1)} · ${if (kind == "server") "服务器地址" else "端口"}"
        parts.size == 4 && parts[0] == "group" && parts[2] == "member" && kind == "member" ->
            "策略组 ${ordinal(1)} · 成员 ${ordinal(3)}"
        parts.size == 2 && parts[0] == "rule" && kind == "rule" -> "规则 ${ordinal(1)}"
        else -> error("Invalid field")
    }
    return DraftField(path, kind, label)
}

internal fun draftFields(source: String, offset: Int): FieldPage {
    require(source.length in 1..EDIT_LIMIT && offset >= 0)
    val bytes = source.encodeToByteArray(throwOnInvalidSequence = true)
    require(bytes.size <= EDIT_LIMIT)
    val raw = checkNotNull(NativeProfile.fields(bytes, offset))
    val page = JSONObject(raw.decodeToString(throwOnInvalidSequence = true))
    val total = page.get("total") as Int
    val fields = page.getJSONArray("fields")
    require(offset <= total && fields.length() == minOf(FIELD_PAGE_SIZE, total - offset))
    val end = offset + fields.length()
    val next = if (end < total) end else null
    require(page.get("next") == (next ?: JSONObject.NULL))
    return FieldPage(offset, total, next, fields.objects().mapNotNull(::nestedField))
}

internal fun patchedDraft(source: String, key: String, value: String): String {
    require(source.length in 1..EDIT_LIMIT && key.length in 1..32 && value.length in 1..1024)
    val bytes = source.encodeToByteArray(throwOnInvalidSequence = true)
    val field = key.encodeToByteArray(throwOnInvalidSequence = true)
    val replacement = value.encodeToByteArray(throwOnInvalidSequence = true)
    require(bytes.size <= EDIT_LIMIT && field.size <= 32 && replacement.size <= 1024)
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

internal enum class RuleAction { Insert, Replace, Delete, Move }

// Both plans and page indices belong to this exact UTF-8 snapshot, not to the current subscription.
internal class RulePage private constructor(val source: String, private val bytes: ByteArray, val offset: Int,
                                            val total: Int, val next: Int?, val rows: List<String>) {
    companion object {
        private fun plan(bytes: ByteArray, field: String, value: String): JSONObject {
            val argument = value.encodeToByteArray(throwOnInvalidSequence = true)
            require(argument.size in 1..1024)
            val raw = checkNotNull(NativeProfile.patch(bytes, field.encodeToByteArray(), argument))
            return JSONObject(raw.decodeToString(throwOnInvalidSequence = true))
        }

        fun read(source: String, offset: Int = 0): RulePage {
            require(offset >= 0 && offset % FIELD_PAGE_SIZE == 0)
            val bytes = source.encodeToByteArray(throwOnInvalidSequence = true)
            require(bytes.size in 1..EDIT_LIMIT)
            val page = plan(bytes, "rule.list", offset.toString())
            val total = page.get("total") as Int
            require(total in offset..bytes.size && (offset == 0 || offset < total))
            val rows = page.getJSONArray("rules")
            val count = minOf(total - offset, FIELD_PAGE_SIZE)
            val next = (offset + count).takeIf { it < total }
            require(rows.length() == count && page.get("next") == (next ?: JSONObject.NULL))
            var previous = 0
            val labels = List(count) { index ->
                val span = rows.getJSONObject(index)
                val start = span.get("start") as Int
                val end = span.get("end") as Int
                require(start >= previous && start < end && end <= bytes.size)
                previous = end
                bytes.decodeToString(start, end, throwOnInvalidSequence = true)
            }
            return RulePage(source, bytes, offset, total, next, labels)
        }
    }

    fun edit(action: RuleAction, index: Int, input: String): String {
        require(index in offset until offset + rows.size || (action == RuleAction.Insert && index == total && next == null))
        val patch = when (action) {
            RuleAction.Replace -> return patchedDraft(source, "rule.$index", input)
            RuleAction.Insert -> plan(bytes, "rule.insert.$index", input)
            RuleAction.Delete -> plan(bytes, "rule.delete.$index", "delete")
            RuleAction.Move -> plan(bytes, "rule.move.$index", input)
        }
        return applyRulePlan(bytes, patch).also { require(it != source) }
    }
}

internal fun applyRulePlan(bytes: ByteArray, patch: JSONObject): String {
    fun boundary(index: Int) = index in 0..bytes.size && (index == bytes.size || bytes[index].toInt() and 0xc0 != 0x80)
    val start = patch.get("start") as Int
    val end = patch.get("end") as Int
    require(start <= end && boundary(start) && boundary(end))
    val parts = patch.getJSONArray("parts")
    val result = ByteArrayOutputStream(bytes.size)
    result.write(bytes, 0, start)
    val limit = EDIT_LIMIT - (bytes.size - end)
    for (i in 0 until parts.length()) {
        when (val part = parts.get(i)) {
            is String -> {
                val text = part.encodeToByteArray(throwOnInvalidSequence = true)
                require(text.size <= limit - result.size())
                result.write(text)
            }
            is JSONObject -> {
                val from = part.get("start") as Int
                val to = part.get("end") as Int
                require(from <= to && boundary(from) && boundary(to) && to - from <= limit - result.size())
                result.write(bytes, from, to - from)
            }
            else -> error("Invalid rule edit")
        }
    }
    result.write(bytes, end, bytes.size - end)
    require(result.size() in 1..EDIT_LIMIT)
    return result.toString("UTF-8")
}

internal fun editedProfile(old: Profile, source: String): Pair<Profile, JSONObject> {
    require(source.isNotBlank() && source.length <= EDIT_LIMIT)
    val bytes = source.encodeToByteArray(throwOnInvalidSequence = true)
    require(bytes.size <= EDIT_LIMIT && !bytes.contentEquals(old.bytes))
    val counts = NativeProfile.inspect(old.format, bytes).contract(1, "offline_profile").getJSONObject("counts")
    val diff = NativeProfile.diff(old.format, old.bytes, old.format, bytes).contract(2, "offline_profile")
    return Profile(old.format, bytes, counts, old.sampleOnly, old.managedRevision, old.sourceId, old.managedSourceId,
        documentName = old.documentName) to diff
}

internal val httpsHost = Regex("(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}")

internal class ModuleRow(row: JSONObject, val index: Int) {
    val enabled = row.get("enabled") as Boolean
    val digest = (row.get("digest") as String).also { require(it.matches(Regex("[0-9a-f]{64}"))) }
    val remoteHost = if (row.isNull("remote_host")) null else (row.get("remote_host") as String).also {
        require(it.length <= 253 && it.matches(httpsHost))
    }
    val summary: String
    init {
        require(row.get("index") == index)
        val deferred = row.getJSONObject("deferred")
        val skipped = deferred.keys().asSequence().sumOf { deferred.getInt(it) }
        val origin = if (remoteHost == null) "" else "来源 / $remoteHost\nSHA-256 / $digest\n"
        summary = origin + "规则 ${row.getInt("rules")} / 主机 ${row.getInt("hosts")} / 参数 ${row.getInt("arguments")}\n" +
            "重复规则 ${row.getInt("duplicate_rule_selectors")} / 主机覆盖 ${row.getInt("host_overrides")}\n" +
            "未生效段 ${deferred.length()}（$skipped 项） / 未授权 MITM 域名 ${row.getInt("mitm_hostnames")}"
    }
}

internal class ModuleList(report: JSONObject) {
    val revision = (report.get("revision") as String).also { require(it.matches(Regex("[0-9a-f]{64}"))) }
    val rollback = report.get("can_rollback") as Boolean
    val entries = report.getJSONArray("entries").objects().mapIndexed { index, row -> ModuleRow(row, index) }
}

internal class ModuleReview(val library: ModuleLibrary, val request: ByteArray, val title: String,
                            val render: Boolean, val result: ModuleList, val remoteIndex: Int? = null)

internal fun moduleImport(index: Int?, source: String, parameters: String, remote: Boolean = false): JSONObject {
    if (remote && (source.length !in 1..8192 || source.encodeToByteArray(throwOnInvalidSequence = true).size > 8192)) {
        throw InputFailure("HTTPS 地址长度应为 1 至 8192 字节。")
    }
    val args = JSONArray()
    for (line in parameters.lineSequence()) {
        if (line.isBlank()) continue
        val split = line.indexOf('=')
        require(split > 0)
        args.put(JSONArray().put(line.substring(0, split).trim()).put(line.substring(split + 1)))
    }
    val op = if (index == null) "add" else "update"
    return JSONObject().put("op", if (remote) "remote_$op" else op).put("index", index)
        .put(if (remote) "url" else "source", source).put("arguments", args)
}

private fun JSONObject.number(key: String) = (get(key) as Int).also { require(it >= 0) }

internal data class RewriteRules(val mapped: Int, val url: Int, val header: Int, val body: Int) {
    constructor(counts: JSONObject) : this(counts.number("map_local"), counts.number("url"),
        counts.number("header"), counts.number("body"))
    val available get() = mapped > 0 || url > 0 || header > 0 || body > 0
    val summary get() = "本地映射 $mapped / 网址 $url\n头部 $header / 正文 $body"
}

internal class RewriteApproval(val before: RewriteState, val location: ByteArray, val revision: String,
                               val modules: Int, val rules: RewriteRules)

private fun JSONObject.counter(key: String): Long = when (val value = get(key)) {
    is Int -> value.toLong()
    is Long -> value
    else -> error("Invalid counter")
}.also { require(it >= 0) }

internal class RewriteState(val session: Session, report: JSONObject) {
    val generation = report.counter("generation")
    val enabled = report.get("enabled") as Boolean
    val rules = RewriteRules(report.getJSONObject("counts"))
    val mappedHits: Long
    val hits: String
    init {
        val counters = report.getJSONObject("hits")
        mappedHits = counters.counter("map_local")
        hits = "本地映射 $mappedHits / 网址 ${counters.counter("url")}\n" +
            "请求头 ${counters.counter("request_headers")} / 响应头 ${counters.counter("response_headers")} / 响应正文 ${counters.counter("response_body")}"
    }
}

private fun rewriteSummary(report: JSONObject, test: Boolean): String = buildString {
    require(report.get("origin") == "offline_profile" && report.has("match") == test)
    append("已启用模块 ${report.number("modules")}\n")
    append(RewriteRules(report.getJSONObject("counts")).summary)
    if (!test) return@buildString
    val match = report.getJSONObject("match")
    val action = match.get("action")
    val label = when (action) {
        "map_local" -> "本地映射"
        "redirect" -> "重定向"
        "synthetic" -> "合成响应"
        "retarget" -> "改写网址"
        "ignored_retarget" -> "忽略网址改写"
        "forward" -> "原址转发"
        else -> error("未知重写动作")
    }
    append("\n动作：$label")
    if (action != "forward") append(" / 索引 ${match.number("index")}")
    when (action) {
        "map_local", "redirect", "synthetic" -> append("\n状态码 ${match.number("status")}")
        else -> {
            val eligible = match.getJSONObject("eligible")
            append("\n可匹配：请求头 ${eligible.getJSONArray("request_headers").length()}")
            append(" / 响应头 ${eligible.getJSONArray("response_headers").length()}")
            append(" / 响应正文 ${eligible.getJSONArray("response_bodies").length()}")
        }
    }
}

internal class ModuleLibrary(root: File, val profile: Profile) {
    private val location: ByteArray
    private val base = profile.moduleBase ?: profile.bytes
    private val listing = """{"op":"list"}""".encodeToByteArray()

    init {
        val id = checkNotNull(profile.sourceId)
        require(profile.format == 0 && !profile.sampleOnly && id.matches(Regex("[0-9a-f]{64}")))
        val dir = File(root.canonicalFile, "modules-$id")
        if (!dir.exists()) check(dir.mkdir())
        require(dir.canonicalFile == dir && dir.isDirectory)
        location = dir.path.encodeToByteArray(throwOnInvalidSequence = true)
    }

    private fun call(request: ByteArray, revision: String?, status: String, remote: Boolean = false): JSONObject {
        val expected = revision?.encodeToByteArray()
        val bytes = checkNotNull(if (remote) NativeProfile.moduleRemote(location, base, request, expected)
            else NativeProfile.moduleLibrary(location, base, request, expected))
        val report = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
        when (report.optString("status")) {
            "conflict" -> throw SettingsConflict()
            "busy" -> throw InputFailure("模块库正在写入，请稍后重新读取。")
            "io" -> throw InputFailure("无法读写本机模块库，请检查存储空间。")
            status -> check(report.get("applied") == false && report.has("profile") == (status == "rendered"))
            else -> throw InputFailure(if (remote) "下载或校验失败，请核对 HTTPS 地址、网络和参数后重新预览。"
                else "模块、参数或操作无效，请核对内容并重新读取。")
        }
        if (revision != null) check(report.get("revision") == revision)
        return report
    }

    fun list() = ModuleList(call(listing, null, "ok"))

    fun reviewRewrite(before: RewriteState): RewriteApproval {
        require(before.session.profile === profile)
        val saved = list()
        val operation = JSONObject().put("op", "rewrite_inspect").put("revision", saved.revision)
        val report = call(operation.toString().encodeToByteArray(), null, "ok")
        require(report.get("origin") == "offline_profile" && !report.has("match"))
        return RewriteApproval(before, location, saved.revision, report.number("modules"),
            RewriteRules(report.getJSONObject("counts")))
    }

    fun rewrite(before: ModuleList, url: String?): String {
        val operation = JSONObject().put("op", if (url == null) "rewrite_inspect" else "rewrite_test")
        if (url != null) {
            require(url.length in 1..8192 && url.encodeToByteArray(throwOnInvalidSequence = true).size <= 8192)
            operation.put("url", url)
        }
        val report = call(operation.toString().encodeToByteArray(), null, "ok")
        // Read-only replies carry no revision; reject results from a changed library.
        if (list().revision != before.revision) throw SettingsConflict()
        return rewriteSummary(report, url != null)
    }

    fun preview(before: ModuleList, operation: JSONObject, title: String, remote: Boolean = false): ModuleReview {
        val op = operation.getString("op")
        val target = if (!remote) null else when (op) {
            "remote_add" -> before.entries.size
            "remote_update" -> operation.getInt("index").also { require(it in before.entries.indices) }
            else -> error("Invalid remote operation")
        }
        val request = operation.toString().encodeToByteArray(throwOnInvalidSequence = true)
        require(request.size in 1..2 * 1024 * 1024)
        if (list().revision != before.revision) throw SettingsConflict()
        val result = ModuleList(call(request, null, "preview", remote))
        if (list().revision != before.revision) throw SettingsConflict()
        if (target != null) {
            val row = result.entries[target]
            require(row.remoteHost != null && row.remoteHost == Uri.parse(operation.getString("url")).host)
            require(row.enabled == (before.entries.getOrNull(target)?.enabled ?: false))
        }
        return ModuleReview(this, request, title, op == "render", result, target)
    }

    fun confirm(review: ModuleReview): ByteArray? {
        require(review.library === this)
        val report = call(review.request, review.result.revision, if (review.render) "rendered" else "saved",
            remote = review.remoteIndex != null)
        if (!review.render) return null
        return (report.get("profile") as String).encodeToByteArray(throwOnInvalidSequence = true)
            .also { require(it.size in 1..LIMIT) }
    }
}

internal class ProfileInspector internal constructor(application: Application, private val managedDir: File,
    storage: File = application.noBackupFilesDir, private val syncStore: ProfileSync = ProfileSync(storage),
    download: suspend (String) -> ByteArray = ::downloadSubscription,
) : AndroidViewModel(application) {
    constructor(application: Application) : this(application, File(application.noBackupFilesDir, "managed"))
    private var reviewingManagedFile = false
    private val preferences = RuntimePreferences(storage)
    val subscriptions = Subscriptions(viewModelScope, SubscriptionFiles(storage), preferences, download)
    var takeoverFeedback by mutableStateOf("")
        private set
    var localOnly by mutableStateOf(try { preferences.localOnly() } catch (_: Exception) {
        takeoverFeedback = "无法读取接管方式，请重新选择。"
        true // Never fall back to system takeover on a damaged preference.
    })
        private set
    val canChooseTakeover: Boolean get() = !busy && syncSession == null && !consentPending && draft == null && comparison == null &&
        selectionPreview == null && subscriptions.review == null
    private val subscriptionOffline get() = !consentPending && draft == null && comparison == null && modePreview == null &&
        selectionPreview == null && modules == null && takeoverFeedback.isEmpty() && Tunnel.session == null &&
        Tunnel.state.value.phase == Phase.Offline
    val canReviewSubscription get() = !busy && syncSession == null && subscriptionOffline && subscriptions.editable

    fun previewSubscription(source: SubscriptionSource, revision: String) {
        if (!canReviewSubscription) return
        work { subscriptions.preview(source, revision, profile, localOnly) }
    }

    fun confirmSubscription(edit: SubscriptionReview, clear: Boolean) {
        fun current() = subscriptionOffline && profile === edit.baseline && localOnly == edit.local
        if (subscriptions.review !== edit || !current()) return
        work {
            val approved = subscriptions.confirm(edit, clear, ::current)
            if (clear && selectionSource?.sourceId == edit.source.id) refreshSelections()
            if (approved == null || !current()) return@work
            candidate = approved
            finishReview(true)
            feedback = subscriptions.message
        }
    }
    var settingsFeedback by mutableStateOf("")
        private set
    private var saved by mutableStateOf(readSettings())
    val runtimeSettings get() = saved?.value
    val settingsPending get() = Tunnel.session?.startupNetwork?.let { it != runtimeSettings?.networkOnly() } == true
    var modePreview by mutableStateOf<SettingsEdit?>(null)
        private set

    var selectionPreview by mutableStateOf<SelectionEdit?>(null)
        private set
    var selectionFeedback by mutableStateOf("")
        private set
    var selections by mutableStateOf<SelectionSnapshot?>(null)
        private set
    val selectionSource get() = (Tunnel.session?.profile ?: profile)?.takeIf { it.sourceId != null && !it.sampleOnly }

    suspend fun refreshSelections() {
        if (selectionPreview != null) return
        val source = selectionSource
        val previous = selections
        selectionFeedback = ""
        if (source == null) { selections = null; return }
        val latest = try { withContext(Dispatchers.IO) { preferences.selections(source) } }
        catch (e: CancellationException) { throw e }
        catch (_: Exception) { null }
        if (source !== selectionSource || selections !== previous || selectionPreview != null) return
        selections = latest
        if (latest == null) selectionFeedback = "无法读取本订阅的策略组选择。"
    }

    fun previewSelection(before: SelectionSnapshot, choice: Command.Select?) {
        if (!canChooseTakeover || modePreview != null || before !== selections || before.profile !== selectionSource) return
        val session = Tunnel.session
        val state = Tunnel.state.value
        if (choice != null) {
            if (session == null || state.phase != Phase.Live || state.snapshot?.currentMember(choice.group) != choice.member ||
                before.members == null || before.members[choice.group] == choice.member) return
        } else if (session != null || state.phase != Phase.Offline || before.members?.isEmpty() == true) return
        selectionPreview = SelectionEdit(before, choice, session)
    }

    fun dismissSelection() { selectionPreview = null }

    fun confirmSelection(edit: SelectionEdit) {
        if (edit !== selectionPreview || busy) return
        selectionPreview = null
        work {
            val source = edit.before.profile
            try {
                if (source !== selectionSource || edit.before !== selections || draft != null || comparison != null)
                    throw SettingsConflict()
                selections = withContext(Dispatchers.IO) {
                    preferences.commitSelection(source, edit.before, edit.choice) {
                        checkManagedVersion(source)
                        val state = Tunnel.state.value
                        if (Tunnel.session !== edit.session || edit.session?.stopping == true) throw SettingsConflict()
                        if (edit.session == null && state.phase == Phase.Offline) null
                        else if (edit.session != null && state.phase == Phase.Live) state.snapshot ?: throw SettingsConflict()
                        else throw SettingsConflict()
                    }
                }
                if (edit.choice == null) Tunnel.dismissFailure(SELECTION_WARNING)
                selectionFeedback = if (edit.choice == null) "已清除本订阅的选择。下次连接跟随订阅。"
                    else "已保存到本机，下次连接此订阅时恢复。"
            } catch (e: CancellationException) { throw e }
            catch (_: SettingsConflict) {
                refreshSelections()
                selectionFeedback = "版本冲突，未保存。请重新核对订阅和当前成员。"
            } catch (_: SettingsReadbackFailure) {
                selections = null
                selectionFeedback = "写入后回读不一致，请重新读取策略组选择。"
            } catch (_: Exception) { selectionFeedback = "无法保存策略组选择，请检查配置和本机存储。" }
        }
    }

    private fun readSettings(): SettingsSnapshot? = try {
        preferences.snapshot()
    } catch (_: Exception) {
        settingsFeedback = "无法读取本机运行设置。"
        null
    } catch (_: LinkageError) {
        settingsFeedback = "运行库不可用。"
        null
    }

    // Read the mode inherited from the current file off the UI thread. This is not a live readback.
    suspend fun offlineMode(): String? {
        val snapshot = saved ?: return null
        val source = profile ?: return snapshot.value.routingMode
        return try {
            withContext(Dispatchers.IO) { preferences.effectiveMode(source, snapshot) }
        } catch (e: CancellationException) { throw e }
        catch (_: LossyConversion) { null }
        catch (_: IllegalStateException) { null }
        catch (_: org.json.JSONException) { null }
        catch (_: LinkageError) { null }
    }

    // Never rebase a pending confirmation on another writer's settings.
    suspend fun refreshSettings() {
        if (busy || consentPending || modePreview != null) return
        val before = saved ?: return
        val session = Tunnel.session
        try {
            val latest = withContext(Dispatchers.IO) { preferences.snapshot(before) }
            if (latest === before) return
            val expected = session?.let { withContext(Dispatchers.IO) { preferences.effectiveMode(it.profile, latest) } }
            if (saved !== before || busy || modePreview != null || session !== Tunnel.session) return
            saved = latest
            if (session != null && expected != null) session.savedMode = expected
            settingsFeedback = "已重新读取本机设置。"
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) {
            if (saved === before && !busy && modePreview == null) {
                saved = null
                settingsFeedback = "无法读取本机运行设置。"
            }
        } catch (_: LinkageError) {
            settingsFeedback = "运行库不可用。"
        }
    }

    fun reloadSettings() = work {
        settingsFeedback = ""
        saved = withContext(Dispatchers.IO) { readSettings() }
        refreshSessionMode()
    }

    private suspend fun refreshSessionMode() {
        val session = Tunnel.session ?: return
        val latest = saved ?: return
        session.savedMode = withContext(Dispatchers.IO) { preferences.effectiveMode(session.profile, latest) }
    }

    private fun settingsWork(block: suspend (Profile?, SettingsSnapshot) -> Unit) {
        if (!canChooseTakeover || Tunnel.state.value.phase !in listOf(Phase.Offline, Phase.Live)) return
        val before = saved ?: return
        work {
            settingsFeedback = "正在校验…"
            try {
                block(Tunnel.session?.profile ?: profile, before)
            } catch (e: CancellationException) { throw e }
            catch (_: SettingsConflict) {
                settingsFeedback = "版本冲突，未保存。请核对最新配置和本机设置。"
                saved = withContext(Dispatchers.IO) { readSettings() }
                refreshSessionMode()
            } catch (_: SettingsReadbackFailure) {
                settingsFeedback = "无法确认写入结果，请重新读取本机设置。"
                saved = null
            } catch (failure: Exception) { settingsFeedback = settingsFailureNote(failure) }
            catch (_: LinkageError) { settingsFeedback = "运行库不可用，原设置未更改。" }
        }
    }

    private fun checkManagedVersion(source: Profile) {
        val revision = source.managedRevision ?: return
        val current = NativeProfile.inspect(0, readManaged()).contract(1, "offline_profile")
        if (current.getString("profile_id") != revision ||
            preferences.managedSource(privateDirectory(false), revision) != source.managedSourceId) throw SettingsConflict()
    }

    private fun commitSettings(source: Profile?, edit: SettingsEdit) = preferences.commit(source, edit) {
        if (source != null) checkManagedVersion(source)
    }

    suspend fun inheritedLanNote(): String? {
        val source = Tunnel.session?.profile ?: profile ?: return null
        val before = saved ?: return null
        return try {
            if (withContext(Dispatchers.IO) { preferences.requiresLan(source, before) }) LAN_WARNING else null
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { "无法校验订阅的局域网访问设置。" }
        catch (_: LinkageError) { "运行库不可用。" }
    }

    fun previewOverride(settings: RuntimeSettings, field: RuntimeField, value: String?,
                        review: (SettingsEdit) -> Unit) = settingsWork { source, before ->
        if (settings !== before.value) throw SettingsConflict()
        val edit = withContext(Dispatchers.IO) {
            preferences.preview(source, before, field) { it.edit(field, value) }
        }
        settingsFeedback = ""
        review(edit)
    }

    fun saveOverride(edit: SettingsEdit) = settingsWork { source, before ->
        if (before !== edit.before) throw SettingsConflict()
        saved = withContext(Dispatchers.IO) { commitSettings(source, edit) }
        if (!edit.lanBlocked) Tunnel.dismissFailure(LAN_WARNING)
        dismissVpnWarning()
        settingsFeedback = if (Tunnel.session == null) "已保存到本机。" else "已保存到本机，当前连接未改变。"
    }

    fun saveSettings(change: (RuntimeSettings) -> RuntimeSettings) = settingsWork { source, before ->
        saved = withContext(Dispatchers.IO) { commitSettings(source, preferences.preview(source, before, change = change)) }
        settingsFeedback = "已保存到本机。"
    }

    fun previewMode(mode: String?) = settingsWork { source, before ->
        modePreview = withContext(Dispatchers.IO) {
            preferences.preview(source, before) { it.copy(routingMode = mode) }
        }
        settingsFeedback = ""
    }

    fun dismissMode() { modePreview = null }

    fun saveMode(edit: SettingsEdit, applyNow: Boolean) {
        if (edit !== modePreview) return
        modePreview = null
        val session = Tunnel.session
        settingsWork { source, before ->
            if (before !== edit.before) throw SettingsConflict()
            saved = withContext(Dispatchers.IO) { commitSettings(source, edit) }
            settingsFeedback = "路由模式已保存到本机。"
            if (session != null && session === Tunnel.session && !session.stopping) {
                val mode = checkNotNull(edit.effectiveMode)
                session.savedMode = mode
                if (applyNow && !session.commands.offer(Command.Mode(routingModes.indexOf(mode)))) {
                    settingsFeedback = "已保存，切换队列已满。请重试或重连。"
                }
            }
        }
    }

    fun chooseTakeover(local: Boolean) {
        if (!canChooseTakeover || (local == localOnly && takeoverFeedback.isEmpty())) return
        val session = Tunnel.session
        work {
            try {
                withContext(Dispatchers.IO) { preferences.saveTakeover(local) }
                session?.let(Tunnel::stop)
                localOnly = local
                takeoverFeedback = ""
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { takeoverFeedback = "无法确认接管方式已保存，请重新选择。" }
        }
    }

    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    fun startLocal() {
        if (!localOnly) return
        val selected = connectableProfile ?: return
        val session = Tunnel.begin(selected, local = true) ?: return
        val context = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO, start = kotlinx.coroutines.CoroutineStart.ATOMIC) {
            var note = ""
            val monitor = UnderlayMonitor(context)
            try {
                if (session.stopping) return@launch
                val runtime = preferences.compose(selected)
                if (session.stopping) return@launch
                val handle = session.adoptHandle(NativeProfile.localOpen(runtime.format, runtime.bytes,
                    runtime.dnsEnabled, runtime.localPort, runtime.selections.data), runtime)
                session.bindHistory(context.noBackupFilesDir)
                var pending: Command? = null
                var trace: String? = null
                while (!session.stopping) {
                    monitor.refresh(SystemClock.elapsedRealtime())
                    val readStartedAt = SystemClock.elapsedRealtime()
                    val snapshot = NativeProfile.localSnapshot(handle).contract(2, "live_runtime")
                    val takeover = snapshot.getJSONObject("takeover")
                    check(takeover.get("tun_active") == false && takeover.get("proxy_listening") == true)
                    if (session.startupNetwork == null) session.verifyStartup(runtime, snapshot)
                    Tunnel.publish(session, snapshot, trace, note, pending, readStartedAt)
                    val cmd = session.commands.poll(500, java.util.concurrent.TimeUnit.MILLISECONDS)
                    pending = cmd
                    note = when (cmd) {
                        is Command.Capture -> session.applyCapture(cmd)
                        is Command.Network -> session.applyNetwork(cmd)
                        is Command.Mode -> modeNote(NativeProfile.localMode(handle, cmd.index))
                        is Command.Select -> if (NativeProfile.localSelect(handle, cmd.group.encodeToByteArray(),
                            cmd.member.encodeToByteArray()) == 0) "" else "策略组切换失败"
                        is Command.Trace -> {
                            trace = session.observed(cmd.id)
                            ""
                        }
                        else -> ""
                    }
                }
            } catch (failure: Exception) { note = session.failureNote(failure) }
            catch (_: LinkageError) { note = "本地运行库不可用。" }
            finally {
                if (Tunnel.state.value.phase == Phase.Live) Tunnel.stop(session)
                try { session.closeHandle() }
                finally { try { monitor.stop() } finally { Tunnel.finish(session, note) } }
            }
        }
    }

    fun stopLocal() {
        Tunnel.session?.takeIf { it.local }?.let(Tunnel::stop)
    }

    override fun onCleared() { syncSession = null; subscriptions.pause(); stopLocal(); super.onCleared() }
    private var selectedProfile by mutableStateOf<Profile?>(null)
    var profile: Profile?
        get() = selectedProfile
        private set(value) {
            syncSession = null
            syncRecovery = null
            preferenceRecovery = null
            editRecovery = null
            selectedProfile = value
            closeModules()
            selections = null
            selectionFeedback = ""
            selectionPreview = null
            Tunnel.dismissFailure(SELECTION_WARNING)
            Tunnel.dismissFailure(LAN_WARNING)
            dismissVpnWarning()
        }
    var comparison by mutableStateOf<JSONObject?>(null)
        private set
    private var candidate: Profile? = null
    private var editReview: EditReview? = null
    private var editRecovery by mutableStateOf<EditReview?>(null)
    val canUndoEdit get() = editRecovery != null && canOpenPreferences
    val reviewingEditUndo get() = editReview?.undo == true
    val comparisonSource: String get() = when {
        reviewingEditUndo -> "编辑前原文"
        editReview != null -> "编辑草稿"
        reviewingManagedFile -> "托管副本"
        renderedReview != null -> "模块生成的配置"
        candidate?.sampleOnly == true -> "示例配置"
        else -> "导入文件 / ${profileFormats[checkNotNull(candidate).format]}"
    }
    var estimate by mutableStateOf<String?>(null)
        private set
    var feedback by mutableStateOf("选择 Clash YAML、Surge conf 或 sing-box JSON 文件，最大 8 MiB。")
    var busy by mutableStateOf(false)
        private set

    private fun work(sync: SyncSession? = null, block: suspend () -> Unit) {
        if (busy || syncSession !== sync) return
        requestedProfile = null
        busy = true
        viewModelScope.launch {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: InputFailure) { feedback = e.feedback }
            catch (_: LinkageError) { feedback = "无法加载代理内核。" }
            catch (_: Exception) { feedback = "无法读取或处理输入内容，请检查后重试。" }
            finally { busy = false }
        }
    }

    fun inspect(uri: Uri) = work {
        if (draft != null || comparison != null || Tunnel.session != null) return@work
        val old = profile
        val (next, diff) = withContext(Dispatchers.IO) {
            val resolver = getApplication<Application>().contentResolver
            if (uri.scheme != ContentResolver.SCHEME_CONTENT) throw InputFailure("请通过系统文件选择器选择配置文件。")
            val bytes = resolver.openInputStream(uri)?.use { input ->
                val output = ByteArrayOutputStream()
                val chunk = ByteArray(65536)
                while (true) {
                    val n = input.read(chunk)
                    if (n == -1) break
                    if (n == 0) throw InputFailure("无法读取配置文件。")
                    if (output.size() + n > LIMIT) throw InputFailure("配置文件超过 8 MiB，无法导入。")
                    output.write(chunk, 0, n)
                }
                output.toByteArray()
            } ?: throw InputFailure("无法打开配置文件。")
            if (bytes.isEmpty()) throw InputFailure("配置文件为空，无法导入。")
            // Keep only the picker basename in memory. Never show the document URI or a query string.
            val fileName = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0) else null
            }
            val displayName = fileName?.substringBefore('?')?.substringBefore('#')?.substringAfterLast('/')?.substringAfterLast('\\')
                ?.trim()?.takeIf { it.isNotEmpty() && it.none(Char::isISOControl) }
            val format = when (fileName?.substringAfterLast('.')?.lowercase()) {
                "json" -> 2
                "conf" -> 1
                else -> 0
            }
            val counts = NativeProfile.inspect(format, bytes).contract(1, "offline_profile").getJSONObject("counts")
            val document = if (android.provider.DocumentsContract.isDocumentUri(getApplication<Application>(), uri)) {
                android.provider.DocumentsContract.buildDocumentUri(checkNotNull(uri.authority),
                    android.provider.DocumentsContract.getDocumentId(uri))
            } else uri
            Profile(format, bytes, counts, sourceId = sourceDigest("document", document.toString()), documentName = displayName) to old?.let {
                NativeProfile.diff(it.format, it.bytes, format, bytes).contract(2, "offline_profile")
            }
        }
        comparison = diff
        if (diff == null) profile = next else candidate = next
        feedback = if (diff == null) "配置已解析，未启动连接。" else "请先核对差异，再决定是否替换当前配置。"
    }

    /** Loads the teaching sample through the same diff-and-confirm path as a file import. */
    fun openSample() = work {
        if (draft != null || comparison != null || Tunnel.session != null) return@work
        val old = profile
        val (next, diff) = withContext(Dispatchers.Default) {
            val bytes = NativeProfile.sample() ?: throw InputFailure("无法打开示例配置。")
            val counts = NativeProfile.inspect(0, bytes).contract(1, "offline_profile").getJSONObject("counts")
            Profile(0, bytes, counts, sampleOnly = true) to old?.let {
                NativeProfile.diff(it.format, it.bytes, 0, bytes).contract(2, "offline_profile")
            }
        }
        comparison = diff
        if (diff == null) profile = next else candidate = next
        feedback = if (diff == null) "已打开示例配置：节点是虚构的，不会连接。"
            else "示例配置不会自动替换当前配置；确认差异后再应用。"
    }

    // Android may alias the application root. Resolve that trusted parent only,
    // then reject links in the managed directory and profile themselves.
    private fun privateDirectory(create: Boolean): File {
        val parent = requireNotNull(managedDir.parentFile).canonicalFile
        val dir = File(parent, managedDir.name)
        if (create && !dir.exists() && !dir.mkdir()) throw InputFailure("无法创建托管目录。")
        if (!dir.isDirectory || dir.canonicalFile != dir) throw InputFailure("无法打开应用私有目录。")
        return dir
    }

    private fun readManaged(): ByteArray {
        val file = File(privateDirectory(false), "profile.yaml")
        if (!file.isFile || file.canonicalFile != file.absoluteFile)
            throw InputFailure("没有可用的托管副本。")
        return file.inputStream().use { input ->
            val size = input.channel.size()
            if (size !in 1L..LIMIT.toLong()) throw InputFailure("托管副本大小无效。")
            val data = ByteArray(size.toInt())
            java.io.DataInputStream(input).readFully(data)
            if (input.read() != -1) throw InputFailure("托管副本已变化，请重试。")
            data
        }
    }

    private fun loadManaged(old: Profile?): Pair<Profile, JSONObject?> {
        val bytes = readManaged()
        val info = NativeProfile.inspect(0, bytes).contract(1, "offline_profile")
        val revision = info.getString("profile_id")
        return Profile(0, bytes, info.getJSONObject("counts"), managedRevision = revision,
            sourceId = preferences.managedSource(privateDirectory(false), revision)) to old?.let {
            NativeProfile.diff(it.format, it.bytes, 0, bytes).contract(2, "offline_profile")
        }
    }

    fun openManaged() = work {
        val old = profile
        if (draft != null || comparison != null || Tunnel.session != null) return@work
        val (next, diff) = withContext(Dispatchers.IO) { loadManaged(old) }
        if (profile !== old || Tunnel.session != null || draft != null || comparison != null) return@work
        reviewingManagedFile = diff != null
        if (diff == null) { profile = next; estimate = null } else { candidate = next; comparison = diff }
        feedback = if (diff == null) "已打开托管副本。" else "请确认托管副本的差异。"
    }

    private var activeSync by mutableStateOf<SyncSession?>(null)
    var syncSession: SyncSession?
        get() = activeSync
        private set(value) {
            activeSync?.let { old ->
                old.preferenceFields?.clear()
                (old.document as? PreferenceDocument)?.let {
                    it.preview = null
                    it.review = null
                }
            }
            activeSync = value
        }
    private var syncRecovery by mutableStateOf<SyncRecovery?>(null)
    val canRecoverSync get() = syncRecovery != null
    val supportsProfileSync get() = profile?.let { it.format == 0 && !it.sampleOnly && it.moduleBase == null } != false
    val canOpenPreferences get() = !busy && syncSession == null && subscriptionOffline && subscriptions.review == null
    val canOpenSync get() = canOpenPreferences && supportsProfileSync

    fun openSync(undo: Boolean = false) {
        if (!canOpenSync) return
        val recovery = if (undo) syncRecovery ?: return else null
        val session = SyncSession(profile, localOnly, Tunnel.generation, recovery)
        syncSession = session
        if (recovery == null) return
        syncWork(session) {
            val current = checkNotNull(session.original)
            val review = withContext(Dispatchers.IO) {
                val previous = recovery.previous
                val candidate = Profile(0, previous.bytes, previous.counts, managedRevision = current.managedRevision,
                    sourceId = previous.sourceId, managedSourceId = current.managedSourceId)
                syncReview(session, candidate, syncRevision(previous.bytes), syncRevision(current.bytes),
                    "本机 / 上次替换前的配置", recovery.baseline, compare = false)
            }
            checkSyncSession(session)
            session.review = review
        }
    }

    fun preferenceTicket(): BackupTicket? = if (canOpenPreferences) BackupTicket(profile, localOnly, Tunnel.generation) else null
    fun backupTicket(): BackupTicket? = if (supportsProfileSync) preferenceTicket() else null

    fun openBackup(ticket: BackupTicket, target: BackupTarget) {
        if (!ticket.matches(this) || target is PreferenceDocument || (target == BackupTarget.Export && ticket.original == null)) return
        syncSession = SyncSession(ticket.original, ticket.local, ticket.generation, document = target)
    }

    fun prepareBackup(session: SyncSession, password: String, choose: (BackupExport) -> Unit) {
        if (session.document != BackupTarget.Export) return
        syncWork(session) {
            val source = checkNotNull(session.original)
            val vault = withContext(Dispatchers.IO) {
                val revision = syncRevision(source.bytes)
                checkSyncSource(session, revision)
                val ciphertext = BackupDocuments.transform(source.bytes, password, restore = false)
                    ?: throw InputFailure("无法备份，请检查口令及原文中的凭据、节点网卡绑定或路由标记。")
                checkSyncSource(session, revision)
                BackupExport(BackupTicket(source, session.local, session.generation), revision, ciphertext)
            }
            checkSyncSession(session)
            syncSession = null
            feedback = "请选择新文档的保存位置。"
            choose(vault)
        }
    }

    private fun checkExportSource(ticket: BackupTicket, revision: String?) {
        ticket.original?.let { checkManagedVersion(it) }
        if (ticket.original?.let { syncRevision(it.bytes) } != revision || preferences.localOnly() != ticket.local ||
            profile !== ticket.original || localOnly != ticket.local || !subscriptionOffline || subscriptions.review != null ||
            ticket.generation != Tunnel.generation) throw SettingsConflict()
    }

    fun saveBackup(export: BackupExport, uri: Uri) {
        val ticket = export.ticket
        if (!ticket.matches(this) || ticket.original == null) {
            feedback = "配置或连接已变化，未写入备份。"
            return
        }
        work {
            try {
                withContext(Dispatchers.IO) {
                    BackupDocuments.write(getApplication<Application>().contentResolver, uri, export.vault) {
                        checkExportSource(ticket, export.revision)
                    }
                }
                feedback = "已新建并回读加密文件，未修改同步基线。"
            } catch (e: CancellationException) { throw e }
            catch (_: SettingsConflict) { feedback = "配置或连接已变化，未写入备份。" }
            catch (_: Exception) { feedback = "无法确认保存，未覆盖非空文件。请核对权限和新文件后重试。" }
        }
    }

    fun readBackup(session: SyncSession, password: String) {
        val from = session.document as? BackupTarget.Restore ?: return
        if (session.review != null) return
        syncWork(session) {
            val review = withContext(Dispatchers.IO) {
                val vault = BackupDocuments.read(getApplication<Application>().contentResolver, from.uri)
                val digest = syncRevision(vault)
                val bytes = BackupDocuments.transform(vault, password, restore = true)
                    ?: throw InputFailure("无法验证备份，请核对文件、独立加密口令和配置内容。")
                val info = NativeProfile.inspect(0, bytes).contract(1, "offline_profile")
                val revision = info.getString("profile_id")
                val old = session.original
                val candidate = Profile(0, bytes, info.getJSONObject("counts"), managedRevision = old?.managedRevision,
                    sourceId = sourceDigest("backup", revision), managedSourceId = old?.managedSourceId)
                syncReview(session, candidate, revision, old?.let { syncRevision(it.bytes) },
                    "加密文件 / ${digest.take(12)}", null, compare = false, documentRevision = digest)
            }
            checkSyncSession(session)
            session.review = review
            session.message = ""
        }
    }

    private var preferenceRecovery by mutableStateOf<PreferenceRecovery?>(null)
    val canUndoPreferences get() = preferenceRecovery != null

    fun openPreferences(ticket: BackupTicket, uri: Uri? = null, undo: Boolean = false, remote: SyncOperation? = null) {
        if (!ticket.matchesPreferences(this) || (undo && uri != null)) return
        if (remote != null && (uri != null || undo || (remote != SyncOperation.Pull && remote != SyncOperation.Push))) return
        val recovery = if (undo) preferenceRecovery ?: return else null
        val document = PreferenceDocument(uri, recovery, remote)
        val session = SyncSession(ticket.original, ticket.local, ticket.generation, document = document)
        syncSession = session
        syncWork(session) {
            val before = withContext(Dispatchers.IO) {
                document.revision = session.original?.let { syncRevision(it.bytes) }
                checkSyncSource(session, document.revision)
                if (recovery == null) preferences.snapshot(saved) else {
                    if (recovery.revision != document.revision) throw SettingsConflict()
                    preferences.checkVersion(recovery.expected)
                    recovery.expected
                }
            }
            checkSyncSession(session)
            saved = before
            document.before = before
            if (recovery != null) {
                val edit = withContext(Dispatchers.IO) {
                    preferences.preview(session.original, before) { it.mergePortable(recovery.previous) }
                }
                checkSyncSession(session)
                document.review = PreferenceReview(edit, document.selected, null)
            }
            session.message = ""
        }
    }

    fun submitPreferences(session: SyncSession, password: String, choose: (PreferenceExport) -> Unit) {
        val document = session.document as? PreferenceDocument ?: return
        val before = document.before ?: return
        val selected = document.selected
        if (selected.isEmpty() || document.remote != null || document.recovery != null || document.review != null) return
        syncWork(session) {
            val uri = document.uri
            if (uri == null) {
                val vault = withContext(Dispatchers.IO) {
                    val encrypted = BackupDocuments.encryptPreferences(before.value, selected, password)
                        ?: throw InputFailure("无法加密，请核对口令和所选本机偏好。")
                    checkSyncSource(session, document.revision)
                    preferences.checkVersion(before)
                    encrypted
                }
                checkSyncSession(session)
                if (document.selected != selected) throw SettingsConflict()
                syncSession = null
                feedback = "请选择新偏好文件的保存位置。"
                choose(PreferenceExport(BackupTicket(session.original, session.local, session.generation),
                    document.revision, before, vault, document.expires))
            } else {
                val review = withContext(Dispatchers.IO) {
                    val vault = BackupDocuments.read(getApplication<Application>().contentResolver, uri, BackupDocuments.MAX_PREFERENCES)
                    val bytes = BackupDocuments.preferences(vault, selected, password, restore = true)
                        ?: throw InputFailure("无法验证偏好，请核对口令、文件和所选项目。文件必须包含全部所选项。")
                    val values = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true)).portableValues(selected)
                    val edit = preferences.preview(session.original, before) { it.mergePortable(values) }
                    checkSyncSource(session, document.revision)
                    preferences.checkVersion(before)
                    PreferenceReview(edit, selected, vault)
                }
                checkSyncSession(session)
                if (document.selected != selected) throw SettingsConflict()
                document.review = review
                session.message = ""
            }
        }
    }

    fun savePreferences(export: PreferenceExport, uri: Uri) {
        val ticket = export.ticket
        if (!ticket.matchesPreferences(this)) {
            feedback = "配置或连接已变化，未写入偏好文件。"
            return
        }
        work {
            try {
                withContext(Dispatchers.IO) {
                    BackupDocuments.write(getApplication<Application>().contentResolver, uri, export.vault) {
                        checkExportSource(ticket, export.revision)
                        preferences.checkVersion(export.before)
                        if (SystemClock.elapsedRealtime() >= export.expires) throw SettingsConflict()
                    }
                }
                feedback = "已新建并回读加密偏好文件。"
            } catch (e: CancellationException) { throw e }
            catch (_: SettingsConflict) { feedback = "偏好导出已过期或设置已变化，未写入。" }
            catch (_: Exception) { feedback = "无法确认偏好文件保存结果，未覆盖非空文件。请检查新文件。" }
        }
    }

    fun syncPreferences(session: SyncSession, approved: PreferencePreview? = null) {
        val document = session.document as? PreferenceDocument ?: return
        val form = session.preferenceFields ?: return
        val before = document.before ?: return
        val selected = document.selected
        val version = form.version
        if (document.preview !== approved || approved?.changed == false || selected.isEmpty() || !form.ready) return
        syncWork(session) {
            fun current() {
                checkSyncSession(session)
                if (document.preview !== approved || selected !== document.selected || before !== saved ||
                    before !== document.before || form.version != version) throw SettingsConflict()
                if (approved != null && (approved.transfer.authorization != version || approved.transfer.snapshot !== before ||
                    approved.transfer.selection !== selected || approved.transfer.operation != document.remote)) throw SettingsConflict()
            }
            fun checkDisk() {
                checkSyncSource(session, document.revision)
                preferences.checkVersion(before)
            }
            current()
            val storage = form.request()
            if (approved == null) {
                val (preview, review) = withContext(Dispatchers.IO) {
                    checkDisk()
                    val transfer = PreferenceTransfer(session, document, selected, version)
                    current()
                    val result = syncStore.previewPreferences(transfer, storage)
                    val candidate = if (result.changed && !document.export) {
                        val edit = preferences.preview(session.original, before) { it.mergePortable(result.selected) }
                        PreferenceReview(edit, selected, null)
                    } else null
                    checkDisk()
                    result to candidate
                }
                current()
                if (!preview.changed) form.clear()
                document.review = review
                document.preview = preview
                session.message = ""
            } else {
                val status = withContext(Dispatchers.IO) {
                    checkDisk()
                    current()
                    document.pushing = document.export
                    syncStore.confirmPreferences(approved, storage).also { checkDisk() }
                }
                current()
                if (document.export) {
                    syncSession = null
                    feedback = if (status == "pushed") "已推送并回读所选偏好。本机设置未改变。" else "偏好一致，未写入远端。"
                } else {
                    publishPreferences(session, document, checkNotNull(document.review), ::current)
                }
            }
        }
    }

    fun confirmPreferences(session: SyncSession, review: PreferenceReview) {
        val document = session.document as? PreferenceDocument ?: return
        if (document.remote != null || document.review !== review) return
        syncWork(session) { publishPreferences(session, document, review) { checkSyncSession(session) } }
    }

    private suspend fun publishPreferences(session: SyncSession, document: PreferenceDocument, review: PreferenceReview,
                                           current: () -> Unit) = withContext(Dispatchers.IO) {
        val recovery = document.recovery
        val before = review.edit.before
        preferences.publishPortable(session.original, review.edit, recovery?.missing == true, checkFiles = {
            document.uri?.let { uri ->
                val bytes = BackupDocuments.read(getApplication<Application>().contentResolver, uri, BackupDocuments.MAX_PREFERENCES)
                if (!bytes.contentEquals(review.vault)) throw SettingsConflict()
            }
            checkSyncSource(session, document.revision)
        }, checkSession = {
            current()
            if (document.review !== review || document.selected != review.selected || document.before !== before ||
                saved !== before || (recovery != null && recovery !== preferenceRecovery)) throw SettingsConflict()
        }) { after ->
            saved = after
            settingsFeedback = ""
            preferenceRecovery = if (recovery != null) null else PreferenceRecovery(after, document.revision,
                !before.present, review.selected.associateWith { it.value(before.value) })
            syncSession = null
            feedback = if (recovery == null) "已导入并回读所选偏好，下次连接时生效。" else "已离线撤销偏好导入。"
        }
    }

    fun cancelSync(session: SyncSession) {
        if (syncSession !== session) return
        session.review = null
        val document = session.document
        syncSession = null
        feedback = when {
            document == null -> "已关闭同步，当前配置未改变。"
            document !is PreferenceDocument -> "已取消文件操作，当前配置未改变。"
            document.pushing -> "推送结果未确认，远端可能已写入。请重新审阅偏好。"
            else -> "已取消偏好操作，本机设置未改变。"
        }
    }

    private fun checkSyncSession(session: SyncSession) {
        val document = session.document as? PreferenceDocument
        if (document != null && SystemClock.elapsedRealtime() >= document.expires) throw SettingsConflict()
        if (syncSession !== session || profile !== session.original || session.local != localOnly || !subscriptionOffline ||
            session.generation != Tunnel.generation || subscriptions.review != null) throw SettingsConflict()
    }

    private fun checkSyncSource(session: SyncSession, revision: String?) {
        if (preferences.localOnly() != session.local) throw SettingsConflict()
        session.original?.let {
            if (syncRevision(it.bytes) != revision) throw SettingsConflict()
            checkManagedVersion(it)
        }
    }

    private fun syncWork(session: SyncSession, op: SyncOperation? = null, block: suspend () -> Unit) = work(session) {
        session.retry = null
        session.message = if (op == null) "正在核对版本…" else "正在${op.title}…"
        try {
            checkSyncSession(session)
            block()
        } catch (e: CancellationException) { throw e }
        catch (_: SyncAccessDenied) {
            if (syncSession === session) {
                // Closing this dialog disposes its credential form. An older
                // response cannot dismiss a newer authorization.
                session.conflict = null
                cancelSync(session)
                feedback = if (session.preferenceFields != null)
                    "存储服务拒绝访问。请核对账号和权限，重新填写凭据并审阅偏好。若已确认推送，远端可能已写入。"
                else "存储服务拒绝访问。请核对账号和权限，重新填写凭据。若刚才推送，请先检查状态。"
            }
        }
        catch (_: SettingsConflict) {
            if (syncSession === session) {
                cancelSync(session)
                if ((session.document as? PreferenceDocument)?.pushing != true) {
                    feedback = if (session.preferenceFields != null) "偏好、目标或会话已变化。请重新打开并审阅。"
                        else if (session.document is PreferenceDocument) "操作已过期或文件、配置、本机设置已变化，请重新审阅。"
                        else "配置、连接或同步版本已变化，未采用。请重新打开并审阅。"
                }
            }
        } catch (e: Exception) {
            if (syncSession !== session) return@work
            if (session.document is PreferenceDocument &&
                (session.preferenceFields != null || e !is InputFailure || session.document.review != null || session.document.before == null)) {
                cancelSync(session)
                if (e is SettingsReadbackFailure) {
                    saved = null
                    preferenceRecovery = null
                    feedback = "无法确认写入结果，请重新读取本机设置。"
                } else if (session.preferenceFields == null) feedback = "无法核对偏好文件或本机设置，未采用。请重新打开并审阅。"
                else if (!session.document.pushing) feedback = "无法核对远端偏好。请检查独立地址、网络、凭据和所选项后重新审阅。"
                return@work
            }
            session.review = null
            session.retry = op
            session.message = when {
                e is LanAccessRequired -> LAN_WARNING
                e is VpnRouteRequired -> e.warning
                e is SelectionFailure -> SELECTION_WARNING
                e is InputFailure -> e.feedback
                session.document != null -> "无法核对文件或本机设置，未采用。请检查权限和文件后重新审阅。"
                op == null -> "无法确认配置与本机设置，未采用。请关闭后重新审阅。"
                op == SyncOperation.Push -> "推送未确认。请先检查状态，再核对网络、地址、凭据和配置后重试。"
                else -> "同步失败，本机未更改。请检查网络、地址、凭据和配置后重试。"
            }
        } catch (_: LinkageError) {
            if (session.document is PreferenceDocument && syncSession === session) {
                cancelSync(session)
                feedback = "运行库不可用，偏好未采用。"
                return@work
            }
            session.review = null
            session.message = "运行库不可用，未采用。"
        }
    }

    private fun syncReview(session: SyncSession, next: Profile, revision: String, originalRevision: String?,
                           source: String, baseline: SyncBaseline?, compare: Boolean, documentRevision: String? = null): SyncReview {
        checkSyncSource(session, originalRevision)
        baseline?.checkCurrent()
        val diff = session.original?.let {
            NativeProfile.diff(0, it.bytes, 0, next.bytes).contract(2, "offline_profile").also { report ->
                if (report.getString("old_profile_id") != originalRevision || report.getString("new_profile_id") != revision)
                    throw SettingsConflict()
            }
        }
        // A conflict is always read-only. For adoption also preflight the exact effective
        // routing and saved choices, without opening a listener, requesting VPN or falling back.
        val settings = if (compare) null else preferences.snapshot()
        val runtime = if (compare) null else preferences.compose(next, vpn = !session.local).also {
            if (!session.local && !it.dnsEnabled) throw InputFailure("此版本未启用 DNS，不适用于系统 VPN。未切换接管方式。")
            if (!NativeProfile.validateSubscription(it.format, it.bytes, it.dnsEnabled, it.selections.data))
                throw InputFailure("无法应用此版本。请检查配置、本机设置和已保存的策略组选择。")
        }
        return SyncReview(next, revision, originalRevision, source, diff, baseline, settings, runtime?.selections, runtime?.mode, documentRevision)
    }

    fun syncProfile(session: SyncSession, op: SyncOperation, request: JSONObject) {
        if (session.review != null || session.recovery != null || session.document != null) return
        syncWork(session, op) {
            val result = withContext(Dispatchers.IO) {
                session.original?.let { checkManagedVersion(it) }
                syncStore.run(session, op, request)
            }
            checkSyncSession(session)
            if (result.candidate != null) {
                val review = withContext(Dispatchers.IO) {
                    syncReview(session, result.candidate, checkNotNull(result.revision), result.originalRevision,
                        result.source, result.baseline, op == SyncOperation.Compare)
                }
                checkSyncSession(session)
                session.review = review
            } else if (op == SyncOperation.Push && result.status != "conflict") {
                withContext(Dispatchers.IO) {
                    result.baseline.publish({ checkSyncSource(session, result.originalRevision) }, { checkSyncSession(session) }) {
                        session.message = if (result.status == "pushed") "已推送加密副本。" else "本地和远端版本一致。"
                        session.conflict = null
                    }
                }
                return@syncWork
            }
            session.conflict = result.baseline.takeIf { result.status == "conflict" }
            session.message = when (result.status) {
                "conflict" -> "版本冲突，两端均保留。可对照远端，不会合并或覆盖。"
                "unchanged" -> "本地和远端版本一致。"
                "local_changed" -> "本地版本有变更。"
                "remote_changed" -> "远端版本有变更。"
                else -> ""
            }
        }
    }

    fun confirmSync(session: SyncSession, review: SyncReview, request: JSONObject?) {
        if (session.review !== review || review.readOnly) return
        val undo = session.recovery != null
        val document = session.document as? BackupTarget.Restore
        syncWork(session, if (undo || document != null) null else SyncOperation.Pull) {
            if (document != null) {
                session.message = "正在重新核对加密文件…"
                withContext(Dispatchers.IO) {
                    val vault = BackupDocuments.read(getApplication<Application>().contentResolver, document.uri)
                    if (syncRevision(vault) != review.documentRevision) throw SettingsConflict()
                }
            } else if (!undo) {
                session.message = "正在重新核对远端版本…"
                withContext(Dispatchers.IO) { syncStore.recheck(session, review, checkNotNull(request)) }
            }
            checkSyncSession(session)
            val recovery = when {
                undo -> null
                document != null && review.originalRevision == review.revision -> syncRecovery
                else -> {
                    val prior = if (review.originalRevision == review.revision) syncRecovery?.previous else session.original
                    prior?.let { SyncRecovery(it, review.baseline?.accepted()) }
                }
            }
            withContext(Dispatchers.IO) {
                val checkFiles = {
                    if (syncRevision(review.candidate.bytes) != review.revision ||
                        preferences.snapshot(review.settings) !== review.settings ||
                        review.choices?.matches(preferences.selections(review.candidate)) != true) throw SettingsConflict()
                    checkSyncSource(session, review.originalRevision)
                }
                val checkSession = {
                    checkSyncSession(session)
                    if (session.review !== review) throw SettingsConflict()
                }
                val accept = {
                    profile = review.candidate
                    estimate = null
                    syncRecovery = recovery
                    feedback = when {
                        undo -> "已离线撤销替换。同步基线和远端未改变，下次同步视为本地修改。"
                        document != null -> "已恢复到当前会话，未改动原文件或同步基线。需要长期保留请保存托管副本。"
                        else -> "已采用远端配置，未启动连接或覆盖原文件。"
                    }
                }
                if (review.baseline != null) review.baseline.publish(checkFiles, checkSession, accept)
                else {
                    checkFiles()
                    commitSync(checkSession, accept)
                }
            }
        }
    }

    fun saveManaged(reviewed: Profile) = work {
        if (reviewed !== connectableProfileIgnoringBusy() || reviewed.sampleOnly || reviewed.format != 0) return@work
        val revision = withContext(Dispatchers.IO) {
            val dir = privateDirectory(true)
            try {
                preferences.saveManaged(dir, reviewed, { checkManagedVersion(reviewed) }) {
                    val result = NativeProfile.save(dir.absolutePath.encodeToByteArray(), reviewed.bytes,
                        reviewed.managedRevision?.encodeToByteArray()) ?: throw InputFailure("保存失败。")
                    val report = JSONObject(result.decodeToString(throwOnInvalidSequence = true))
                    when (report.getString("status")) {
                        "saved" -> report.getString("revision")
                        "conflict" -> throw SettingsConflict()
                        else -> throw InputFailure("保存失败，当前配置未变。")
                    }
                }
            } catch (_: SettingsConflict) { throw InputFailure("托管副本已被外部替换，未覆盖，当前修改未保存。请重新打开托管副本。") }
        }
        if (profile !== reviewed) return@work
        val recovery = syncRecovery
        profile = Profile(0, reviewed.bytes, reviewed.counts, managedRevision = revision, sourceId = reviewed.sourceId,
            moduleBase = reviewed.moduleBase)
        syncRecovery = recovery
        feedback = "托管副本已保存，未启动连接。"
    }

    var modules by mutableStateOf<ModuleList?>(null)
        private set
    var moduleReview by mutableStateOf<ModuleReview?>(null)
        private set
    private var moduleLibrary: ModuleLibrary? = null
    private var renderedReview: ModuleReview? = null

    fun closeModules() {
        modules = null
        moduleLibrary = null
        moduleReview = null
    }

    fun cancelModuleReview() { moduleReview = null }

    private fun moduleWork(source: Profile, block: suspend () -> Unit) {
        if (source !== connectableProfileIgnoringBusy() || source.sampleOnly || source.format != 0 || consentPending) return
        work {
            try {
                withContext(Dispatchers.IO) { checkManagedVersion(source) }
                block()
            } catch (e: CancellationException) { throw e }
            catch (_: SettingsConflict) {
                moduleReview = null
                feedback = "配置、模块库或下载内容已变化，请重新读取并预览。"
            } catch (e: InputFailure) { feedback = e.feedback }
            catch (_: Exception) { feedback = "无法校验模块或参数，请重新读取模块库。" }
        }
    }

    fun openModules(source: Profile) = moduleWork(source) {
        val (library, list) = withContext(Dispatchers.IO) {
            val library = ModuleLibrary(getApplication<Application>().noBackupFilesDir, source)
            library to library.list()
        }
        moduleLibrary = library
        modules = list
        moduleReview = null
        feedback = "仅在本机保存，序号越大优先级越高。"
    }

    suspend fun inspectRewrite(source: Profile, before: ModuleList, url: String?): String {
        val stale = "配置或模块已变化，请返回模块库重新读取。"
        val library = moduleLibrary ?: return stale
        fun current() = library === moduleLibrary && before === modules && moduleReview == null &&
            source === library.profile && source === connectableProfileIgnoringBusy()
        if (!current()) return stale
        return try {
            val summary = withContext(Dispatchers.IO) {
                checkManagedVersion(source)
                library.rewrite(before, url)
            }
            if (current()) summary else stale
        } catch (e: CancellationException) { throw e }
        catch (_: SettingsConflict) { stale }
        catch (_: LinkageError) { "运行库不可用。" }
        catch (_: Exception) {
            if (url == null) "无法检查重写规则，请返回模块库重新读取。"
            else "试匹配失败。请核对网址或重新读取模块库。"
        }
    }

    private fun checkRewriteSource(session: Session) {
        if (session !== Tunnel.session || !session.local || session.stopping || Tunnel.state.value.phase != Phase.Live ||
            profile !== session.profile) throw SettingsConflict()
        checkManagedVersion(session.profile)
    }

    fun reviewRewrite(before: RewriteState): RewriteApproval {
        checkRewriteSource(before.session)
        return ModuleLibrary(getApplication<Application>().noBackupFilesDir, before.session.profile).reviewRewrite(before)
    }

    fun confirmRewrite(review: RewriteApproval): RewriteState {
        val session = review.before.session
        checkRewriteSource(session)
        return session.activateRewrite(review)
    }

    fun previewModule(before: ModuleList, title: String, remote: Boolean = false, operation: () -> JSONObject) {
        val library = moduleLibrary ?: return
        if (before !== modules || moduleReview != null) return
        moduleWork(library.profile) {
            if (library !== moduleLibrary || before !== modules) return@moduleWork
            val request = operation()
            if (remote) feedback = "正在下载并校验模块…"
            val review = withContext(Dispatchers.IO) {
                val preview = library.preview(before, request, title, remote)
                if (remote) checkManagedVersion(library.profile)
                preview
            }
            if (library !== moduleLibrary || before !== modules || library.profile !== connectableProfileIgnoringBusy()) return@moduleWork
            moduleReview = review
            feedback = if (remote) "请核对来源、摘要、启用状态和冲突。" else "请核对操作和处理后的模块顺序。"
        }
    }

    fun confirmModule(edit: ModuleReview) {
        if (busy || edit !== moduleReview || edit.library !== moduleLibrary) return
        val source = edit.library.profile
        moduleReview = null
        moduleWork(source) {
            if (edit.library !== moduleLibrary || source !== connectableProfileIgnoringBusy()) return@moduleWork
            if (edit.remoteIndex != null) feedback = "正在再次下载并核对预览…"
            val bytes = withContext(Dispatchers.IO) { edit.library.confirm(edit) }
            if (bytes == null) {
                val updated = withContext(Dispatchers.IO) { edit.library.list() }
                if (edit.library !== moduleLibrary) return@moduleWork
                modules = updated
                feedback = "模块库已保存，当前配置未改变。"
            } else {
                if (source.bytes.contentEquals(bytes)) throw InputFailure("生成结果与当前配置相同。")
                val (next, diff) = withContext(Dispatchers.Default) {
                    val counts = NativeProfile.inspect(0, bytes).contract(1, "offline_profile").getJSONObject("counts")
                    val diff = NativeProfile.diff(0, source.bytes, 0, bytes).contract(2, "offline_profile")
                    Profile(0, bytes, counts, false, source.managedRevision, source.sourceId, source.managedSourceId,
                        source.moduleBase ?: source.bytes, documentName = source.documentName) to diff
                }
                if (connectableProfileIgnoringBusy() !== source) throw SettingsConflict()
                closeModules()
                renderedReview = edit
                candidate = next
                comparison = diff
                feedback = "已生成离线候选，请比较后确认。"
            }
        }
    }

    private fun connectableProfileIgnoringBusy(): Profile? =
        if (draft == null && comparison == null && Tunnel.session == null) profile else null

    var draft by mutableStateOf<String?>(null)
        private set
    var fieldPage by mutableStateOf<FieldPage?>(null)
        private set

    // Activity recreation retains this ViewModel, but consent is never serialized.
    // Keep the callback slot occupied even when editing invalidates the selection.
    private var consentPending by mutableStateOf(false)
    private var requestedProfile: Profile? = null

    // Shared by the main screen, tile and widget. Never parse a large profile on the UI thread.
    suspend fun preflightVpn(): Profile? {
        if (localOnly) return null
        val source = connectableProfile ?: return null
        busy = true
        val warning = try {
            withContext(Dispatchers.IO) { preferences.vpnWarning(source) }
        } catch (e: CancellationException) { throw e }
        catch (_: LossyConversion) { "此配置格式无法无损套用本机设置。请恢复继承或改用 Clash YAML 配置。" }
        catch (_: Exception) { "无法校验 VPN 路由，请检查配置和本机运行设置。" }
        catch (_: LinkageError) { "运行库不可用。" }
        finally { busy = false }
        if (localOnly || source !== connectableProfile) return null
        if (warning != null) {
            Tunnel.reject(warning)
            return null
        }
        return source
    }

    fun requestConsent(): Boolean {
        if (localOnly) return false
        requestedProfile = connectableProfile ?: return false
        consentPending = true
        return true
    }

    fun consumeConsent(approved: Boolean): Profile? {
        if (!consentPending) return null
        consentPending = false
        val requested = requestedProfile
        requestedProfile = null
        return requested?.takeIf { approved && it === connectableProfile }
    }

    val connectableProfile: Profile?
        get() = if (busy || syncSession != null || consentPending || modePreview != null || selectionPreview != null || takeoverFeedback.isNotEmpty() ||
            modules != null || subscriptions.review != null) null
            else connectableProfileIgnoringBusy()?.takeUnless { it.sampleOnly }

    fun beginEdit() {
        val old = profile ?: return
        if (busy || syncSession != null || draft != null || comparison != null || Tunnel.session != null) return
        if (old.bytes.size > EDIT_LIMIT) {
            feedback = "源文本编辑上限为 256 KiB。"
            return
        }
        if (old.managedRevision == null) {
            openDraft(old)
            return
        }
        // Never edit a managed copy another writer has replaced. Review the file on disk first.
        work {
            val latest = withContext(Dispatchers.IO) {
                try { checkManagedVersion(old); null }
                catch (_: SettingsConflict) { loadManaged(old) }
            }
            if (profile !== old || draft != null || comparison != null || Tunnel.session != null) return@work
            if (latest == null) {
                openDraft(old)
                return@work
            }
            reviewingManagedFile = true
            candidate = latest.first
            comparison = latest.second
            feedback = "托管副本已被外部替换，请先确认差异再编辑。"
        }
    }

    private fun openDraft(old: Profile) {
        requestedProfile = null
        draft = runCatching { old.bytes.decodeToString(throwOnInvalidSequence = true) }.getOrNull()
        feedback = if (draft == null) "配置不是有效的 UTF-8 文本。" else "仅编辑当前会话，不修改原文件。"
    }

    var rulePage by mutableStateOf<RulePage?>(null)
        private set

    fun loadRules(offset: Int = 0, from: RulePage? = null) = work {
        val old = profile ?: return@work
        val source = draft ?: return@work
        if (old.format != 0 || comparison != null || Tunnel.session != null) return@work
        if (from == null && offset != 0) return@work
        if (from != null && (from !== rulePage || from.source !== source ||
            (offset != from.next && offset != from.offset - FIELD_PAGE_SIZE))) return@work
        val page = withContext(Dispatchers.Default) {
            try { RulePage.read(source, offset) }
            catch (_: Exception) { throw InputFailure("无法定位规则。请在源文本中编辑，或改用逐行规则列表。") }
        }
        if (profile === old && draft === source && Tunnel.session == null) rulePage = page
    }

    fun editRule(page: RulePage, action: RuleAction, index: Int, input: String = "") = work {
        val old = profile ?: return@work
        fun current() = old === profile && old.format == 0 && page === rulePage && draft === page.source &&
            comparison == null && Tunnel.session == null
        if (!current()) throw InputFailure("草稿已变化，请重新读取规则列表。")
        val updated = withContext(Dispatchers.Default) {
            try {
                val next = page.edit(action, index, input)
                val focus = when (action) {
                    RuleAction.Move -> input.toInt()
                    RuleAction.Delete -> minOf(index, (page.total - 2).coerceAtLeast(0))
                    else -> index
                }
                RulePage.read(next, focus / FIELD_PAGE_SIZE * FIELD_PAGE_SIZE)
            } catch (_: Exception) { throw InputFailure("规则无效、未变化或无法安全修改，草稿已保留。") }
        }
        if (!current()) throw InputFailure("草稿已变化，请重新读取规则列表。")
        replaceDraft(updated.source, page.source)
        rulePage = updated
        feedback = "规则已写入草稿，请校验并比较。"
    }

    // Keep exactly one prior text value in this editor, never in saved state or the clipboard.
    private var previousDraft by mutableStateOf<String?>(null)
    val canUndoDraft get() = previousDraft != null && draft != null && !busy && Tunnel.session == null

    private fun replaceDraft(value: String?, previous: String? = null) {
        fieldPage = null
        rulePage = null
        previousDraft = previous
        draft = value
    }

    fun undoDraft(expected: String) {
        if (!canUndoDraft || draft !== expected) return
        replaceDraft(previousDraft ?: return)
        feedback = "已撤销上次修改，原文件未改变。"
    }

    fun updateDraft(value: String?) {
        val current = draft ?: return
        if (busy || current == value) return
        if (value != null && value.length > EDIT_LIMIT) {
            feedback = "源文本编辑上限为 256 KiB。"
            return
        }
        replaceDraft(value, if (value == null) null else current)
        feedback = if (value == null) "已放弃编辑。" else "仅编辑当前会话，不修改原文件。"
    }

    fun loadFields(offset: Int = 0, from: FieldPage? = null) = work {
        val old = profile ?: return@work
        val source = draft ?: return@work
        if (old.format != 0 || comparison != null || Tunnel.session != null || from !== fieldPage) return@work
        if (from == null && offset != 0) return@work
        if (from != null && offset != from.next && offset != from.offset - FIELD_PAGE_SIZE) return@work
        val page = withContext(Dispatchers.Default) {
            try { draftFields(source, offset) }
            catch (_: Exception) { throw InputFailure("无法读取字段，请检查草稿格式。") }
        }
        if (profile !== old || draft != source || comparison != null || Tunnel.session != null || from !== fieldPage) return@work
        if (from != null && from.total != page.total) return@work
        fieldPage = page
        feedback = "仅编辑当前会话，不修改原文件。"
    }

    fun patchDraft(key: String, value: String, page: FieldPage? = null) = work {
        if (key !in rootKinds && (page == null || page !== fieldPage || page.nested.none { it.path == key })) return@work
        val old = profile ?: return@work
        val source = draft ?: return@work
        if (old.format != 0 || comparison != null || Tunnel.session != null) return@work
        val next = withContext(Dispatchers.Default) {
            try { patchedDraft(source, key, value) }
            catch (_: Exception) { throw InputFailure("字段缺失、值未变化或无法安全替换，草稿已保留。") }
        }
        if (profile !== old || draft != source || comparison != null || Tunnel.session != null) return@work
        replaceDraft(next, source)
        feedback = "已更新草稿，请校验并比较。"
    }

    fun previewEdit() = work {
        val old = profile ?: return@work
        val source = draft ?: return@work
        if (comparison != null || Tunnel.session != null) return@work
        val generation = Tunnel.generation
        withContext(Dispatchers.IO) {
            try { checkManagedVersion(old) }
            catch (_: SettingsConflict) {
                throw InputFailure("托管副本已被外部替换，草稿未保存。请放弃编辑并重新打开托管副本。")
            }
        }
        val (next, diff) = withContext(Dispatchers.Default) {
            if (source.encodeToByteArray().size > EDIT_LIMIT) throw InputFailure("源文本编辑上限为 256 KiB。")
            if (source == old.bytes.decodeToString()) throw InputFailure("配置未修改。")
            try { editedProfile(old, source) }
            catch (_: Exception) { throw InputFailure("配置校验失败，原配置未更改。") }
        }
        if (profile !== old || draft !== source || comparison != null || Tunnel.session != null || generation != Tunnel.generation) return@work
        editReview = EditReview(old, diff, generation, undo = false)
        candidate = next
        comparison = diff
        replaceDraft(null)
        feedback = "配置已校验，等待确认。仅替换当前会话配置。"
    }

    fun previewUndoEdit(current: Profile) {
        val recovery = editRecovery ?: return
        if (!canUndoEdit || current !== profile) return
        val previous = recovery.source
        val generation = Tunnel.generation
        work {
            val diff = withContext(Dispatchers.IO) {
                try { checkManagedVersion(current) }
                catch (_: SettingsConflict) { throw InputFailure("托管副本已被外部替换，未撤销。请重新打开托管副本。") }
                NativeProfile.diff(current.format, current.bytes, previous.format, previous.bytes).contract(2, "offline_profile")
            }
            val review = EditReview(current, diff, generation, undo = true)
            if (editRecovery !== recovery || current !== profile || !subscriptionOffline || generation != Tunnel.generation ||
                review.before != recovery.after || review.after != recovery.before) {
                throw InputFailure("配置或连接状态已变化，未撤销。请重新核对。")
            }
            editReview = review
            candidate = previous
            comparison = diff
            feedback = "请核对编辑前原文的差异。撤销只恢复当前离线配置。"
        }
    }

    fun resolve(report: JSONObject, apply: Boolean) {
        if (busy || comparison !== report || (apply && Tunnel.session != null)) return
        val edit = editReview
        if (apply && edit != null) {
            val reviewed = candidate ?: return
            work {
                val valid = withContext(Dispatchers.IO) {
                    try {
                        checkManagedVersion(edit.source)
                        syncRevision(edit.source.bytes) == edit.before && syncRevision(reviewed.bytes) == edit.after
                    } catch (_: SettingsConflict) { false }
                    catch (_: InputFailure) { false }
                }
                synchronized(Tunnel) {
                    val accepted = valid && edit.source === profile && candidate === reviewed && comparison === report &&
                        Tunnel.generation == edit.generation && Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline
                    finishReview(accepted)
                    if (!accepted) feedback = "配置或连接状态已变化，未应用。请重新核对。"
                    else if (edit.undo) feedback = "已撤销上次编辑，未改动原文件。下次连接时生效。"
                    else editRecovery = edit
                }
            }
            return
        }
        val render = renderedReview
        if (apply && render != null) {
            val reviewed = candidate ?: return
            work {
                val accepted = try {
                    withContext(Dispatchers.IO) {
                        checkManagedVersion(render.library.profile)
                        reviewed.bytes.contentEquals(render.library.confirm(render))
                    }
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { false }
                val valid = accepted && render.library.profile === profile && reviewed === candidate && Tunnel.session == null
                finishReview(valid)
                if (!valid) feedback = "模块或配置已变化，未应用，请重新生成候选。"
            }
            return
        }
        if (apply && reviewingManagedFile) {
            val reviewed = candidate ?: return
            val baseline = profile
            work {
                val matches = withContext(Dispatchers.IO) {
                    try {
                        readManaged().contentEquals(reviewed.bytes) &&
                            preferences.managedSource(privateDirectory(false), checkNotNull(reviewed.managedRevision)) == reviewed.sourceId
                    } catch (_: Exception) { false }
                }
                if (candidate !== reviewed || profile !== baseline) return@work
                val accepted = matches && Tunnel.session == null
                finishReview(accepted)
                if (!accepted) feedback = "托管副本或连接状态已变化，请重新比较。"
            }
            return
        }
        finishReview(apply)
    }

    private fun finishReview(apply: Boolean) {
        editReview = null
        renderedReview = null
        reviewingManagedFile = false
        if (apply) { profile = candidate ?: return; estimate = null }
        candidate = null
        comparison = null
        feedback = if (apply) "已替换当前配置，未启动连接。" else "已保留当前配置。"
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
