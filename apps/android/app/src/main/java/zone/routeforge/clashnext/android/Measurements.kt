package zone.routeforge.clashnext.android

import android.net.InetAddresses
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.net.URI
import java.net.URISyntaxException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

internal const val MEASUREMENT_PAGE = 8

internal fun Session.measurementTicket(state: VpnState): NetworkControls? {
    if (Tunnel.session !== this || stopping || verifiedAt == null || state.phase != Phase.Live || state.sessionId != id ||
        state.guardPending != null || state.probes?.pending != null || state.capture?.pending != null) return null
    val takeover = state.snapshot?.optJSONObject("takeover") ?: return null
    if (takeover.opt("tun_active") != !local || (local && takeover.opt("proxy_listening") != true)) return null
    return state.network?.takeUnless { it.guard == KernelGuard.Blocked }
}

// Never save, log or stringify a reviewed endpoint, node, private reading or grant.
internal class MeasurementPlan private constructor(val target: String?, val url: String, val exitUrl: String?) {
    companion object {
        private fun valid(text: String): Boolean {
            if (text.length !in 1..1024 || text.encodeToByteArray().size > 1024 || text.any { it.isWhitespace() || it.isISOControl() }) return false
            val uri = try { URI(text) } catch (_: URISyntaxException) { return false }
            return (uri.scheme.equals("http", true) || uri.scheme.equals("https", true)) && uri.host != null &&
                uri.rawUserInfo == null && uri.rawFragment == null && (uri.port == -1 || uri.port in 1..65535)
        }

        // null target means the explicit all-nodes choice. An empty node is never a batch.
        fun create(target: String?, url: String, exitUrl: String?): MeasurementPlan? {
            if (target != null && (target.encodeToByteArray().size !in 1..256 || target.any { it.isISOControl() })) return null
            if (!valid(url) || (exitUrl != null && !valid(exitUrl))) return null
            return MeasurementPlan(target, url, exitUrl)
        }
    }
}

internal class MeasurementReview(val before: MeasurementPage, val plan: MeasurementPlan)
internal class MeasurementRow(val index: Int, val name: String, val result: String, val delay: Long?,
                              val handshake: Long?, val exit: String?)
internal class MeasurementPage(val revision: String, val phase: String, val total: Int, val completed: Int,
                               val exitRequested: Boolean, val offset: Int, val rows: List<MeasurementRow>) {
    val running get() = phase == "running"
    val exportable get() = completed > 0 && !running
}

private class Sample(val result: String, val delay: Long?, val handshake: Long?, val observed: Boolean)

private fun JSONObject.sample(index: Int, exit: Boolean): Sample? {
    if (countValue("index") != index.toLong()) return null
    val result = opt("result") as? String ?: return null
    val observed = opt("exit_observed") as? Boolean ?: return null
    if (observed && !exit) return null
    return when (result) {
        "ok" -> Sample(result, countValue("delay_ms") ?: return null, countValue("handshake_ms") ?: return null, observed)
        "timeout", "tls", "rejected", "connect", "invalid", "http" -> {
            if (observed || opt("delay_ms") !== JSONObject.NULL || opt("handshake_ms") !== JSONObject.NULL) return null
            Sample(result, null, null, false)
        }
        else -> null
    }
}

private fun JSONObject.page(offset: Int): MeasurementPage? {
    if (opt("status") != "ok") return null
    val revision = opt("revision") as? String ?: return null
    if (!revisionPattern.matches(revision)) return null
    val phase = opt("phase") as? String ?: return null
    val total = countValue("total")?.takeIf { it <= 256 }?.toInt() ?: return null
    val completed = countValue("completed")?.takeIf { it <= total }?.toInt() ?: return null
    val exit = opt("exit_requested") as? Boolean ?: return null
    when (phase) {
        "idle" -> if (total != 0 || exit) return null
        "complete" -> if (total == 0 || completed != total) return null
        "running", "cancelled" -> if (completed >= total) return null
        else -> return null
    }
    val results = optJSONArray("results") ?: return null
    if (results.length() != minOf(MEASUREMENT_PAGE, completed - offset)) return null
    val rows = buildList {
        for (i in 0 until results.length()) {
            val row = results.optJSONObject(i) ?: return null
            val value = row.sample(offset + i, exit) ?: return null
            val name = row.opt("name") as? String ?: return null
            val address = row.opt("exit_ip") as? String
            if (value.observed != (address != null) || (address != null && !InetAddresses.isNumericAddress(address))) return null
            add(MeasurementRow(offset + i, name, value.result, value.delay, value.handshake, address))
        }
    }
    return MeasurementPage(revision, phase, total, completed, exit, offset, rows)
}

// Construct a new document from typed, bounded fields of the revision-checked report.
// Never forward the status page, free-form error text, extra keys or a raw JSON substring.
internal fun measurementReport(reply: JSONObject, shown: MeasurementPage): String? {
    if (!shown.exportable || reply.opt("status") != "ok") return null
    val report = reply.optJSONObject("report") ?: return null
    if (report.countValue("schema_version") != 1L || report.opt("kind") != "latency" ||
        report.opt("phase") != shown.phase || report.countValue("total") != shown.total.toLong() ||
        report.countValue("completed") != shown.completed.toLong() || report.opt("exit_requested") != shown.exitRequested) return null
    val samples = report.optJSONArray("samples") ?: return null
    if (samples.length() != shown.completed) return null
    val clean = JSONArray()
    for (index in 0 until samples.length()) {
        val value = samples.optJSONObject(index)?.sample(index, shown.exitRequested) ?: return null
        clean.put(JSONObject().put("index", index).put("result", value.result).put("delay_ms", value.delay ?: JSONObject.NULL)
            .put("handshake_ms", value.handshake ?: JSONObject.NULL).put("exit_observed", value.observed))
    }
    return JSONObject().put("schema_version", 1).put("kind", "latency").put("phase", shown.phase)
        .put("total", shown.total).put("completed", shown.completed).put("exit_requested", shown.exitRequested)
        .put("samples", clean).toString()
}

private const val EXPIRED = "连接或授权已变化，不能继续测试或分享。请刷新并重新核对。"

// A protected foreground dialog owns a single batch. Its ticket and revision cannot be
// adopted by a second activity, even if the first activity closes during a JNI call.
internal class Measurements(private val session: Session, private val ticket: NetworkControls) {
    var reading by mutableStateOf<MeasurementPage?>(null)
        private set
    var review by mutableStateOf<MeasurementReview?>(null)
        private set
    var preview by mutableStateOf<String?>(null)
        private set
    var message by mutableStateOf("")
        private set
    var busy by mutableStateOf(false)
        private set
    @Volatile private var closed = false
    private var owned: String? = null // session monitor

    private fun current(): Boolean {
        Tunnel.expireSnapshot()
        return !closed && session.measurementTicket(Tunnel.state.value) === ticket
    }

    private fun call(op: String, revision: String? = null, offset: Int = 0, plan: MeasurementPlan? = null): JSONObject? {
        val request = JSONObject().put("op", op)
        if (revision != null) request.put("revision", revision)
        if (offset != 0) request.put("offset", offset)
        if (plan != null) {
            request.put("url", plan.url)
            if (plan.target == null) request.put("all", true) else request.put("target", plan.target)
            if (plan.exitUrl != null) request.put("exit_url", plan.exitUrl)
        }
        val bytes = try { session.measurements(ticket, request) } catch (_: LinkageError) { null } ?: return null
        return try { JSONObject(bytes.decodeToString()) } catch (_: JSONException) { null } finally { bytes.fill(0) }
    }

    fun prepare(plan: MeasurementPlan) {
        val before = reading ?: return
        if (before.phase != "idle" || busy || review != null || !current()) return
        if (plan.target != null && plan.target != "DIRECT" &&
            Tunnel.state.value.snapshot?.optJSONObject("nodes")?.has(plan.target) != true) return
        message = ""
        review = MeasurementReview(before, plan)
    }

    fun cancelReview() { review = null }

    suspend fun confirm(shown: MeasurementReview) {
        if (busy || review !== shown || reading !== shown.before) return
        review = null
        update("begin", plan = shown.plan)
    }

    suspend fun refresh() {
        val before = reading
        if (before == null || before.running || before.phase == "idle") {
            update("status", before?.offset ?: 0)
            return
        }
        // Completed pages do not change. Verify that the engine has not revoked the batch
        // without replacing UI state or disabling controls while a report is being read.
        if (closed || busy) return
        val live = withContext(Dispatchers.IO) { call("status")?.page(0) }
        if (!closed && !busy && reading === before && (!current() || live == null || live.revision != before.revision || live.phase != before.phase))
            invalidate()
    }
    suspend fun page(offset: Int) {
        val value = reading ?: return
        if (offset in 0 until value.completed && offset % MEASUREMENT_PAGE == 0) update("status", offset)
    }
    suspend fun stop(shown: MeasurementPage) {
        if (shown.running && reading?.revision == shown.revision) update("cancel")
    }
    suspend fun clear(shown: MeasurementPage) {
        if (reading === shown && !shown.running && shown.phase != "idle") update("clear")
    }

    private fun invalidate(note: String = EXPIRED) {
        reading = null
        review = null
        preview = null
        message = note
    }

    private suspend fun update(op: String, offset: Int = 0, plan: MeasurementPlan? = null) {
        if (busy || closed || review != null || preview != null) return
        if (!current()) { invalidate(); return }
        val before = reading
        val poll = op == "status" && before?.running == true && before.offset == offset
        // A poll never disables Stop. If an explicit command overtakes it, discard the poll.
        if (!poll) busy = true
        try {
            var failure = EXPIRED
            val next = withContext(Dispatchers.IO) {
                synchronized(session) {
                    ensureActive()
                    if (closed) return@synchronized null
                    val reply = call(op, if (op == "status") null else before?.revision, offset, plan)
                    val value = reply?.page(offset)
                    if (value == null) {
                        failure = when (reply?.opt("status")) {
                            "empty" -> "当前配置没有代理节点，可选直连。"
                            "limit" -> "批量最多 256 个节点，节点名不超过 256 字节。请改为单测。"
                            "invalid" -> "请检查节点和测试地址后重新核对。"
                            else -> EXPIRED
                        }
                        return@synchronized null
                    }
                    when (op) {
                        "begin" -> {
                            if (!value.running || value.revision == before?.revision) return@synchronized null
                            owned = value.revision
                        }
                        "cancel" -> {
                            if (value.phase != "cancelled" || value.revision == before?.revision) return@synchronized null
                            owned = value.revision
                        }
                        "clear" -> {
                            if (value.phase != "idle" || value.revision == before?.revision) return@synchronized null
                            owned = null
                        }
                        else -> if (value.phase != "idle" && value.revision != owned) return@synchronized null
                    }
                    value
                }
            }
            if (closed || (poll && (busy || reading !== before))) return
            if (next == null || !current()) { invalidate(failure); return }
            reading = next
            message = when {
                op == "clear" -> "本次测试已清空。"
                op == "status" && before != null && next.revision != before.revision -> EXPIRED
                else -> ""
            }
        } finally { if (!poll) busy = false }
    }

    fun dismissPreview() { if (!busy) preview = null }

    // Fetch the report again on explicit confirmation. A preview alone is never a grant.
    suspend fun report(shown: MeasurementPage, share: ((String) -> Unit)? = null) {
        if (busy || closed || reading !== shown || !shown.exportable || (share != null && preview == null)) return
        busy = true
        try {
            val safe = withContext(Dispatchers.IO) {
                synchronized(session) {
                    ensureActive()
                    if (!current()) return@synchronized null
                    val reply = call("report", shown.revision) ?: return@synchronized null
                    val text = measurementReport(reply, shown) ?: return@synchronized null
                    val latest = call("status")?.page(0) ?: return@synchronized null
                    text.takeIf { latest.revision == shown.revision && latest.phase == shown.phase && latest.completed == shown.completed }
                }
            }
            if (closed) return
            if (safe == null || !current() || reading !== shown || (share != null && safe != preview)) { invalidate(); return }
            if (share == null) preview = safe else {
                preview = null
                try { share(safe) }
                catch (_: android.content.ActivityNotFoundException) { message = "没有可用的分享应用。" }
                catch (_: SecurityException) { message = "系统未允许分享。" }
            }
        } finally { busy = false }
    }

    fun close(): Job? {
        if (closed) return null
        closed = true
        invalidate("")
        // Outlive composition cancellation and serialize behind a late begin/cancel reply.
        // Clear aborts active work as well as discarding results; stale revisions fail closed.
        return CoroutineScope(Dispatchers.IO).launch {
            synchronized(session) {
                owned?.let { call("clear", it) }
                owned = null
            }
        }
    }
}
