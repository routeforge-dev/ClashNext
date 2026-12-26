package zone.routeforge.clashnext.android

import androidx.compose.foundation.clickable
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import org.json.JSONArray
import org.json.JSONObject

internal class CaptureFailure : Exception()

internal class RequestCapture(
    val session: Session,
    val enabled: Boolean,
    val pending: Command.Capture? = null,
    val rows: List<RequestRecord> = emptyList(),
    val failed: Boolean = false,
)

internal enum class RequestProtocol { HTTP, HTTPS }
internal enum class RequestStatus(val label: String) { Observed("已观测"), Error("HTTP 错误"), Unknown("未观测") }

// The request screen never keeps a JSON object, nor renders unvalidated strings from one.
internal class RequestRecord(
    val seq: Long,
    val connection: Long,
    val protocol: RequestProtocol,
    val method: String?,
    val status: Int?,
    val upload: Long,
    val download: Long,
    val rule: String?,
    chains: JSONArray?,
    val reason: String?,
) {
    val chain = chains?.policyChain()
    val series = if (chains == null || chain == null) Series.Slate else
        routeSeries(chains.getString(0), chains.getString(chains.length() - 1))
    val kind = when {
        status == null -> RequestStatus.Unknown
        status >= 400 -> RequestStatus.Error
        else -> RequestStatus.Observed
    }
    val summary get() = "#$connection / $protocol ${method ?: "—"} / ${kind.label}${status?.let { " $it" }.orEmpty()}"
    // The anonymous wire label has a validated, zero-based rule index, never the operand.
    val ruleIndex = rule?.substringAfter('[', "")?.substringBefore(']')?.toLongOrNull()

    fun matches(transport: RequestProtocol?, outcome: RequestStatus?) =
        (transport == null || transport == protocol) && (outcome == null || outcome == kind)
}

private val methods = setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE")
private val chainLabel = Regex("DIRECT|REJECT|(?:NODE|GROUP)-[0-9a-f]{8}")
private val ruleLabel = Regex("DIRECT|GLOBAL|(?:DOMAIN(?:-WILDCARD|-SET|-SUFFIX|-KEYWORD|-REGEX)?|SRC-IP|IN-PORT|AND|OR|NOT|" +
    "GEOSITE|IP-CIDR6?|GEOIP|IP-ASN|PROCESS-NAME|PROCESS-PATH|DST-PORT|SRC-PORT|NETWORK|PROTOCOL|URL-REGEX|" +
    "USER-AGENT|RULE-SET|TAILSCALE-MAGIC|SUBNET|MATCH)\\[[0-9]{1,20}]")

private fun JSONArray.policyChain(): String? {
    if (length() == 0) return null
    return buildString {
        for (i in 0 until length()) {
            val label = opt(i) as? String ?: return null
            if (!chainLabel.matches(label)) return null
            if (i > 0) append(" → ")
            append(label)
        }
    }
}

private fun JSONObject.counter(key: String): Long? = when (val value = opt(key)) {
    is Int -> value.toLong().takeIf { it >= 0 }
    is Long -> value.takeIf { it >= 0 }
    else -> null
}

private fun requestReason(status: Int?, failure: Any?): String? = when (status) {
    400 -> "请求无效"
    401 -> "需要认证"
    403 -> "拒绝访问"
    404 -> "未找到"
    429 -> "请求过多"
    500 -> "服务端错误"
    502 -> "网关错误"
    503 -> "服务暂不可用"
    504 -> "网关超时"
    null -> when (failure) {
        "upstream_reset" -> "上游连接重置"
        "upstream_timeout" -> "上游连接超时"
        "upstream_io" -> "上游传输错误"
        else -> null
    }
    else -> when (status) {
        in 400..499 -> "客户端请求错误"
        in 500..599 -> "服务端错误"
        else -> null
    }
}
internal fun recentRequests(rows: JSONArray?): List<RequestRecord> {
    if (rows == null || rows.length() == 0) return emptyList()
    return buildList {
        for (i in rows.length() - 1 downTo maxOf(0, rows.length() - 64)) {
            val row = rows.optJSONObject(i) ?: continue
            val protocol = when (row.opt("protocol")) {
                "http" -> RequestProtocol.HTTP
                "https" -> RequestProtocol.HTTPS
                else -> continue
            }
            val status = row.counter("status")?.takeIf { it in 100L..999L }?.toInt()
            add(RequestRecord(row.counter("seq") ?: continue, row.counter("connection_id") ?: continue, protocol,
                (row.opt("method") as? String)?.takeIf(methods::contains), status,
                row.counter("upload") ?: continue, row.counter("download") ?: continue,
                (row.opt("rule") as? String)?.takeIf(ruleLabel::matches), row.optJSONArray("chains"),
                requestReason(status, if (row.isNull("status")) row.opt("failure") else null)))
        }
    }
}

@Composable internal fun RequestPanel(capture: RequestCapture, rule: Long?) {
    var confirming by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val scope = if (capture.session.local) "本地端口" else "VPN"
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (capture.pending != null) {
            Reading(if (capture.pending.enabled) "正在确认是否已开启…" else "正在停止并清空…")
        } else {
            if (busy) Text("当前连接繁忙，请重试。")
            if (capture.failed) Text("请求摘要切换未成功，请核对当前状态。")
            if (capture.enabled) {
                Text("$scope / 仅本次已开启")
                Action("停止并清空", primary = true) { busy = !Tunnel.changeCapture(capture.session, false) }
                key(rule) { RecentRequests(capture.rows, rule) }
            } else {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("$scope / 请求摘要已关闭", Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall)
                    Pill("开启请求摘要", small = true) { confirming = true }
                }
                if (confirming) {
                    Dialog(onDismissRequest = { confirming = false }) {
                        Column(Modifier.verticalScroll(rememberScrollState())) {
                            Panel("仅为本次${scope}开启？", "CONFIRM") {
                                Text("仅用于你有权查看的流量。本机内存最多保留最近 64 条匿名摘要，包括协议、方法、状态、连接号、字节、规则类型与匿名策略链。")
                                Reading("不记录网址、域名、请求头或正文，不解密 HTTPS。停止、重载配置或断开后清空，下次需重新确认。")
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Action("取消", Modifier.weight(1f)) { confirming = false }
                                    Action("仅本次开启", Modifier.weight(1f), primary = true) {
                                        confirming = false
                                        busy = !Tunnel.changeCapture(capture.session, true)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun RecentRequests(rows: List<RequestRecord>, rule: Long?) {
    var protocol by remember { mutableStateOf<RequestProtocol?>(null) }
    var outcome by remember { mutableStateOf<RequestStatus?>(null) }
    var limit by remember(protocol, outcome) { mutableIntStateOf(8) }
    var selected by remember(protocol, outcome) { mutableStateOf<Long?>(null) }
    Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Action("全部协议", Modifier.weight(1f), selected = protocol == null) { protocol = null }
        RequestProtocol.entries.forEach { value ->
            Action(value.name, Modifier.weight(1f), selected = protocol == value) { protocol = value }
        }
    }
    Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Action("全部状态", Modifier.weight(1f), selected = outcome == null) { outcome = null }
        Action("HTTP 错误", Modifier.weight(1f), selected = outcome == RequestStatus.Error) { outcome = RequestStatus.Error }
        Action("未观测", Modifier.weight(1f), selected = outcome == RequestStatus.Unknown) { outcome = RequestStatus.Unknown }
    }
    Reading("HTTP 错误指状态码 ≥ 400。未观测包括等待响应和加密流量，不代表失败。")
    val matches = if (protocol == null && outcome == null && rule == null) rows else rows.filter {
        (rule == null || it.ruleIndex == rule) && it.matches(protocol, outcome)
    }
    if (matches.isEmpty()) {
        Reading(if (rows.isEmpty()) "等待本次连接的新请求。" else "没有符合筛选条件的请求。")
        return
    }
    Reading("最近请求 / ${matches.size} 条符合条件，最新在前。点按查看详情。")
    for (i in 0 until minOf(matches.size, limit)) {
        val record = matches[i]
        key(record.seq) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Column(Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(role = Role.Button) { selected = record.seq }
                .padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(record.summary, fontWeight = FontWeight.Bold)
                Reading("${record.rule ?: "未观测"}　下行 ${byteLabel(record.download)}")
                record.chain?.let { SeriesTag(record.series, it) }
            }
        }
    }
    if (matches.size > limit) Action("显示更多请求") { limit += 8 }
    val detail = selected?.let { id -> matches.firstOrNull { it.seq == id } } ?: return
    Dialog(onDismissRequest = { selected = null }, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Panel("请求详情 / 连接 #${detail.connection}", "REQUEST DETAILS") {
                Text(detail.summary)
                detail.reason?.let { Reading("原因 / $it") }
                Reading("连接上传 ${detail.upload} B / 下载 ${detail.download} B")
                Reading("规则 / ${detail.rule ?: "未观测"}")
                Reading("策略链（叶子在前） / ${detail.chain ?: "未观测"}")
                Action("关闭详情") { selected = null }
            }
        }
    }
}
