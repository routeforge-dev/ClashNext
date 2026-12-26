package zone.routeforge.clashnext.android

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONObject

internal enum class ExitState(val label: String) {
    Verified("已核验"), Expired("已过期"), Failed("核验失败"), Unknown("未核验")
}

internal fun JSONObject.exitState(sample: Long?): ExitState {
    val observed = optJSONObject("exit_observation")?.countValue("observed_unix_ms")
    val failed = countValue("exit_failed_unix_ms")
    return when {
        failed != null && (observed == null || failed >= observed) -> ExitState.Failed
        observed == null || sample == null || observed > sample -> ExitState.Unknown
        sample - observed > 86_400_000L -> ExitState.Expired
        else -> ExitState.Verified
    }
}

// Name hints only colour the grid's nominal-region edge and flag discrepancies.
// A hint is never an exit observation, including when there is no measurement.
private val regionHints = mapOf(
    "HK" to "香港|港区|Hong[ -]?Kong",
    "JP" to "日本|东京|大阪|Japan|Tokyo",
    "SG" to "新加坡|狮城|Singapore",
    "TW" to "台湾|台灣|台北|Taiwan",
    "US" to "美国|美國|洛杉矶|United States",
    "KR" to "韩国|韓國|首尔|Korea|Seoul",
    "CN" to "中国大陆|中國大陸|Mainland China",
).map { (code, names) ->
    val indicators = buildString { code.forEach { appendCodePoint(0x1f1e6 + (it - 'A')) } }
    code to Regex("$names|$indicators|(?<![A-Za-z])$code(?![A-Za-z])", RegexOption.IGNORE_CASE)
}

internal fun nominalRegion(name: String?): String? = name?.let { value ->
    regionHints.singleOrNull { it.second.containsMatchIn(value) }?.first
}

internal fun JSONObject.exitMismatch(): Boolean {
    val measured = optJSONObject("exit_observation")?.opt("country_code") as? String ?: return false
    val nominal = nominalRegion(opt("name") as? String) ?: return false
    return measured.length == 2 && !nominal.equals(measured, ignoreCase = true)
}

internal fun JSONObject.exitLabel(sample: Long?): String {
    val state = exitState(sample)
    if (state == ExitState.Failed) return "出口核验失败 / ${clock(getLong("exit_failed_unix_ms"))}"
    val exit = optJSONObject("exit_observation") ?: return "出口 IP / ASN · 未观测 / ${state.label}"
    val mismatch = if (exitMismatch()) " / 出口不符（与节点名不符）" else ""
    return "出口 ${state.label}$mismatch\n${exit.field("exit_ip")} · ${exit.field("country_code")} · ASN ${exit.field("asn")}\n采样时间 ${exit.field("observed_unix_ms")} ms Unix"
}

internal fun JSONObject.successRate(): String = countValue("success_ewma_ppm")?.takeIf { it <= 1_000_000L }
    ?.let { percent(it, 1_000_000L) } ?: "未采样"

internal fun JSONObject.reliability() = "成功率 EWMA ${successRate()} │ 掉线 ${countValue("disconnect_count")?.let { "$it 次" } ?: "未采样"}"

internal fun JSONObject.connectionRecord(): String {
    val success = countValue("success_count")
    val failure = countValue("failure_count")
    // Handshakes, probes and exit checks also update last_sample_unix_ms.
    if ((success ?: 0L) == 0L && (failure ?: 0L) == 0L) return "未采样"
    val time = countValue("last_sample_unix_ms")?.let { "${clock(it)} │ " }.orEmpty()
    return "${time}成功 ${success ?: "未采样"} │ 失败 ${failure ?: "未采样"}"
}

internal fun JSONObject.pathSummary(): String {
    val path = optJSONObject("path") ?: return "路径 / 未探测"
    val segments = path.optJSONArray("segments")?.objects().orEmpty()
    val verdict = path.optJSONObject("verdict")
    val type = when (verdict?.opt("kind")) {
        "optimized" -> "优化线路"
        "ordinary" -> "普通线路"
        "subscription" -> "订阅标注"
        else -> "线路未确认"
    }
    return buildString {
        append("路径 / ${path.field("hops")} 跳")
        if (segments.isNotEmpty()) append(segments.joinToString(" › ", " │ ") { "AS${it.field("asn")}" })
        append(" │ $type")
        (verdict?.opt("label") as? String)?.let { append(" $it") }
        path.countValue("silent_tail_from")?.let { append("\n第 ${it} 跳起无响应，不代表节点故障。") }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun NodeTags(node: JSONObject) {
    val protocol = node.field("protocol")
    val exit = node.optJSONObject("exit_observation")?.opt("country_code") as? String
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        SeriesTag(protocolSeries(protocol), protocol)
        if (exit != null) SeriesTag(regionSeries(exit), "实测 $exit")
        val region = nominalRegion(node.opt("name") as? String)
        if (region != null) SeriesTag(regionSeries(region), "标称 $region")
    }
}

private fun lineSeries(kind: String?) = when (kind) {
    "metro" -> Series.Sand
    "backbone" -> Series.Steel
    "premium" -> Series.Teal
    "international" -> Series.Violet
    else -> Series.Slate
}

@Composable internal fun NodeDetails(node: JSONObject, sample: Long?) {
    PairedLabel("01", "节点", TitleInk.Nodes)
    NodeTags(node)
    Reading("活动连接 ${node.countValue("active_connections") ?: "未采样"} │ UDP ${if (node.optBoolean("udp")) "支持" else "不支持"}")
    PairedLabel("02", "延迟与稳定性", TitleInk.Nodes)
    Reading("握手 RTT ${node.latency("handshake_rtt_ms")} │ 端到端 RTT ${node.latency("probe_rtt_ms")}")
    Reading("最近 ${node.latency("last_rtt_ms")} │ RTT EWMA ${node.latency("ewma_rtt_ms")}")
    Reading(node.reliability())
    Reading("成功率按实际连接加权，掉线按意外断开的次数计。")
    PairedLabel("03", "最近记录", TitleInk.Nodes)
    Reading(node.connectionRecord())
    if (!node.isNull("last_error")) Reading("最近错误 / ${node.field("last_error")}")
    PairedLabel("04", "出口核验", TitleInk.Trace)
    Reading(node.exitLabel(sample))
    PairedLabel("05", "网络路径", TitleInk.Trace)
    Reading(node.pathSummary())
    val path = node.optJSONObject("path") ?: return
    val segments = path.optJSONArray("segments")?.objects().orEmpty()
    if (segments.isNotEmpty()) Row(Modifier.fillMaxWidth().height(10.dp), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
        for (segment in segments) {
            val count = segment.countValue("hops") ?: continue
            if (count == 0L) continue
            val series = lineSeries(segment.opt("class") as? String)
            Spacer(Modifier.weight(count.toFloat()).fillMaxHeight().background(series.color))
        }
    }
    for (segment in segments) {
        val name = segment.opt("name") as? String
        SeriesTag(lineSeries(segment.opt("class") as? String), "AS${segment.field("asn")} / ${name ?: "未识别网络"} / ${segment.field("hops")} 跳")
    }
    HorizontalDivider(thickness = 4.dp, color = MaterialTheme.colorScheme.onSurface)
    Text("入口 › 加密隧道（看不到中间跳）", Modifier.fillMaxWidth().hatch(MaterialTheme.colorScheme.outline.copy(alpha = .18f)), fontWeight = FontWeight.Bold)
    node.optJSONObject("exit_observation")?.let { SeriesTag(Series.Orange, "出口 / ${it.field("exit_ip")}") }
    for (hop in path.optJSONArray("details")?.objects().orEmpty()) {
        HorizontalDivider()
        val address = if (hop.isNull("addr")) "* * *" else hop.field("addr")
        val rtt = if (hop.isNull("rtt_ms")) "—" else "${hop.field("rtt_ms")} ms"
        val asn = if (hop.isNull("asn")) "—" else "AS${hop.field("asn")}"
        Reading("${hop.field("ttl")} / $address / $asn / ${hop.field("name")} / ${hop.field("class")} / $rtt")
    }
}
