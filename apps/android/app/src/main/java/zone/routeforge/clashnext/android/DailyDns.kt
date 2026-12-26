package zone.routeforge.clashnext.android

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.json.JSONObject

@Composable private fun MatrixRow(label: String, series: Series?, cells: List<Long?>, total: Long?) {
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    Row(Modifier.fillMaxWidth().heightIn(min = 36.dp).clearAndSetSemantics {
        contentDescription = buildString {
            append(label)
            for (route in DnsRoute.entries) append(" / ${route.label} ${cells[route.ordinal] ?: "不适用"}")
            append(" / 合计 ${total ?: "不适用"}")
        }
    }, verticalAlignment = Alignment.CenterVertically) {
        Row(Modifier.weight(1.55f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            if (series != null) Spacer(Modifier.size(7.dp).background(series.color))
            Text(label, fontSize = 12.sp, lineHeight = 17.sp, fontWeight = FontWeight.SemiBold)
        }
        for (count in cells) Text(count?.toString() ?: "—", Modifier.weight(1f), textAlign = TextAlign.End,
            style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"))
        Text(total?.toString() ?: "—", Modifier.weight(1f), textAlign = TextAlign.End, style = FigureStyle.copy(fontSize = 12.sp, lineHeight = 16.sp))
    }
}

@Composable internal fun DailyDns(snapshot: JSONObject?) {
    val dns = remember(snapshot) { DnsToday.read(snapshot) }
    Panel("路由 × 结果", "DNS TODAY", TitleInk.Dns) {
        if (dns == null) {
            EmptyState("今日 DNS / 未采样")
            return@Panel
        }
        val until = snapshot?.countValue("sampled_unix_ms")
        val window = if (until == null) "今日" else "今日截至 ${clock(until)}"
        Reading("$window │ 共 ${dns.total} 次查询")
        // Rotate the desktop matrix for narrow screens, keeping both totals visible.
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("结果", Modifier.weight(1.55f), fontSize = 12.sp)
            for (route in DnsRoute.entries) Column(Modifier.weight(1f), horizontalAlignment = Alignment.End) {
                Text(route.label, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.fillMaxWidth(.65f).height(2.dp).background(route.series.color))
            }
            Text("合计", Modifier.weight(1f), fontSize = 12.sp, textAlign = TextAlign.End)
        }
        for (result in DnsResult.entries) MatrixRow(result.label, result.series,
            DnsRoute.entries.map { dns[it, result] }, dns.resultTotal(result))
        MatrixRow("合计", null, DnsRoute.entries.map(dns::routeTotal), dns.total)
        Reading("— 表示不适用；0 表示没有发生。本地记录（含 Hosts）不计作缓存命中。")
        val cache = dns.resultTotal(DnsResult.Cache)
        val rate = if (cache == null || dns.total == 0L) "未采样" else percent(cache, dns.total)
        Reading("缓存命中率 $rate / 命中 ÷ 全部查询")
        Text("结果分布", fontWeight = FontWeight.Bold)
        var selection by remember { mutableStateOf<String?>(null) }
        val selected = dns.results.find { it.label == selection }
        ShareDial(Modifier.size(164.dp).align(Alignment.CenterHorizontally), "DNS 查询", "${dns.total} 次", "今日", dns.total, dns.results, selected, queries = true)
        ShareLegend(window, "每次查询只按最后结果计一次，重试不重复计。", dns.total, dns.results, selected, queries = true) { selection = it?.label }
    }
}

@Composable internal fun DnsCache(session: Session, entries: Long) {
    var pending by remember { mutableStateOf(false) }
    var feedback by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("缓存条目 / $entries", Modifier.weight(1f))
        Pill("清空缓存", small = true, enabled = !pending && entries > 0) {
            pending = true
            scope.launch {
                feedback = if (session.clearDnsCache()) "已清空上游缓存，保留 Fake-IP 映射。" else "未能清空上游缓存。"
                pending = false
            }
        }
    }
    if (feedback.isNotEmpty()) Reading(feedback)
}
