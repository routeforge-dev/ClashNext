package zone.routeforge.clashnext.android

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import org.json.JSONObject

@Composable internal fun ShareDial(modifier: Modifier, title: String, amount: String, caption: String,
                                     total: Long?, slices: List<Share>, highlight: Share?, queries: Boolean = false,
                                     onClick: (() -> Unit)? = null) {
    val colors = MaterialTheme.colorScheme
    val palette = Series.entries.map { it.color }
    val label = highlight?.label ?: title
    val value = when {
        total == null -> "未采样"
        total == 0L -> "暂无数据"
        highlight == null -> amount
        else -> if (queries) "${highlight.value} 次" else byteLabel(highlight.value)
    }
    val sub = if (highlight != null && total != null && total > 0) "占 ${percent(highlight.value, total)}" else caption
    val tap = if (onClick == null) Modifier else Modifier.clickable(role = Role.Button, onClickLabel = "流量图例", onClick = onClick)
    BoxWithConstraints(modifier.then(tap).clearAndSetSemantics { contentDescription = "$label / $value / $sub" },
        contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val unit = size.minDimension / 200
            val stroke = Stroke(6 * unit)
            val track = if (total == null || total == 0L) Stroke(6 * unit, pathEffect = PathEffect.dashPathEffect(floatArrayOf(3 * unit, 5 * unit))) else stroke
            drawCircle(colors.surfaceVariant, 76 * unit, style = track)
            drawCircle(colors.outline, 88 * unit, style = Stroke(unit))
            drawCircle(colors.outline, 64 * unit, style = Stroke(unit))
            for (tick in 0 until 40) {
                val major = tick % 10 == 0
                if (!major && tick % 4 != 0) continue
                rotate(9f * tick) {
                    drawLine(if (major) colors.onSurface else colors.outline, Offset(center.x, 12 * unit),
                        Offset(center.x, if (major) 4 * unit else 8 * unit), if (major) 1.5f * unit else unit)
                }
            }
            if (total == null || total == 0L) return@Canvas
            val inset = Offset(24 * unit, 24 * unit)
            val diameter = Size(152 * unit, 152 * unit)
            var start = -90f
            for (slice in slices) {
                val angle = (360.0 * slice.value / total).toFloat()
                val gap = minOf(2.2f, angle * .25f)
                val color = palette[slice.series.ordinal].copy(alpha = if (highlight == null || highlight == slice) 1f else .25f)
                drawArc(color, start + gap / 2, angle - gap, false, inset, diameter, style = stroke)
                if (slice.unconfirmed) drawArc(colors.surface, start + gap / 2, angle - gap, false, inset, diameter,
                    style = Stroke(6 * unit, pathEffect = PathEffect.dashPathEffect(floatArrayOf(unit, 3 * unit))))
                if (highlight == slice) drawArc(colors.onSurface, start + gap / 2, angle - gap, false,
                    Offset(32 * unit, 32 * unit), Size(136 * unit, 136 * unit), style = Stroke(2 * unit))
                start += angle
            }
        }
        val density = LocalDensity.current
        val body = with(density) { (maxWidth * .059f).toSp() }
        val number = value.substringBefore(' ')
        val scale = if (total == null || total == 0L) .095f else minOf(.145f, .68f / number.length.coerceAtLeast(1))
        val figure = with(density) { (maxWidth * scale).toSp() }
        Column(Modifier.fillMaxWidth(.55f), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(label, color = colors.onSurfaceVariant, fontWeight = FontWeight.Bold, fontSize = body,
                lineHeight = body * 1.3f, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(buildAnnotatedString {
                append(number)
                if (' ' in value) withStyle(SpanStyle(fontSize = body)) { append(" ${value.substringAfter(' ')}") }
            }, style = if (total == null || total == 0L) MaterialTheme.typography.titleMedium.copy(
                fontSize = figure, lineHeight = figure * 1.25f, fontWeight = FontWeight.Bold)
            else FigureStyle.copy(fontSize = figure, lineHeight = figure * 1.18f), maxLines = 1)
            if (total != null) Text(sub, color = colors.onSurfaceVariant, fontSize = body, lineHeight = body * 1.3f)
        }
    }
}

@Composable internal fun ShareLegend(window: String, basis: String, total: Long, slices: List<Share>,
                                      highlight: Share?, queries: Boolean = false, select: (Share?) -> Unit) {
    val denominator = if (queries) "$total 次查询" else "$total B"
    Reading("$window │ 分母 $denominator\n$basis")
    if (total == 0L) Reading("这个时段还没有数据。")
    for (slice in slices) {
        val selected = highlight == slice
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
            .then(if (selected) Modifier.border(1.dp, MaterialTheme.colorScheme.onSurface) else Modifier)
            .selectable(selected, role = Role.Button) { select(if (selected) null else slice) }.padding(6.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Spacer(Modifier.size(9.dp).background(slice.series.color))
            Text(slice.label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
            Reading(if (queries) "${slice.value} 次" else byteLabel(slice.value))
            Text(percent(slice.value, total), style = FigureStyle.copy(fontSize = 13.sp))
        }
    }
}

private fun hourLabel(hour: Int) = hour.toString().padStart(2, '0') + " 时"

private fun Volume.reading() = "合计 $total B / 上传 $up B / 下载 $down B"

@Composable private fun TrafficBar(label: String, axis: String, amount: Volume, peak: Long,
                                   state: Observation, current: Boolean, selected: Boolean, select: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val steel = Series.Steel.color
    val teal = Series.Teal.color
    val source = remember { MutableInteractionSource() }
    val focused by source.collectIsFocusedAsState()
    val description = remember(label, amount, state, current) {
        val reading = when (state) {
            Observation.Sampled -> amount.reading()
            Observation.Future -> "未到"
            Observation.Missing -> "未采样"
        }
        "$label / $reading" + if (current) " / 当前" else ""
    }
    Column(Modifier.widthIn(min = 52.dp).width(IntrinsicSize.Max)
        .selectable(selected, source, indication = null, enabled = state == Observation.Sampled,
            role = Role.RadioButton, onClick = select)
        .clearAndSetSemantics { contentDescription = description }
        .then(if (focused) Modifier.border(2.dp, colors.onSurface) else Modifier).padding(3.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Spacer(Modifier.fillMaxWidth().height(108.dp)
            .then(if (selected) Modifier.border(2.dp, colors.onSurface) else Modifier)
            .drawWithCache {
                val line = 1.dp.toPx()
                val dash = if (state == Observation.Missing) Stroke(line, pathEffect =
                    PathEffect.dashPathEffect(floatArrayOf(4 * line, 4 * line))) else null
                onDrawBehind {
                    when {
                        dash != null -> drawRect(colors.onSurfaceVariant, style = dash)
                        state == Observation.Future -> drawLine(colors.outline, Offset(0f, size.height),
                            Offset(size.width, size.height), line)
                        else -> {
                            drawRect(colors.surfaceVariant)
                            val base = size.height - 2 * line
                            if (amount.total == 0L) drawRect(colors.onSurfaceVariant,
                                Offset(0f, base - 3 * line), Size(size.width, 3 * line))
                            else {
                                val h = ((base - 2 * line) * amount.total.toDouble() / peak).toFloat().coerceAtLeast(2 * line)
                                val upload = when {
                                    amount.up == 0L -> 0f
                                    amount.down == 0L -> h
                                    else -> (h * amount.up.toDouble() / amount.total).toFloat().coerceIn(line, h - line)
                                }
                                drawRect(steel, Offset(0f, base - h), Size(size.width, upload))
                                drawRect(teal, Offset(0f, base - (h - upload)), Size(size.width, h - upload))
                            }
                        }
                    }
                }
            })
        Text(axis, Modifier.fillMaxWidth().then(if (current) Modifier.signalPlate() else Modifier)
            .padding(horizontal = 6.dp, vertical = 3.dp), textAlign = TextAlign.Center,
            style = FigureStyle.copy(fontSize = 13.sp, lineHeight = 18.sp),
            color = if (current) CommandInk else colors.onSurface)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable private fun TrafficBars(daily: DailyTraffic, week: Boolean) {
    val days = daily.days
    val hours = daily.hourly
    if (week && days.isEmpty()) {
        Reading("每天 / 未采样，近 7 天没有记录。")
        return
    }
    val peak = remember(hours, days, week) {
        if (week) days.maxOf { it.bytes.total } else hours.maxOf { it.total }
    }
    val current = if (week) days.indexOfLast { it.date == daily.date } else daily.sampling.current
    if (week) {
        // Wrap the entire date count, never the final unit alone at large font scales.
        FlowRow(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("每天 / 合计 ${byteLabel(days.sumOf { it.bytes.total })}", fontWeight = FontWeight.Bold)
            Text("已记录 ${days.size} 天", color = TitleInk.Requests.color, fontWeight = FontWeight.Bold)
        }
    } else {
        val summary = when {
            peak > 0 -> "每小时 / 最高 ${hourLabel(hours.indexOfFirst { it.total == peak })} ${byteLabel(peak)}"
            hours.indices.any { daily.sampling.observation(it, hours[it]) == Observation.Sampled } -> "每小时 / 统计时段内暂无流量"
            else -> "每小时 / 未采样"
        }
        Text(summary, fontWeight = FontWeight.Bold)
        Reading("左右滑动查看时段。虚线框为未采样，短横线为未到，实心底线为实测零。")
    }
    var selected by remember { mutableStateOf<Long?>(null) }
    val count = if (week) days.size else hours.size
    fun slot(i: Int) = if (week) days[i].date.toEpochDay() else i.toLong()
    fun label(i: Int) = if (week) days[i].date.toString() else hourLabel(i)
    fun value(i: Int) = if (week) days[i].bytes else hours[i]
    fun state(i: Int) = if (week) Observation.Sampled else daily.sampling.observation(i, hours[i])
    val anchor = current?.takeIf { it >= 0 } ?: if (week) days.lastIndex else hours.indexOfFirst { it.total == peak }
    LazyRow(Modifier.fillMaxWidth().selectableGroup(), state = rememberLazyListState((anchor - 2).coerceAtLeast(0))) {
        items(count, key = { slot(it) }) { i ->
            val title = label(i)
            TrafficBar(title, if (week) title.takeLast(5) else title.take(2), value(i), peak,
                state(i), current == i, selected == slot(i)) { selected = slot(i) }
        }
    }
    selected?.let { key ->
        val index = if (week) days.indexOfFirst { it.date.toEpochDay() == key } else key.toInt()
        if (index < 0 || state(index) != Observation.Sampled) SideEffect { selected = null }
        else {
            val title = label(index)
            val amount = value(index)
            val reading = "$title / ${amount.reading()}"
            val upload = TitleInk.Rules.color
            val download = TitleInk.Requests.color
            Text(buildAnnotatedString {
                append("$title / 合计 ")
                val figure = FigureStyle.copy(fontSize = 15.sp).toSpanStyle()
                withStyle(figure) { append(byteLabel(amount.total)) }
                append("\n上传 ")
                withStyle(figure.copy(color = upload)) { append("${amount.up} B") }
                append("\n下载 ")
                withStyle(figure.copy(color = download)) { append("${amount.down} B") }
            }, Modifier.clearAndSetSemantics { contentDescription = "已选 $reading"; liveRegion = LiveRegionMode.Polite })
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable private fun TrafficHistory(daily: DailyTraffic) {
    var week by rememberSaveable { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    val teal = Series.Teal.color
    val steel = Series.Steel.color
    val columns = if (LocalDensity.current.fontScale > 1.2f) 2 else 3
    for (row in daily.days.chunked(columns)) {
        Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            for (day in row) {
                val current = day.date == daily.date
                val ink = if (current) CommandText else colors.onSurface
                Column(Modifier.weight(1f).fillMaxHeight().background(if (current) colors.inverseSurface else colors.surfaceVariant)) {
                    HorizontalDivider(thickness = 4.dp, color = if (current) teal else colors.outlineVariant)
                    Text(day.date.toString().takeLast(5), Modifier.padding(6.dp), color = ink, fontWeight = FontWeight.Bold)
                    Text(byteLabel(day.bytes.total), Modifier.align(Alignment.End).padding(6.dp), color = ink,
                        style = FigureStyle.copy(fontSize = 14.sp))
                }
            }
            repeat(columns - row.size) { Spacer(Modifier.weight(1f)) }
        }
    }
    val bytes = daily.bytes
    Text(buildAnnotatedString {
        append("今日 ")
        withStyle(FigureStyle.toSpanStyle()) { append(byteLabel(bytes.total)) }
    }, style = MaterialTheme.typography.titleMedium)
    Canvas(Modifier.fillMaxWidth().height(12.dp)) {
        drawRect(if (bytes.total > 0) teal else colors.surfaceVariant)
        if (bytes.up > 0) drawRect(steel, size = Size(size.width * (bytes.up.toDouble() / bytes.total).toFloat(), size.height))
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Spacer(Modifier.size(9.dp).background(steel)); Text("上传 ${byteLabel(bytes.up)}", color = TitleInk.Rules.color)
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Spacer(Modifier.size(9.dp).background(teal)); Text("下载 ${byteLabel(bytes.down)}", color = TitleInk.Requests.color)
        }
    }
    Segments(listOf("今日", "近 7 天"), if (week) 1 else 0) { week = it == 1 }
    key(daily.date, week) { TrafficBars(daily, week) }
}

@Composable internal fun TrafficDetails(daily: DailyTraffic, snapshot: JSONObject, dismiss: () -> Unit) {
    var policy by remember(daily.date) { mutableStateOf<String?>(null) }
    var exit by remember(daily.date) { mutableStateOf<String?>(null) }
    val selectedPolicy = daily.policies.find { it.label == policy }
    val selectedExit = daily.exits.find { it.label == exit }
    val total = daily.bytes.total
    val nodes = snapshot.optJSONObject("nodes")
    val sample = snapshot.countValue("sampled_unix_ms")
    val verified = remember(nodes, sample) {
        nodes?.let { all -> all.keys().asSequence().count { name -> all.getJSONObject(name).exitState(sample) == ExitState.Verified } }
    }
    Dialog(onDismissRequest = dismiss, properties = DialogProperties(usePlatformDefaultWidth = false, securePolicy = SecureFlagPolicy.SecureOn)) {
        Column(Modifier.widthIn(max = 536.dp).fillMaxSize().background(MaterialTheme.colorScheme.background).safeDrawingPadding().padding(12.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("// TRAFFIC", Modifier.weight(1f), style = EyebrowStyle, color = TitleInk.Requests.color)
                Pill("关闭流量详情", small = true, description = "关闭流量详情", onClick = dismiss)
            }
            Column(Modifier.weight(1f).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Panel("流量详情") {
                    Reading(daily.window)
                    if (snapshot.capabilities.trafficHistory) TrafficHistory(daily)
                    else Reading("今日 ${byteLabel(total)} / 上传 ${byteLabel(daily.bytes.up)} / 下载 ${byteLabel(daily.bytes.down)}")
                }
                Panel("今日按策略", "POLICY", TitleInk.Policies) {
                    ShareDial(Modifier.size(172.dp).align(Alignment.CenterHorizontally), "流量", byteLabel(total), "今日，按字节", total, daily.policies, selectedPolicy)
                    ShareLegend(daily.window, "按字节计，上传加下载", total, daily.policies, selectedPolicy) { policy = it?.label }
                    Text("按节点", color = TitleInk.Nodes.color, fontWeight = FontWeight.Bold)
                    Reading("今日流量最多的 ${minOf(5, daily.nodes.size)} 个 / 分母 $total B")
                    for (node in daily.nodes.take(5)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(node.label, Modifier.weight(1f), fontSize = 13.sp)
                            Box(Modifier.weight(1f).height(6.dp).background(MaterialTheme.colorScheme.surfaceVariant)) {
                                Spacer(Modifier.fillMaxHeight().fillMaxWidth(node.value.toFloat() / daily.nodes.first().value).background(node.series.color))
                            }
                            Reading("${byteLabel(node.value)} / ${percent(node.value, total)}")
                        }
                    }
                }
                Panel("今日按出口", "MEASURED EXITS", TitleInk.Trace) {
                    ShareDial(Modifier.size(190.dp).align(Alignment.CenterHorizontally), "实测出口", "${daily.exits.count { !it.unconfirmed }} 个地区",
                        if (verified == null) "核验未采样" else "IP 已核验 $verified / ${nodes?.length()}", total, daily.exits, selectedExit)
                    ShareLegend(daily.window, "按字节计；没有实测出口的流量计入“出口未确认”", total, daily.exits, selectedExit) { exit = it?.label }
                }
            }
        }
    }
}
