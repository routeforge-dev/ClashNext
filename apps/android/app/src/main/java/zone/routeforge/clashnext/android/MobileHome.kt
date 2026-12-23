package zone.routeforge.clashnext.android

import android.graphics.Paint
import android.graphics.Rect
import android.graphics.Typeface
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Locale
import org.json.JSONObject

private val dateFormat = DateTimeFormatter.ofPattern("yyyy.MM.dd", Locale.ROOT)
private val units = listOf("B", "KB", "MB", "GB", "TB", "PB", "EB")
internal fun byteLabel(bytes: Long): String {
    var amount = bytes.toDouble()
    var unit = 0
    while (amount >= 1000) { amount /= 1000; unit++ }
    if (unit == 0) return "$bytes B"
    val format = if (amount >= 100) "%.0f" else if (amount >= 10) "%.1f" else "%.2f"
    return "${String.format(Locale.ROOT, format, amount)} ${units[unit]}"
}

// Runtime v2/v3 provides connection-lifetime counters, not daily or per-policy bytes.
internal class SessionBytes private constructor(val up: Long, val down: Long) {
    val total = up + down
    companion object {
        fun read(traffic: JSONObject?): SessionBytes? {
            val up = traffic?.countValue("bytes_uploaded") ?: return null
            val down = traffic.countValue("bytes_downloaded") ?: return null
            if (up > Long.MAX_VALUE - down || up + down == 0L) return null
            return SessionBytes(up, down)
        }
    }
}

@Composable private fun TerminalMark(modifier: Modifier) {
    val ink = MaterialTheme.colorScheme.onSurface.toArgb()
    // Fit the actual CJK ink bounds rather than the fallback font's ascent and line padding.
    Spacer(modifier.semantics { contentDescription = "便携终端"; heading() }.drawWithCache {
        val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            typeface = Typeface.create(Typeface.DEFAULT, 900, false)
            textSize = size.width / 2
            color = ink
            strokeWidth = 1.5.dp.toPx()
            strokeJoin = Paint.Join.MITER
        }
        val solid = Rect().also { paint.getTextBounds("便携", 0, 2, it) }
        val hollow = Rect().also { paint.getTextBounds("终端", 0, 2, it) }
        onDrawBehind {
            val canvas = drawContext.canvas.nativeCanvas
            fun line(label: String, rect: Rect, y: Float, style: Paint.Style) {
                canvas.save()
                canvas.translate(2.dp.toPx(), y)
                canvas.scale((size.width - 4.dp.toPx()) / rect.width().coerceAtLeast(1), size.height * .465f / rect.height().coerceAtLeast(1))
                paint.style = style
                canvas.drawText(label, -rect.left.toFloat(), -rect.top.toFloat(), paint)
                canvas.restore()
            }
            line("便携", solid, size.height * .018f, Paint.Style.FILL)
            line("终端", hollow, size.height * .518f, Paint.Style.STROKE)
        }
    })
}

private enum class Transfer(val label: String, val series: Series) {
    Down("下载", Series.Teal), Up("上传", Series.Steel);

    fun amount(bytes: SessionBytes) = if (this == Down) bytes.down else bytes.up
}

private fun percent(n: Long, total: Long) = String.format(Locale.ROOT, "%.1f%%", 100.0 * n / total)

@Composable private fun TrafficDial(bytes: SessionBytes?, highlighted: Transfer?, modifier: Modifier, expand: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val active = if (bytes == null) null else highlighted
    val up = Transfer.Up.series.color.copy(alpha = if (active == Transfer.Down) .25f else 1f)
    val down = Transfer.Down.series.color.copy(alpha = if (active == Transfer.Up) .25f else 1f)
    val amount = bytes?.let { byteLabel(active?.amount(it) ?: it.total) } ?: "未采样"
    val title = active?.label ?: "流量"
    val caption = if (active == null || bytes == null) "本次，按字节" else "占 ${percent(active.amount(bytes), bytes.total)}"
    BoxWithConstraints(modifier.clickable(role = Role.Button, onClickLabel = "流量图例", onClick = expand)
        .clearAndSetSemantics { contentDescription = "$title / $amount / $caption" }, contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val unit = size.minDimension / 200
            drawCircle(colors.surfaceVariant, 76 * unit, style = Stroke(6 * unit))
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
            if (bytes != null) {
                val split = (360.0 * bytes.down / bytes.total).toFloat()
                val inset = Offset(24 * unit, 24 * unit)
                val diameter = Size(152 * unit, 152 * unit)
                val stroke = Stroke(6 * unit)
                if (split > 2.2f) drawArc(down, -88.9f, split - 2.2f, false, inset, diameter, style = stroke)
                if (360f - split > 2.2f) drawArc(up, split - 88.9f, 360f - split - 2.2f, false, inset, diameter, style = stroke)
            }
        }
        val density = LocalDensity.current
        // The dial is a fixed-ratio graphic. Its complete, scalable text equivalent is in the legend.
        val body = with(density) { (maxWidth * .059f).toSp() }
        val figure = with(density) { (maxWidth * if (bytes == null) .12f else .145f).toSp() }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(title, color = colors.onSurfaceVariant, fontWeight = FontWeight.Bold, fontSize = body, lineHeight = body * 1.3f)
            Text(buildAnnotatedString {
                append(amount.substringBefore(' '))
                if (bytes != null) withStyle(SpanStyle(fontSize = body)) { append(" ${amount.substringAfter(' ')}") }
            }, style = FigureStyle.copy(fontSize = figure, lineHeight = figure * 1.18f))
            Text(caption, color = colors.onSurfaceVariant, fontSize = body, lineHeight = body * 1.3f)
        }
    }
}

@Composable private fun SessionLegend(bytes: SessionBytes?, counts: JSONObject?, expanded: Boolean, toggle: () -> Unit,
                                      highlighted: Transfer?, select: (Transfer?) -> Unit) {
    val values = remember(counts) { classifiedCounts(counts) }
    val description = if (bytes == null) "本次流量 / 未采样" else "本次流量　↑ ${byteLabel(bytes.up)}　↓ ${byteLabel(bytes.down)}"
    val distribution = if (values == null) "本次连接分布 / 未采样" else "本次连接分布 / 已分类 ${values.sum()} 次"
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(role = Role.Button, onClick = toggle)
        .clearAndSetSemantics { contentDescription = "$description，$distribution"; stateDescription = if (expanded) "已展开" else "已收起" },
        horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
        val ink = MaterialTheme.colorScheme.onSurfaceVariant
        Canvas(Modifier.size(8.dp)) {
            rotate(if (expanded) 90f else 0f) {
                drawPath(androidx.compose.ui.graphics.Path().apply {
                    moveTo(0f, 0f); lineTo(size.width, center.y); lineTo(0f, size.height); close()
                }, ink)
            }
        }
        Text(description, style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"), color = ink)
    }
    if (!expanded) return
    Column(Modifier.fillMaxWidth().padding(bottom = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (bytes != null) {
            Reading("本次流量 / 分母 ${bytes.total} B / 上传与下载按字节计")
            Row(Modifier.fillMaxWidth().selectableGroup()) {
                Transfer.entries.forEach { item ->
                    val selected = highlighted == item
                    Row(Modifier.weight(1f).heightIn(min = 48.dp)
                        .then(if (selected) Modifier.border(1.dp, MaterialTheme.colorScheme.onSurface) else Modifier)
                        .selectable(selected, role = Role.RadioButton) { select(if (selected) null else item) }.padding(6.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        Spacer(Modifier.size(9.dp).background(item.series.color))
                        Reading("${item.label} ${percent(item.amount(bytes), bytes.total)}")
                    }
                }
            }
        }
        Reading(distribution)
        if (values != null) {
            val total = values.sum()
            listOf("直连", "代理", "拒绝").forEachIndexed { i, label ->
                Reading("$label / ${values[i]} 次 / ${percent(values[i], total)}")
            }
        }
    }
}

@Composable private fun ConnectionSwitch(inspector: ProfileInspector, vpn: VpnState, local: Boolean,
                                          modifier: Modifier, connect: () -> Unit, disconnect: () -> Unit) {
    val failed = vpn.phase == Phase.Offline && vpn.note.isNotEmpty()
    val description = when {
        local && failed -> "重试 启动本地端口"
        local && vpn.phase == Phase.Offline -> "启动本地端口"
        local -> "停止本地端口"
        failed -> "重试 连接 VPN"
        vpn.phase == Phase.Offline -> "连接 VPN"
        else -> "断开 VPN"
    }
    val label = when (vpn.phase) {
        Phase.Offline -> if (failed) "重试连接" else if (local) "启动端口" else "连接"
        Phase.Starting -> "取消连接"
        Phase.Live -> if (local) "停止端口" else "断开连接"
        Phase.Stopping -> "正在断开…"
    }
    val enabled = when (vpn.phase) {
        Phase.Offline -> inspector.connectableProfile != null
        Phase.Live, Phase.Starting -> true
        Phase.Stopping -> false
    }
    var confirming by remember(vpn.sessionId, vpn.phase) { mutableStateOf(false) }
    Pill(label, modifier, enabled, primary = true, description = if (vpn.phase == Phase.Starting) label else description) {
        when (vpn.phase) {
            Phase.Offline -> connect()
            Phase.Starting -> disconnect()
            Phase.Live -> confirming = true
            Phase.Stopping -> Unit
        }
    }
    if (confirming) Dialog(onDismissRequest = { confirming = false }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface).verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 20.dp), horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(if (local) "是否停止本地端口？" else "是否断开连接？", fontWeight = FontWeight.Bold, fontSize = 17.sp)
            Reading(if (local) "停止后，本机代理不再监听端口。" else "断开后，流量不再经过 ClashNext。")
            Row(Modifier.widthIn(max = 412.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Pill("取消", Modifier.weight(1f)) { confirming = false }
                Pill(label, Modifier.weight(1f), primary = true) { confirming = false; disconnect() }
            }
        }
    }
}

@Composable private fun Shortcut(icon: MobileIcon, title: String, value: Long?, series: Series, modifier: Modifier,
                                 accessibleTitle: String = title, unavailable: String = "未采样", onClick: () -> Unit) {
    val color = series.color
    val colors = MaterialTheme.colorScheme
    val count = remember(value, unavailable) { value?.let { String.format(Locale.ROOT, "%,d", it) } ?: unavailable }
    BoxWithConstraints(modifier.background(colors.surface).heightIn(min = 48.dp)
        .drawBehind { drawLine(color, Offset(0f, size.height - 1.5.dp.toPx()), Offset(size.width, size.height - 1.5.dp.toPx()), 3.dp.toPx()) }
        .clickable(role = Role.Button, onClick = onClick)
        .clearAndSetSemantics { contentDescription = "$accessibleTitle / ${value ?: unavailable}" }
        .padding(horizontal = 6.dp, vertical = 6.dp), contentAlignment = Alignment.CenterStart) {
        val stacked = maxWidth.value < 30 + (title.length * 13 + count.length * if (value == null) 13 else 12) * LocalDensity.current.fontScale
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.End) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Glyph(icon)
                Text(title, Modifier.weight(1f), fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold)
                if (!stacked) ShortcutCount(count, value != null)
            }
            if (stacked) ShortcutCount(count, value != null)
        }
    }
}

@Composable private fun ShortcutCount(value: String, sampled: Boolean) {
    Text(value, textAlign = TextAlign.End, style = if (sampled) FigureStyle else MaterialTheme.typography.bodySmall,
        color = if (sampled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant)
}

internal enum class PolicySection(val title: String) { Groups("策略组"), Nodes("节点"), Rules("规则"), Dns("DNS") }
internal val modeNames = listOf("规则", "全局", "直连")

@Composable private fun HomeMode(inspector: ProfileInspector, vpn: VpnState, command: (Command) -> Unit) {
    val offline = vpn.phase == Phase.Offline
    val profile = inspector.profile
    val settings = inspector.runtimeSettings
    val next by produceState<String?>(null, offline, profile, settings) {
        value = null
        if (offline) {
            inspector.refreshSettings()
            value = inspector.offlineMode()
        }
    }
    val current = if (offline) next else vpn.liveMode
    val enabled = if (offline) inspector.canChooseTakeover && settings != null else vpn.phase == Phase.Live && !inspector.busy
    Segments(modeNames, routingModes.indexOf(current), enabled) { i ->
        if (offline) inspector.previewMode(routingModes[i]) else command(Command.Mode(i))
    }
    if (offline && inspector.settingsFeedback.isNotEmpty()) Reading(inspector.settingsFeedback)
}

@Composable private fun CurrentPolicy(vpn: VpnState, profile: Profile?, open: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val snapshot = vpn.snapshot
    val group = snapshot?.optJSONArray("group_order")?.optString(0)?.takeIf { it.isNotBlank() }
    val groups = snapshot?.optJSONObject("groups")
    val member = if (group == null) null else groups?.optJSONObject(group)?.opt("now") as? String
    val mode = if (snapshot == null) "未运行" else vpn.liveMode ?: "未采样"
    Column(Modifier.fillMaxWidth().background(colors.surface).clickable(role = Role.Button, onClick = open).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Text("// CURRENT POLICY / 当前策略", style = EyebrowStyle, color = colors.onSurfaceVariant)
        val chain = when {
            profile == null -> "还没有配置"
            mode == "direct" -> "直连 › DIRECT"
            group == null -> "未采样"
            else -> buildList<String> {
                add(group)
                var next = member
                while (!next.isNullOrBlank() && size <= 32 && next !in this) {
                    add(next)
                    next = groups?.optJSONObject(next)?.opt("now") as? String
                }
                if (size == 1) add("未采样")
            }.joinToString(" › ")
        }
        val label = if (group != null && mode != "direct") Modifier.clearAndSetSemantics {
            contentDescription = "策略组 $group / 当前成员 ${member?.takeIf { it.isNotBlank() } ?: "未采样"} / $chain"
        } else Modifier
        Text(chain, label, fontSize = 17.sp, lineHeight = 23.sp, fontWeight = FontWeight.Bold)
        Reading("路由模式 / $mode")
        if (group != null) {
            val node = if (mode == "direct") null else snapshot?.resolvedNode(group)
            if (node != null) {
                Reading("握手 ${node.latency("handshake_rtt_ms")} │ 端到端探测 ${node.latency("probe_rtt_ms")} │ EWMA ${node.latency("ewma_rtt_ms")}")
                val hops = node.optJSONObject("path")?.countValue("hops")
                Reading(if (hops == null) "路径 / 未探测" else "路径 / $hops 跳")
                Reading(node.exitLabel())
            }
        }
    }
}

@Composable internal fun MobileHome(inspector: ProfileInspector, vpn: VpnState, connect: () -> Unit, disconnect: () -> Unit,
                                    command: (Command) -> Unit, profilePage: () -> Unit, policyPage: (PolicySection) -> Unit,
                                    requests: () -> Unit, subscriptions: () -> Unit, tools: () -> Unit) {
    val snapshot = vpn.snapshot
    val traffic = snapshot?.optJSONObject("traffic")
    val counts = snapshot?.optJSONObject("counts")
    val bytes = remember(traffic) { SessionBytes.read(traffic) }
    val profile = Tunnel.session?.profile ?: inspector.profile
    val local = Tunnel.session?.local ?: inspector.localOnly
    val status = connectionStatus(vpn)
    var choose by remember { mutableStateOf(false) }
    var legend by rememberSaveable(vpn.sessionId) { mutableStateOf(false) }
    var highlighted by remember(vpn.sessionId, legend) { mutableStateOf<Transfer?>(null) }
    val colors = MaterialTheme.colorScheme
    val date = LocalDate.now()
    Text(remember(date) { "// PORTABLE TERMINAL / ${date.format(dateFormat)}" }, style = EyebrowStyle, color = colors.onSurfaceVariant)
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        Row(Modifier.widthIn(max = 504.dp).fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TerminalMark(Modifier.weight(1f).aspectRatio(1f))
            TrafficDial(bytes, highlighted, Modifier.weight(1f).aspectRatio(1f)) { legend = !legend }
        }
        Row(Modifier.widthIn(max = 504.dp).fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f).heightIn(min = 48.dp).clickable(role = Role.Button, onClickLabel = "切换接管方式") { choose = true }
                .clearAndSetSemantics {
                    val phase = if (local) vpn.phase.label.replace("VPN", "本地端口") else vpn.phase.label
                    contentDescription = "$phase / ${status.label} / ${if (local) "仅本地端口" else "增强模式 TUN"}"
                    liveRegion = LiveRegionMode.Polite
                }, verticalArrangement = Arrangement.Center) {
                val state: @Composable () -> Unit = {
                    Text(status.label, fontWeight = FontWeight.Bold, fontSize = 14.sp, lineHeight = 19.sp)
                }
                val scope: @Composable () -> Unit = {
                    Text(if (local) "仅本地端口" else "增强模式 TUN", Modifier.border(1.dp, colors.onSurface).padding(horizontal = 5.dp, vertical = 2.dp),
                        fontSize = 10.5.sp, lineHeight = 15.sp)
                }
                if (LocalDensity.current.fontScale > 1.15f) { state(); scope() }
                else Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) { state(); scope() }
            }
            ConnectionSwitch(inspector, vpn, local, Modifier.weight(1f), connect, disconnect)
        }
    }
    if (choose) Dialog(onDismissRequest = { choose = false }) {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Panel("接管方式", "TAKEOVER") {
                TakeoverChoices(inspector, vpn) { choose = false }
                Action("取消") { choose = false }
            }
        }
    }
    if (vpn.note.isNotEmpty()) Text(if (status.failed) "连接失败：${vpn.note}" else vpn.note,
        Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    vpn.prompt?.let { Text(it.detail, Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
    if (inspector.takeoverFeedback.isNotEmpty()) Text(inspector.takeoverFeedback)
    if (profile == null) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("还没有配置，先导入一个才能连接。", Modifier.weight(1f), fontSize = 13.sp)
            TextButton(onClick = profilePage) { Text("去导入", Modifier.clearAndSetSemantics { contentDescription = "导入配置" }) }
        }
    } else if (vpn.phase == Phase.Offline && (inspector.comparison != null || profile.sampleOnly || inspector.draft != null)) {
        Text(inspector.feedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    }
    HorizontalDivider(color = colors.outlineVariant)
    Column(Modifier.fillMaxWidth()) {
        val source = inspector.subscriptions.sources.find { it.id == profile?.sourceId }
        val title = when {
            profile == null -> "无配置"
            source != null -> source.title
            profile.sampleOnly -> "示例配置"
            profile.managedRevision != null -> "托管副本"
            else -> profileFormats[profile.format]
        }
        val since = Tunnel.session?.verifiedAt
        val name = if (vpn.phase != Phase.Live || since == null) title else {
            val minutes = (android.os.SystemClock.elapsedRealtime() - since) / 60_000
            val elapsed = when {
                minutes == 0L -> "不足 1 分钟"
                minutes < 60 -> "$minutes 分"
                else -> "${minutes / 60} 小时 ${minutes % 60} 分"
            }
            "$title · $elapsed"
        }
        val address = snapshot?.optJSONObject("takeover")?.opt("listen_addr") as? String
        if (local) Reading(if (address.isNullOrBlank()) "仅前台运行 / 不接管系统流量" else "HTTP / SOCKS5 · $address")
        val up = traffic?.countValue("up_bps")
        val down = traffic?.countValue("down_bps")
        val rates = if (up == null || down == null) "速率 / 未采样" else "↑ ${byteLabel(up)}/s   ↓ ${byteLabel(down)}/s"
        val rateStyle = FigureStyle.copy(fontSize = 13.sp, lineHeight = 19.sp)
        if (LocalDensity.current.fontScale > 1.25f) {
            Text(name, fontSize = 13.sp, lineHeight = 19.sp)
            Text(rates, style = rateStyle)
        } else Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(name, Modifier.weight(1f), fontSize = 13.sp, lineHeight = 19.sp)
            Text(rates, style = rateStyle)
        }
        SessionLegend(bytes, counts, legend, { legend = !legend }, highlighted) { highlighted = it }
    }
    val groups = snapshot?.optJSONArray("group_order")?.length()?.toLong() ?: profile?.counts?.countValue("groups")
    val rules = snapshot?.countValue("rule_count") ?: profile?.counts?.countValue("rules")
    val nodes = snapshot?.optJSONObject("nodes")?.length()?.toLong() ?: profile?.counts?.countValue("nodes")
    val library = inspector.subscriptions
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Shortcut(MobileIcon.Policies, "策略组", groups, Series.Steel, Modifier.weight(1f)) { policyPage(PolicySection.Groups) }
            Shortcut(MobileIcon.Requests, "活动请求", counts?.countValue("active_connections"), Series.Teal, Modifier.weight(1f), "活跃连接", onClick = requests)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Shortcut(MobileIcon.Rules, "规则", rules, Series.Sand, Modifier.weight(1f)) { policyPage(PolicySection.Rules) }
            Shortcut(MobileIcon.Dns, "今日 DNS", null, Series.Magenta, Modifier.weight(1f)) { policyPage(PolicySection.Dns) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Shortcut(MobileIcon.Nodes, "节点", nodes, Series.Orange, Modifier.weight(1f)) { policyPage(PolicySection.Nodes) }
            Shortcut(MobileIcon.Subscriptions, "订阅", if (library.ready) library.sources.size.toLong() else null,
                Series.Violet, Modifier.weight(1f), unavailable = "未读取", onClick = subscriptions)
        }
    }
    HomeMode(inspector, vpn, command)
    CurrentPolicy(vpn, profile) { policyPage(PolicySection.Groups) }
    if (profile != null) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("// ROUTE EXPLAIN", style = EyebrowStyle, color = colors.onSurfaceVariant)
                Text("这条请求怎么走", fontWeight = FontWeight.Bold)
            }
            TextButton(onClick = tools) { Text("追踪其他地址") }
        }
        val trace = vpn.observed
        if (trace != null) Reading(trace) else TextButton(onClick = requests) { Text("从请求中选择连接，查看实际链路") }
    }
}
