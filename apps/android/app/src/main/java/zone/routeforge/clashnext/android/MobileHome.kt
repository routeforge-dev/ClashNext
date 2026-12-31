package zone.routeforge.clashnext.android

import android.graphics.Paint
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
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
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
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

// The session breakdown is independent of local-day totals, which include closed routes.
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
    val resources = LocalContext.current.resources
    val face = remember(resources) { resources.getFont(R.font.clashnext_display) }
    // The shared face has a 0.88 em ascent and already contains the hollow lower row.
    Spacer(modifier.semantics { contentDescription = "便携终端"; heading() }.drawWithCache {
        val em = size.minDimension / 2
        val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.SUBPIXEL_TEXT_FLAG).apply {
            typeface = face
            textSize = em
            color = ink
        }
        onDrawBehind {
            drawContext.canvas.nativeCanvas.apply {
                drawText("便携", 0f, em * .88f, paint)
                drawText("终端", 0f, em * 1.88f, paint)
            }
        }
    })
}

private enum class Transfer(val label: String, val series: Series) {
    Down("下载", Series.Teal), Up("上传", Series.Steel);

    fun amount(bytes: SessionBytes) = if (this == Down) bytes.down else bytes.up
}

@Composable private fun TrafficLegend(daily: DailyTraffic?, bytes: SessionBytes?, counts: JSONObject?, expanded: Boolean,
                                      toggle: () -> Unit, highlighted: Share?, select: (Share?) -> Unit, details: () -> Unit) {
    val values = remember(counts) { classifiedCounts(counts) }
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    val description = if (daily == null) buildAnnotatedString {
        append("今日策略流量")
        withStyle(SpanStyle(color = muted)) { append(" / 未采样") }
    } else directionalReading(byteLabel(daily.bytes.up), byteLabel(daily.bytes.down), prefix = "今日策略流量　", separator = "　")
    val distribution = if (values == null) "本次连接分布 / 未采样" else "本次连接分布 / 已分类 ${values.sum()} 次"
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(role = Role.Button, onClick = toggle)
        .clearAndSetSemantics { contentDescription = "$description，$distribution"; stateDescription = if (expanded) "已展开" else "已收起" },
        horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
        Canvas(Modifier.size(8.dp)) {
            rotate(if (expanded) 90f else 0f) {
                drawPath(androidx.compose.ui.graphics.Path().apply {
                    moveTo(0f, 0f); lineTo(size.width, center.y); lineTo(0f, size.height); close()
                }, muted)
            }
        }
        Text(description, style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp, lineHeight = 19.sp,
            fontFeatureSettings = "tnum"), color = TitleInk.Policies.color)
    }
    if (!expanded) return
    Column(Modifier.fillMaxWidth().padding(bottom = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (daily != null) {
            Pill("流量详情", small = true, description = "流量详情", onClick = details)
            ShareLegend(daily.window, "按字节计，上传加下载", daily.bytes.total, daily.policies, highlighted, select = select)
        }
        var direction by remember { mutableStateOf<Transfer?>(null) }
        if (bytes != null) {
            Reading("本次流量 / 分母 ${bytes.total} B / 上传与下载按字节计")
            Row(Modifier.fillMaxWidth().selectableGroup()) {
                Transfer.entries.forEach { item ->
                    val selected = direction == item
                    Row(Modifier.weight(1f).heightIn(min = 48.dp)
                        .then(if (selected) Modifier.border(1.dp, MaterialTheme.colorScheme.onSurface) else Modifier)
                        .selectable(selected, role = Role.RadioButton) { direction = if (selected) null else item }.padding(6.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        Spacer(Modifier.size(9.dp).background(item.series.color))
                        Reading("${item.label} ${percent(item.amount(bytes), bytes.total)}")
                    }
                }
            }
            direction?.let { Reading("${it.label} / ${it.amount(bytes)} B / 占 ${percent(it.amount(bytes), bytes.total)}") }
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
    if (confirming) DisconnectConfirmation(local, dismiss = { confirming = false }) {
        confirming = false
        disconnect()
    }
}

@Composable internal fun DisconnectConfirmation(local: Boolean, dismiss: () -> Unit, disconnect: () -> Unit) {
    Dialog(onDismissRequest = dismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface).verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 20.dp), horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(if (local) "是否停止本地端口？" else "是否断开连接？", Modifier.semantics { heading() },
                fontWeight = FontWeight.Bold, fontSize = 17.sp)
            Reading(if (local) "停止后，本机代理不再监听端口。" else "断开后，流量不再经过 ClashNext。")
            Row(Modifier.widthIn(max = 412.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Pill("取消", Modifier.weight(1f), onClick = dismiss)
                Pill(if (local) "停止端口" else "断开连接", Modifier.weight(1f), primary = true, onClick = disconnect)
            }
        }
    }
}

@Composable private fun RowScope.Shortcut(icon: MobileIcon, title: String, value: Long?, series: Series, width: Dp,
                                 unavailable: String = "未采样", onClick: () -> Unit) {
    val color = series.color
    val colors = MaterialTheme.colorScheme
    val count = remember(value, unavailable) { value?.let { String.format(Locale.ROOT, "%,d", it) } ?: unavailable }
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val ink = if (focused) CommandInk else icon.ink.color
    val countInk = when { focused -> CommandInk; value == null -> colors.onSurfaceVariant; else -> colors.onSurface }
    Box(Modifier.weight(1f).fillMaxHeight().heightIn(min = 48.dp)
        .then(if (focused) Modifier.signalPlate() else Modifier.background(colors.surface))
        .drawBehind { drawLine(color, Offset(0f, size.height - 1.5.dp.toPx()), Offset(size.width, size.height - 1.5.dp.toPx()), 3.dp.toPx()) }
        .clickable(interaction, indication = androidx.compose.foundation.LocalIndication.current, role = Role.Button, onClick = onClick)
        .clearAndSetSemantics { contentDescription = "$title / ${value ?: unavailable}" }
        .padding(horizontal = 6.dp, vertical = 6.dp), contentAlignment = Alignment.CenterStart) {
        val textWidth = maxOf(60, icon.english.length * 8) + count.length * if (value == null) 13 else 12
        val stacked = width.value < 40 + textWidth * LocalDensity.current.fontScale
        val countLabel: @Composable () -> Unit = {
            Text(count, textAlign = TextAlign.End, color = countInk,
                style = if (value != null) FigureStyle else MaterialTheme.typography.bodySmall)
        }
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.End) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Glyph(icon, ink)
                Column(Modifier.weight(1f)) {
                    Text(icon.english, color = ink, style = EyebrowStyle.copy(fontSize = 9.5.sp, lineHeight = 13.sp, letterSpacing = .35.sp))
                    Text(title, color = ink, fontSize = 14.sp, lineHeight = 19.sp, fontWeight = FontWeight.Bold)
                }
                if (!stacked) countLabel()
            }
            if (stacked) countLabel()
        }
    }
}

internal enum class PolicySection(val title: String) {
    Groups("策略组"), Nodes("节点"), Rules("规则"), Dns("DNS")
}

@Composable private fun HomeMode(inspector: ProfileInspector, vpn: VpnState, command: (Command) -> Unit,
                                 activeProfile: Profile?, openGroups: () -> Unit) {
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
    CurrentPolicy(vpn, activeProfile, current, openGroups)
}

// The core prepends GLOBAL even when rules decide the route. Only show a
// profile group in rule mode, in the same order as the Policies tab.
internal fun JSONObject.homePolicyGroup(mode: String?): String? {
    val groups = optJSONObject("groups") ?: return null
    if (mode == "global") return "GLOBAL".takeIf { groups.has(it) }
    if (mode != "rule") return null
    if (groups.has("节点选择")) return "节点选择"
    val order = optJSONArray("group_order") ?: return null
    for (index in 0 until order.length()) {
        val name = order.opt(index) as? String ?: continue
        if (name != "GLOBAL" && groups.has(name)) return name
    }
    return null
}

@Composable private fun CurrentPolicy(vpn: VpnState, profile: Profile?, mode: String?, open: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val snapshot = vpn.snapshot?.takeIf { vpn.phase == Phase.Live }
    val groups = snapshot?.optJSONObject("groups")
    val group = if (profile != null) snapshot?.homePolicyGroup(mode) else null
    val direct = profile != null && snapshot != null && mode == "direct"
    val chain = remember(group, groups, direct, profile) {
        when {
            profile == null -> listOf("还没有配置")
            direct -> listOf("直连", "DIRECT")
            group == null -> listOf("未采样")
            else -> buildList<String> {
                add(group)
                while (true) {
                    val selector = groups?.optJSONObject(last()) ?: break
                    val member = selector.opt("now") as? String
                    if (member.isNullOrBlank() || member in this || size > 32) {
                        add("未采样")
                        break
                    }
                    add(member)
                }
            }
        }
    }
    val headline = buildAnnotatedString {
        if (mode == "global" && group != null) append("全局 › ")
        chain.forEachIndexed { i, part ->
            if (i > 0) withStyle(SpanStyle(color = colors.onSurfaceVariant)) { append(" › ") }
            withStyle(SpanStyle(fontWeight = if (i == 0) FontWeight.ExtraBold else FontWeight.Normal)) { append(part) }
        }
    }
    val label = if (group != null) Modifier.clearAndSetSemantics {
        contentDescription = "策略组 $group / 当前成员 ${chain.getOrNull(1) ?: "未采样"} / $headline"
    } else Modifier
    Column(Modifier.fillMaxWidth().background(colors.surface).clickable(role = Role.Button, onClickLabel = "查看策略组", onClick = open)
        .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        PairedLabel("// CURRENT POLICY", "当前策略", TitleInk.Policies)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (group != null || direct) Spacer(Modifier.size(9.dp).background(policySeries(if (direct) "DIRECT" else group).color))
            Text(headline, label, fontSize = 18.sp, lineHeight = 24.sp)
        }
        val modeLabel = when {
            vpn.phase == Phase.Offline -> "未运行" + (mode?.let { " │ 下次连接 / ${modeTitle(it)}" } ?: "")
            mode == "rule" && group != null && group != "节点选择" -> "规则 │ 首个策略组，实际路径以请求为准"
            mode == "rule" -> "规则 │ 实际路径以请求为准"
            else -> modeTitle(mode)
        }
        Reading("路由模式 / $modeLabel")
        if (group != null && snapshot != null) snapshot.resolvedNode(group)?.let { node ->
            NodeMetrics(node)
            val exit = NodeExit(node, snapshot.countValue("sampled_unix_ms"))
            NodeTags(exit)
            Reading(node.pathSummary())
            Reading(exit.label)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun MobileHome(inspector: ProfileInspector, vpn: VpnState, connect: () -> Unit, disconnect: () -> Unit,
                                    command: (Command) -> Unit, profilePage: () -> Unit, policyPage: (PolicySection) -> Unit,
                                    requests: () -> Unit, subscriptions: () -> Unit, tools: () -> Unit) {
    val snapshot = vpn.snapshot
    val traffic = snapshot?.optJSONObject("traffic")
    val counts = snapshot?.optJSONObject("counts")
    val bytes = remember(traffic) { SessionBytes.read(traffic) }
    val daily = remember(snapshot) { DailyTraffic.read(snapshot) }
    val dns = remember(snapshot) { DnsToday.read(snapshot) }
    val profile = Tunnel.session?.profile ?: inspector.profile
    val local = Tunnel.session?.local ?: inspector.localOnly
    val status = connectionStatus(vpn)
    val takeoverLabel = status.scope ?: takeoverTitle(local)
    var choose by remember { mutableStateOf(false) }
    var legend by rememberSaveable(vpn.sessionId) { mutableStateOf(false) }
    var policy by remember(vpn.sessionId, legend, daily?.date) { mutableStateOf<String?>(null) }
    val highlighted = daily?.policies?.find { it.label == policy }
    var details by remember(vpn.sessionId) { mutableStateOf(false) }
    if (details && daily != null && snapshot != null) TrafficDetails(daily, snapshot) { details = false }
    val colors = MaterialTheme.colorScheme
    val date = LocalDate.now()
    Text(remember(date) { "// PORTABLE TERMINAL / ${date.format(dateFormat)}" }, style = EyebrowStyle, color = TitleInk.Requests.color)
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        // At 380/414 dp the two columns have 170/187 dp after the page insets and gutter.
        val half = (maxWidth - 8.dp) / 2
        val mark = when {
            half >= 187.dp -> 184.dp
            half >= 170.dp -> 168.dp
            else -> half.coerceAtMost(152.dp)
        }
        val dial = half.coerceAtMost(172.dp)
        Column {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                TerminalMark(Modifier.size(mark))
                ShareDial(Modifier.size(dial), "流量", daily?.let { byteLabel(it.bytes.total) }.orEmpty(),
                    "今日，按字节", daily?.bytes?.total, daily?.policies.orEmpty(), highlighted) { legend = !legend }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f).heightIn(min = 48.dp).clickable(role = Role.Button, onClickLabel = "切换接管方式") { choose = true }
                    .clearAndSetSemantics {
                        val endpoint = if (local) "本地端口" else "VPN"
                        val phase = when (vpn.phase) {
                            Phase.Offline -> "已停止"
                            Phase.Starting -> "正在启动"
                            Phase.Live -> status.label
                            Phase.Stopping -> "正在断开"
                        }
                        contentDescription = if (status.blocked) "$endpoint / ${status.summary} / $takeoverLabel"
                            else "$endpoint $phase / ${status.label} / $takeoverLabel"
                        liveRegion = LiveRegionMode.Polite
                    }, verticalArrangement = Arrangement.Center) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(status.label, fontWeight = FontWeight.Bold, fontSize = 14.sp, lineHeight = 19.sp)
                        val live = status.scope != null
                        val ink = if (live) colors.onSurface else colors.onSurfaceVariant
                        val frame = if (live) Modifier.border(1.dp, ink) else Modifier.drawWithCache {
                            val stroke = Stroke(1.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(3.dp.toPx(), 2.dp.toPx())))
                            onDrawBehind { drawRect(ink, style = stroke) }
                        }
                        Text(takeoverLabel, frame.padding(horizontal = 5.dp, vertical = 2.dp),
                            color = ink, fontSize = 11.sp, lineHeight = 15.sp)
                    }
                }
                ConnectionSwitch(inspector, vpn, local, Modifier.width(dial), connect, disconnect)
            }
        }
    }
    if (choose) Dialog(onDismissRequest = { choose = false }) {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Panel("接管方式", "TAKEOVER", TitleInk.Diagnostics) {
                TakeoverChoices(inspector, vpn) { choose = false }
                Action("取消") { choose = false }
            }
        }
    }
    if (status.blocked) BlockedTrafficNotice()
    if (vpn.note.isNotEmpty()) Text(if (status.failed) "连接失败：${vpn.note}" else vpn.note,
        Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    vpn.prompt?.let { Text(it.detail, Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
    if (inspector.takeoverFeedback.isNotEmpty()) Text(inspector.takeoverFeedback)
    if (profile == null) {
        val flag = Signal
        Row(Modifier.fillMaxWidth().background(colors.surface).drawBehind {
            drawRect(flag, size = size.copy(width = 4.dp.toPx()))
        }.padding(start = 10.dp, end = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Text("还没有配置，先导入一个才能连接。", Modifier.weight(1f), color = TitleInk.Subscriptions.color,
                fontSize = 13.sp, lineHeight = 19.sp)
            Pill("去导入", small = true, description = "导入配置", onClick = profilePage)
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
            else -> profile.documentName ?: profileFormats[profile.format]
        }
        val since = Tunnel.session?.verifiedAt
        val name = if (status.scope == null || since == null) title else {
            val minutes = (android.os.SystemClock.elapsedRealtime() - since) / 60_000
            val elapsed = when {
                minutes == 0L -> "不足 1 分钟"
                minutes < 60 -> "$minutes 分"
                else -> "${minutes / 60} 小时 ${minutes % 60} 分"
            }
            "$title · $elapsed"
        }
        val takeover = snapshot?.optJSONObject("takeover")?.takeIf { vpn.phase == Phase.Live }
        val address = takeover?.opt("listen_addr") as? String
        val endpoint = when {
            local && status.scope == LOCAL_PORT_TITLE && !address.isNullOrBlank() -> "HTTP / SOCKS5 · $address"
            !local && status.scope == ENHANCED_TITLE -> "TUN · $TUN_IPV4 / $TUN_IPV6"
            else -> null
        }
        if (endpoint != null) Text(endpoint, color = TitleInk.Trace.color, fontFamily = FontFamily.Monospace,
            fontSize = 13.sp, lineHeight = 19.sp)
        else if (local) Reading("仅前台运行 / 不接管系统流量")
        val up = traffic?.countValue("up_bps")
        val down = traffic?.countValue("down_bps")
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(name, Modifier.padding(end = 4.dp), fontSize = 14.sp, lineHeight = 20.sp,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (up == null || down == null) Reading("速率 / 未采样")
            else Text(directionalReading("${byteLabel(up)}/s", "${byteLabel(down)}/s"),
                style = FigureStyle.copy(fontSize = 14.sp, lineHeight = 20.sp))
        }
        if (vpn.historyNote.isNotEmpty()) Text(vpn.historyNote, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        TrafficLegend(daily, bytes, counts, legend, { legend = !legend }, highlighted, { policy = it?.label }) { details = true }
    }
    val groups = snapshot?.optJSONArray("group_order")?.length()?.toLong() ?: profile?.counts?.countValue("groups")
    val rules = snapshot?.countValue("rule_count") ?: profile?.counts?.countValue("rules")
    val nodes = snapshot?.optJSONObject("nodes")?.length()?.toLong() ?: profile?.counts?.countValue("nodes")
    val library = inspector.subscriptions
    BoxWithConstraints(Modifier.fillMaxWidth().padding(bottom = 4.dp)) {
        val width = (maxWidth - 8.dp) / 2
        val pair = Modifier.fillMaxWidth().height(IntrinsicSize.Min)
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(pair, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Shortcut(MobileIcon.Policies, "策略组", groups, Series.Steel, width) { policyPage(PolicySection.Groups) }
                Shortcut(MobileIcon.Requests, "活动请求", counts?.countValue("active_connections"), Series.Teal, width, onClick = requests)
            }
            Row(pair, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Shortcut(MobileIcon.Rules, "规则", rules, Series.Sand, width) { policyPage(PolicySection.Rules) }
                Shortcut(MobileIcon.Dns, "今日 DNS", dns?.total, Series.Magenta, width) { policyPage(PolicySection.Dns) }
            }
            Row(pair, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Shortcut(MobileIcon.Nodes, "节点", nodes, Series.Orange, width) { policyPage(PolicySection.Nodes) }
                Shortcut(MobileIcon.Subscriptions, "订阅", if (library.ready) library.sources.size.toLong() else null,
                    Series.Violet, width, unavailable = "未读取", onClick = subscriptions)
            }
        }
    }
    HomeMode(inspector, vpn, command, profile) { policyPage(PolicySection.Groups) }
    if (profile != null) {
        FlowRow(Modifier.fillMaxWidth().padding(top = 12.dp), horizontalArrangement = Arrangement.SpaceBetween) {
            Column {
                Text("// ROUTE EXPLAIN", style = EyebrowStyle, color = TitleInk.Trace.color)
                Text("这条请求怎么走", color = TitleInk.Trace.color, fontWeight = FontWeight.Bold)
            }
            TextButton(onClick = tools) { Text("追踪其他地址") }
        }
        val trace = vpn.observed
        if (trace != null) Reading(trace) else TextButton(onClick = requests) { Text("从请求中选择连接，查看实际链路") }
    }
}
