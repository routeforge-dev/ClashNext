package zone.routeforge.clashnext.android

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal fun JSONObject.latency(key: String) = countValue(key)?.let { "$it ms" } ?: "未采样"
internal fun JSONObject.exitLabel(): String {
    val exit = optJSONObject("exit_observation") ?: return "出口 IP / ASN · 未观测"
    return "出口 ${exit.field("exit_ip")} · ${exit.field("country_code")} · ASN ${exit.field("asn")}\n采样时间 ${exit.field("observed_unix_ms")} ms Unix"
}

// Resolve only the snapshot's selection, not an inferred fastest member or region from a name.
internal fun JSONObject.resolvedNode(name: String): JSONObject? {
    val nodes = optJSONObject("nodes") ?: return null
    val groups = optJSONObject("groups")
    var key = name
    repeat(33) {
        nodes.optJSONObject(key)?.let { return it }
        key = groups?.optJSONObject(key)?.opt("now") as? String ?: return null
    }
    return null
}

private fun JSONObject?.regionSeries() = when (this?.optJSONObject("exit_observation")?.opt("country_code")) {
    "HK" -> Series.Orange; "JP" -> Series.Violet; "SG" -> Series.Mint
    "TW" -> Series.Teal; "US" -> Series.Steel; "KR" -> Series.Magenta
    else -> Series.Slate
}

@Composable private fun LayoutSwitch(grid: Boolean, setGrid: (Boolean) -> Unit) {
    Row(Modifier.background(Color(0xFF50535C), CircleShape).padding(2.dp).selectableGroup()) {
        for (cells in listOf(true, false)) {
            val active = cells == grid
            Box(Modifier.widthIn(min = 56.dp).heightIn(min = 44.dp)
                .then(if (active) Modifier.background(Color.White, CircleShape) else Modifier)
                .selectable(active, role = Role.RadioButton) { setGrid(cells) }.padding(horizontal = 8.dp),
                contentAlignment = Alignment.Center) {
                Text(if (cells) "格子" else "列表", fontWeight = FontWeight.Bold, fontSize = 14.sp,
                    color = if (active) CommandInk else Color.White)
            }
        }
    }
}

@Composable private fun PolicyCell(name: String, node: JSONObject?, current: Boolean, grid: Boolean,
                                   modifier: Modifier, pick: (() -> Unit)?, details: (() -> Unit)?) {
    val colors = MaterialTheme.colorScheme
    val series = node.regionSeries().color
    val unknown = node != null && node.isNull("probe_rtt_ms")
    val tap = when {
        pick != null -> Modifier.selectable(current, role = Role.RadioButton, onClick = pick)
        details != null -> Modifier.clickable(role = Role.Button, onClick = details)
        else -> Modifier
    }
    val outlined = if (current) Modifier.border(2.dp, colors.onSurface) else Modifier
    val latency = when (name) {
        "DIRECT" -> "直连"
        "REJECT" -> "拒绝"
        else -> node?.latency("probe_rtt_ms") ?: "未采样"
    }
    Column(modifier.background(colors.surface).then(if (unknown) Modifier.hatch(colors.outline.copy(alpha = .18f)) else Modifier)
        .drawBehind { drawLine(series, Offset(0f, 2.dp.toPx()), Offset(size.width, 2.dp.toPx()), 4.dp.toPx()) }
        .then(outlined).then(tap).padding(top = 4.dp),
        horizontalAlignment = if (grid) Alignment.End else Alignment.Start) {
        if (current) Text("已选", Modifier.align(Alignment.Start).background(Signal).border(1.dp, CommandInk)
            .padding(horizontal = 6.dp), fontSize = 11.sp, lineHeight = 16.sp, fontWeight = FontWeight.Bold, color = CommandInk)
        Spacer(Modifier.weight(1f))
        Column(Modifier.padding(6.dp), horizontalAlignment = if (grid) Alignment.End else Alignment.Start) {
            Text(name, fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.Bold,
                textAlign = if (grid) TextAlign.End else TextAlign.Start)
            if (node != null) {
                val leaf = node.optString("name")
                if (leaf != name) Text("› $leaf", fontSize = 12.sp, lineHeight = 16.sp)
                Text("EWMA ${node.latency("ewma_rtt_ms")}", fontSize = 11.sp, lineHeight = 15.sp, color = colors.onSurfaceVariant)
            }
            Text(latency, style = FigureStyle.copy(fontSize = 17.sp))
            if (!grid && node != null) NodeFacts(node)
        }
    }
}

@Composable private fun NodeFacts(node: JSONObject) {
    Text("${node.field("protocol")} / HTTP(S) 探测 ${node.latency("probe_rtt_ms")}")
    Reading("握手 ${node.latency("handshake_rtt_ms")} · EWMA ${node.latency("ewma_rtt_ms")} · 最近 ${node.latency("last_rtt_ms")}")
    Reading(node.exitLabel())
}

private fun LazyListScope.cells(snapshot: JSONObject, count: Int, columns: Int, grid: Boolean, cellHeight: Dp,
                                nameAt: (Int) -> String, current: String? = null,
                                pick: ((String) -> Unit)? = null, details: ((String) -> Unit)? = null) {
    items((count + columns - 1) / columns) { row ->
        Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            repeat(columns) { column ->
                val index = row * columns + column
                if (index >= count) Spacer(Modifier.weight(1f)) else {
                    val name = nameAt(index)
                    val node = snapshot.resolvedNode(name)
                    PolicyCell(name, node, name == current, grid,
                        Modifier.weight(1f).heightIn(min = cellHeight).fillMaxHeight(),
                        pick?.let { { it(name) } }, details?.let { { it(name) } })
                }
            }
        }
    }
}

@Composable internal fun MemberInventory(modifier: Modifier, inspector: ProfileInspector, vpn: VpnState,
                                         command: (Command) -> Unit, grid: Boolean, setGrid: (Boolean) -> Unit,
                                         nodesOnly: Boolean, modePanel: @Composable () -> Unit) {
    val s = vpn.snapshot
    val source = inspector.selectionSource
    val saved = inspector.selections?.takeIf { it.profile === source }
    var query by remember { mutableStateOf("") }
    var sort by rememberSaveable { mutableStateOf(false) }
    var showMode by rememberSaveable { mutableStateOf(false) }
    var detail by remember(vpn.sessionId) { mutableStateOf<String?>(null) }
    val expanded = remember(vpn.sessionId) { mutableStateMapOf<String, Boolean>() }
    val list = rememberLazyListState()
    LaunchedEffect(showMode) { if (showMode) list.scrollToItem(0) }
    val nodes = s?.optJSONObject("nodes")
    val groups = s?.optJSONObject("groups")
    val order = s?.optJSONArray("group_order")
    val matches = remember(nodesOnly, nodes, query, sort) {
        if (!nodesOnly || nodes == null) emptyList() else {
            val names = nodes.keys().asSequence().filter { name ->
                name.contains(query, true) || nodes.getJSONObject(name).field("protocol").contains(query, true)
            }.toMutableList()
            if (sort) names.sortWith(compareBy({ nodes.getJSONObject(it).optLong("probe_rtt_ms", Long.MAX_VALUE) }, { it })) else names.sort()
            names
        }
    }
    Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (s != null) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            if (!nodesOnly) {
                TextButton(onClick = { showMode = !showMode }, modifier = Modifier.weight(1f)) {
                    Text("路由模式 · ${vpn.liveMode ?: "未采样"}", fontSize = 13.sp)
                }
            } else Text("节点观测 / ${nodes?.length() ?: "未采样"}", Modifier.weight(1f), fontSize = 13.sp)
            LayoutSwitch(grid, setGrid)
        }
        if (nodesOnly && nodes != null && nodes.length() > 0) {
            OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), label = { Text("搜索节点或协议") }, singleLine = true)
            Action("按探测延迟排序", selected = sort) { sort = !sort }
        }
        BoxWithConstraints(Modifier.weight(1f)) {
            val columns = if (grid) (maxWidth.value / (98 * LocalDensity.current.fontScale)).toInt().coerceIn(1, 3) else 1
            val cellHeight = if (grid) ((maxWidth + 8.dp) / columns - 8.dp).coerceAtMost(180.dp) else 56.dp
            LazyColumn(Modifier.fillMaxSize(), state = list, verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(bottom = 12.dp)) {
                if (nodesOnly) {
                    if (nodes == null || nodes.length() == 0) item {
                        EmptyState(if (nodes == null) "连接 VPN 后显示节点样本。" else "当前配置没有代理节点。")
                    } else if (matches.isEmpty()) item { EmptyState("没有匹配的节点，请换一个搜索词。") }
                    else if (s != null) cells(s, matches.size, columns, grid, cellHeight, matches::get, details = { detail = it })
                } else {
                    if (s == null || showMode) item { modePanel() }
                    if (s == null) item { EmptyState("连接后可临时切换模式与策略组。") }
                    else if (groups == null || order == null || order.length() == 0) item { EmptyState("当前运行配置没有策略组。") }
                    else for (index in 0 until order.length()) {
                        val name = order.getString(index)
                        val group = groups.getJSONObject(name)
                        val current = group.opt("now") as? String
                        val members = group.getJSONArray("all")
                        val manual = group.opt("kind") == "select"
                        val open = expanded[name] ?: (index == 0)
                        item(key = "group:$name") {
                            GroupHeader(name, group, members, current, manual, open, s.resolvedNode(name)) { expanded[name] = !open }
                        }
                        if (open) {
                            val pick: ((String) -> Unit)? = if (manual && !inspector.busy && vpn.phase == Phase.Live) {
                                { member -> command(Command.Select(name, member)) }
                            } else null
                            cells(s, members.length(), columns, grid, cellHeight, members::getString, current, pick)
                            if (manual && saved?.members != null && current != null) item {
                                Reading("下次连接 / ${saved.members[name] ?: "跟随订阅"}")
                                Action("保存 $name 的当前成员", enabled = inspector.canChooseTakeover && saved.members[name] != current) {
                                    inspector.previewSelection(saved, Command.Select(name, current))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    val selected = detail?.let { nodes?.optJSONObject(it) }
    if (selected != null) AlertDialog(onDismissRequest = { detail = null }, title = { Text(selected.field("name")) },
        text = { Column { NodeFacts(selected) } }, confirmButton = { Action("关闭") { detail = null } })
}

@Composable private fun GroupHeader(name: String, group: JSONObject, members: JSONArray, current: String?, manual: Boolean,
                                    open: Boolean, node: JSONObject?, toggle: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    HorizontalDivider(color = colors.outlineVariant)
    Row(Modifier.fillMaxWidth().heightIn(min = 60.dp).clickable(role = Role.Button, onClick = toggle)
        .semantics { stateDescription = if (open) "已展开" else "已收起" }.padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Column(Modifier.weight(1f)) {
            Text("${group.field("kind").uppercase()} / ${if (manual) "手选" else "自动"} / ${members.length()}",
                style = EyebrowStyle, color = colors.onSurfaceVariant)
            Text(name, if (manual) Modifier.clearAndSetSemantics { contentDescription = "切换 $name 的成员" } else Modifier,
                fontWeight = FontWeight.Bold)
        }
        Column(Modifier.weight(1f), horizontalAlignment = Alignment.End) {
            Text(current ?: "未采样", Modifier.clearAndSetSemantics { contentDescription = "当前成员 ${current ?: "未采样"}" },
                fontWeight = FontWeight.Bold, textAlign = TextAlign.End)
            Text(node?.latency("probe_rtt_ms") ?: if (current == "DIRECT") "直连" else "未采样", color = colors.onSurfaceVariant,
                fontSize = 12.sp, lineHeight = 16.sp)
        }
        Text(if (open) "−" else "+", Modifier.clearAndSetSemantics {}, fontSize = 20.sp)
    }
}

@Composable internal fun RuleInventory(profile: Profile?, snapshot: JSONObject?, openProfile: () -> Unit, showRequests: (Long) -> Unit) {
    var offset by remember(profile) { mutableIntStateOf(0) }
    val supported = profile != null && profile.format == 0 && profile.bytes.size <= EDIT_LIMIT
    val page by produceState<RulePage?>(null, profile, offset) {
        value = null
        if (supported && profile != null) value = withContext(Dispatchers.Default) {
            try { RulePage.read(profile.bytes.decodeToString(throwOnInvalidSequence = true), offset) }
            catch (_: IllegalArgumentException) { null }
            catch (_: IllegalStateException) { null }
            catch (_: org.json.JSONException) { null }
            catch (_: java.nio.charset.CharacterCodingException) { null }
            catch (_: LinkageError) { null }
        }
    }
    val current = page
    val total = snapshot?.countValue("rule_count") ?: profile?.counts?.countValue("rules")
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("规则总数 / ${total ?: "未采样"}", Modifier.weight(1f), fontWeight = FontWeight.Bold)
        Pill("本地配置", small = true, onClick = openProfile)
    }
    if (current != null && current.total > FIELD_PAGE_SIZE) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action("上一页", Modifier.weight(1f), current.offset > 0) { offset = current.offset - FIELD_PAGE_SIZE }
        Action("下一页", Modifier.weight(1f), current.next != null) { current.next?.let { offset = it } }
    }
    val connections = snapshot?.optJSONArray("connections")
    val observed = remember(connections) {
        buildSet { if (connections != null) for (i in 0 until connections.length()) connections.getJSONObject(i).countValue("rule_index")?.let { add(it) } }
    }
    LazyColumn(Modifier.fillMaxSize()) {
        if (current == null || current.rows.isEmpty()) item {
            EmptyState(if (profile == null) "导入配置后可查看规则。" else "当前配置没有可列出的规则明细。")
        } else items(current.rows.size) { i ->
            val index = current.offset + i
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("No.${index + 1}", style = EyebrowStyle)
                Text(current.rows[i], Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                if (index.toLong() in observed) TextButton(onClick = { showRequests(index.toLong()) }) { Text("查看请求") }
            }
        }
    }
}
