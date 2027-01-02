package zone.routeforge.clashnext.android

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal fun JSONObject.latency(key: String) = if (key == "probe_rtt_ms" && opt("last_error") == "timed_out") "超时"
    else countValue(key)?.let { "$it ms" } ?: "未采样"

internal fun matchingNodes(nodes: JSONObject, sample: Long?, query: String, filter: NodeFilter, sort: Boolean): List<String> {
    val needle = query.trim()
    val names = nodes.keys().asSequence().filter { name ->
        val node = nodes.getJSONObject(name)
        if (!filter.matches(node, sample)) return@filter false
        if (needle.isEmpty() || name.contains(needle, true)) return@filter true
        val protocol = node.optString("protocol")
        if (protocol.contains(needle, true) || protocolLabel(protocol).contains(needle, true)) return@filter true
        val exit = NodeExit(node, sample)
        exit.nominal.equals(needle, true) || exit.measured?.let { it.equals(needle, true) || regionName(it).contains(needle) } == true
    }.toMutableList()
    if (sort) names.sortWith(compareBy({ name ->
        val node = nodes.getJSONObject(name)
        if (node.opt("last_error") == "timed_out") Long.MAX_VALUE else node.countValue("probe_rtt_ms") ?: Long.MAX_VALUE
    }, { it })) else names.sort()
    return names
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

internal enum class NodeFilter(val label: String) {
    All("全部"), Timeout("超时"), Mismatch("出口不符"), Pending("未确认");

    fun matches(node: JSONObject, sample: Long?) = when (this) {
        All -> true
        Timeout -> node.opt("last_error") == "timed_out"
        Mismatch -> NodeExit(node, sample).mismatch == true
        Pending -> NodeExit(node, sample).measured == null
    }
}

internal fun exitSummary(nodes: JSONObject, sample: Long?): List<String> {
    val tallies = IntArray(ExitState.entries.size)
    var pending = 0
    var comparable = 0
    var mismatches = 0
    nodes.keys().forEach { key ->
        val exit = NodeExit(nodes.getJSONObject(key), sample)
        tallies[exit.state.ordinal]++
        if (exit.measured == null) pending++
        if (exit.mismatch != null) {
            comparable++
            if (exit.mismatch) mismatches++
        }
    }
    val comparison = if (comparable == 0) "暂无可比较地区" else "出口不符 $mismatches / 可比 $comparable"
    return buildList(ExitState.entries.size + 2) {
        ExitState.entries.forEach { add("${it.label} ${tallies[it.ordinal]}") }
        add("地区未确认 $pending")
        add(comparison)
    }
}

@Composable private fun LayoutSwitch(grid: Boolean, setGrid: (Boolean) -> Unit) {
    Row(Modifier.background(Color(0xFF50535C), CircleShape).padding(2.dp).selectableGroup()) {
        for (cells in listOf(true, false)) {
            val active = cells == grid
            Box(Modifier.sizeIn(minWidth = 56.dp, minHeight = 48.dp)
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
                                   modifier: Modifier, sample: Long?, pick: (() -> Unit)?, details: (() -> Unit)?) {
    val colors = MaterialTheme.colorScheme
    val exit = node?.let { NodeExit(it, sample) }
    val series = (if (node?.opt("name") == name) regionSeries(exit?.nominal) else policySeries(name)).color
    val unknown = node != null && node.isNull("success_ewma_ppm")
    val tap = when {
        pick != null -> Modifier.selectable(current, role = Role.RadioButton, onClick = pick)
        details != null -> Modifier.clickable(role = Role.Button, onClick = details)
        else -> Modifier
    }
    val outlined = if (current) Modifier.border(2.dp, colors.onSurface) else Modifier
    val latency = when (name) {
        "DIRECT" -> "直连"
        "REJECT", "REJECT-DROP" -> "拒绝"
        else -> node?.latency("probe_rtt_ms") ?: "未采样"
    }
    Column(modifier.background(colors.surface).then(if (unknown) Modifier.hatch(colors.outline.copy(alpha = .18f)) else Modifier)
        .drawBehind { drawLine(series, Offset(0f, 2.dp.toPx()), Offset(size.width, 2.dp.toPx()), 4.dp.toPx()) }
        .then(outlined).then(tap).padding(top = 4.dp),
        horizontalAlignment = if (grid) Alignment.End else Alignment.Start) {
        val flag = when {
            node?.opt("last_error") == "timed_out" -> "最近超时"
            current -> "已选"
            else -> null
        }
        if (grid && exit?.mismatch == true) SeriesTag(Series.Orange, "出口不符", Modifier.align(Alignment.Start))
        else if (flag != null) Text(flag, Modifier.align(Alignment.Start).background(Signal).border(1.5.dp, CommandInk)
            .padding(horizontal = 6.dp), fontSize = 11.sp, lineHeight = 16.sp, fontWeight = FontWeight.Bold, color = CommandInk)
        if (grid) Spacer(Modifier.weight(1f))
        Column(Modifier.padding(6.dp), horizontalAlignment = if (grid) Alignment.End else Alignment.Start) {
            Text(name, fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.Bold,
                textAlign = if (grid) TextAlign.End else TextAlign.Start)
            if (exit != null) {
                val leaf = exit.node.optString("name")
                if (leaf != name) Text("› $leaf", fontSize = 12.sp, lineHeight = 16.sp)
                if (grid) {
                    Text(exit.regionLabel, fontSize = 11.sp, lineHeight = 15.sp, color = colors.onSurfaceVariant)
                    Text("EWMA ${exit.node.successRate()}", fontSize = 11.sp, lineHeight = 15.sp, color = colors.onSurfaceVariant)
                    Text("可用性：${exit.node.routeAvailability()}", fontSize = 11.sp, lineHeight = 15.sp)
                }
            }
            val latencyStyle = if (latency.endsWith(" ms")) FigureStyle.copy(fontSize = 17.sp)
                else MaterialTheme.typography.titleMedium
            if (!grid && exit != null) {
                NodeTags(exit)
                Text(buildAnnotatedString {
                    append("HTTP(S) 探测 ")
                    withStyle(latencyStyle.toSpanStyle()) { append(latency) }
                }, style = MaterialTheme.typography.titleMedium)
                NodeMetrics(exit.node, showProbe = false)
                Reading(exit.label)
                Reading(exit.node.pathSummary())
            } else if (grid && node != null && LocalDensity.current.fontScale > 1.2f) {
                Text(buildAnnotatedString {
                    append("端到端 RTT ")
                    withStyle(latencyStyle.toSpanStyle()) { append(latency) }
                }, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.End)
            } else {
                Text(latency, style = latencyStyle)
            }
        }
    }
}

private fun LazyListScope.cells(snapshot: JSONObject, count: Int, columns: Int, grid: Boolean, cellHeight: Dp,
                                nameAt: (Int) -> String, current: String? = null,
                                pick: ((String) -> Unit)? = null, details: ((String) -> Unit)? = null) {
    // Only sibling tiles need equal heights. FlowRow's intrinsic height can be
    // shorter than its wrapped readings, so let a list item measure its content.
    val rowSize = if (columns > 1) Modifier.fillMaxWidth().height(IntrinsicSize.Min) else Modifier.fillMaxWidth()
    val cellSize = if (columns > 1) Modifier.heightIn(min = cellHeight).fillMaxHeight() else Modifier.heightIn(min = cellHeight)
    items((count + columns - 1) / columns) { row ->
        Row(rowSize, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            repeat(columns) { column ->
                val index = row * columns + column
                if (index >= count) Spacer(Modifier.weight(1f)) else {
                    val name = nameAt(index)
                    val node = snapshot.resolvedNode(name)
                    PolicyCell(name, node, name == current, grid,
                        Modifier.weight(1f).then(cellSize),
                        snapshot.countValue("sampled_unix_ms"),
                        pick?.let { { it(name) } }, details?.let { { it(name) } })
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun MemberInventory(modifier: Modifier, inspector: ProfileInspector, vpn: VpnState,
                                         command: (Command) -> Unit, grid: Boolean, setGrid: (Boolean) -> Unit,
                                         nodesOnly: Boolean, modeExpanded: androidx.compose.runtime.MutableState<Boolean>,
                                         modePanel: @Composable () -> Unit) {
    val s = vpn.snapshot
    val source = inspector.selectionSource
    val saved = inspector.selections?.takeIf { it.profile === source }
    val keyboard = LocalSoftwareKeyboardController.current
    var query by remember(vpn.sessionId) { mutableStateOf("") }
    var sort by rememberSaveable { mutableStateOf(false) }
    var filter by rememberSaveable { mutableStateOf(NodeFilter.All) }
    val sample = s?.countValue("sampled_unix_ms")
    var showMode by modeExpanded
    var detail by remember(vpn.sessionId) { mutableStateOf<String?>(null) }
    val expanded = remember(vpn.sessionId) { mutableStateMapOf<String, Boolean>() }
    val list = rememberLazyListState()
    LaunchedEffect(showMode) { if (!nodesOnly && showMode) list.scrollToItem(0) }
    val nodes = s?.optJSONObject("nodes")
    val groups = s?.optJSONObject("groups")
    val order = s?.optJSONArray("group_order")
    val initialGroup = if (nodesOnly) null else s?.homePolicyGroup(vpn.liveMode)
    val matches = remember(nodesOnly, nodes, sample, query, sort, filter) {
        if (!nodesOnly || nodes == null) emptyList() else matchingNodes(nodes, sample, query, filter, sort)
    }
    Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (s != null) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            if (!nodesOnly) {
                TextButton(onClick = { showMode = !showMode }, modifier = Modifier.weight(1f)) {
                    Text("路由模式 · ${modeTitle(vpn.liveMode)}", fontSize = 13.sp)
                }
            } else {
                val count = if (nodes != null && (query.isNotBlank() || filter != NodeFilter.All))
                    "匹配 ${matches.size} / ${nodes.length()}" else "节点观测 / ${nodes?.length() ?: "未采样"}"
                Text(count, Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite },
                    fontSize = 13.sp, color = TitleInk.Nodes.color)
            }
            LayoutSwitch(grid, setGrid)
        }
        BoxWithConstraints(Modifier.weight(1f)) {
            val scale = LocalDensity.current.fontScale
            val large = scale > 1.2f
            val columns = when {
                !grid || (large && nodesOnly && matches.size == 1) -> 1
                large -> ((maxWidth.value + 8) / 268).toInt().coerceAtLeast(1)
                else -> (maxWidth.value / (98 * scale)).toInt().coerceIn(1, 3)
            }
            val cellHeight = if (grid && !large) ((maxWidth + 8.dp) / columns - 8.dp).coerceAtMost(180.dp) else 56.dp
            LazyColumn(Modifier.fillMaxSize(), state = list, verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(bottom = 12.dp)) {
                if (nodesOnly) {
                    if (nodes == null || nodes.length() == 0) item {
                        EmptyState(if (nodes == null) "启动本地端口或连接 VPN 后显示节点样本。" else "当前配置没有代理节点。")
                    } else {
                        item {
                            val interaction = remember { MutableInteractionSource() }
                            val focused by interaction.collectIsFocusedAsState()
                            val colors = MaterialTheme.colorScheme
                            OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth()
                                .border(1.dp, colors.outlineVariant).drawBehind {
                                    if (focused) drawLine(colors.onSurface, Offset(0f, size.height),
                                        Offset(size.width, size.height), 4.dp.toPx())
                                }.semantics { contentDescription = "搜索节点" },
                                interactionSource = interaction, shape = RectangleShape,
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedBorderColor = Color.Transparent, unfocusedBorderColor = Color.Transparent),
                                leadingIcon = { Text("//", Modifier.clearAndSetSemantics {}, style = EyebrowStyle, color = colors.onSurfaceVariant) },
                                placeholder = { Text("搜索节点名、地区或协议") }, singleLine = true,
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                                // Do not move keyboard focus to the toolbar between Enter down and up.
                                keyboardActions = KeyboardActions(onSearch = { keyboard?.hide() }),
                                trailingIcon = if (query.isEmpty()) null else ({
                                    IconButton(onClick = { query = ""; keyboard?.hide() },
                                        modifier = Modifier.size(48.dp).semantics { contentDescription = "清空节点搜索" }) {
                                        Text("×", Modifier.clearAndSetSemantics {}, color = TitleInk.Nodes.color, fontSize = 22.sp)
                                    }
                                }))
                            val summary = remember(nodes, sample) { exitSummary(nodes, sample) }
                            FlowRow(Modifier.fillMaxWidth().padding(vertical = 6.dp),
                                horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                summary.forEach { Reading(it) }
                            }
                            Segments(remember { NodeFilter.entries.map { it.label } }, filter.ordinal,
                                fitLongLabels = LocalDensity.current.fontScale > 1f) { filter = NodeFilter.entries[it] }
                            Action("按探测延迟排序", selected = sort) { sort = !sort }
                        }
                        if (matches.isEmpty()) item { EmptyState("没有匹配的节点，请调整筛选或搜索词。") }
                        else if (s != null) cells(s, matches.size, columns, grid, cellHeight, matches::get, details = { detail = it })
                    }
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
                        val open = expanded[name] ?: (name == initialGroup)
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
    if (selected != null) AlertDialog(onDismissRequest = { detail = null }, title = { Text(selected.field("name"), color = TitleInk.Nodes.color) },
        text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            MeasurementEntry(vpn, detail)
            NodeDetails(selected, sample)
        } }, confirmButton = { Action("关闭") { detail = null } },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn))
}

@Composable private fun GroupHeader(name: String, group: JSONObject, members: JSONArray, current: String?, manual: Boolean,
                                    open: Boolean, node: JSONObject?, toggle: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    HorizontalDivider(color = colors.outlineVariant)
    Row(Modifier.fillMaxWidth().heightIn(min = 60.dp).clickable(role = Role.Button, onClick = toggle)
        .semantics { stateDescription = if (open) "已展开" else "已收起" }.padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Spacer(Modifier.width(4.dp).height(36.dp).background(policySeries(name).color))
        Column(Modifier.weight(1f)) {
            PairedLabel(group.field("kind").uppercase(), if (manual) "手选" else "自动", TitleInk.Policies,
                suffix = " / ${members.length()}")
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

private class RuleRanking(hits: JSONObject, targets: JSONObject?) {
    val leaders = mutableListOf<Pair<Long, Long>>()
    val byPolicy = mutableMapOf<String, Long>()
    init {
        for (key in hits.keys()) {
            val count = hits.countValue(key) ?: continue
            val index = key.toLongOrNull() ?: continue
            if (count == 0L) continue
            val position = leaders.indexOfFirst { count > it.second || (count == it.second && index < it.first) }
            if (position >= 0) {
                leaders.add(position, index to count)
                if (leaders.size > 6) leaders.removeAt(6)
            } else if (leaders.size < 6) leaders.add(index to count)
            val target = (targets?.opt(key) as? String).orEmpty()
            byPolicy[target] = (byPolicy[target] ?: 0L) + count
        }
    }
}

@Composable private fun RuleRankingView(ranking: RuleRanking, kinds: JSONObject?, targets: JSONObject?, showRequests: (Long) -> Unit) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    val top = ranking.leaders.firstOrNull() ?: return
    TextButton(onClick = { expanded = !expanded }) {
        Text("命中最多 / No.${top.first + 1} │ ${top.second} 次　${if (expanded) "收起" else "展开"}")
    }
    if (!expanded) return
    for ((index, count) in ranking.leaders) {
        val key = index.toString()
        val kind = kinds?.opt(key) as? String
        val target = targets?.opt(key) as? String
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(role = Role.Button, onClickLabel = "查看请求") { showRequests(index) },
            verticalAlignment = Alignment.CenterVertically) {
            Spacer(Modifier.size(9.dp).background(policySeries(target).color))
            Text("No.${index + 1} ${kind.orEmpty()} › ${target.orEmpty().ifEmpty { "策略未确认" }}", Modifier.weight(1f).padding(start = 6.dp))
            Reading("$count 次")
        }
    }
    if (ranking.byPolicy.isNotEmpty()) {
        Text("按策略", fontWeight = FontWeight.Bold)
        val maximum = ranking.byPolicy.values.max()
        for ((target, count) in ranking.byPolicy.entries.sortedByDescending { it.value }) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(target.ifEmpty { "策略未确认" }, Modifier.weight(1f))
                Box(Modifier.weight(1f).height(6.dp).background(MaterialTheme.colorScheme.surfaceVariant)) {
                    Spacer(Modifier.fillMaxHeight().fillMaxWidth(count.toFloat() / maximum).background(policySeries(target).color))
                }
                Reading("$count 次")
            }
        }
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
    val current = page?.takeIf { it.offset == offset }
    val total = snapshot?.countValue("rule_count") ?: profile?.counts?.countValue("rules") ?: current?.total?.toLong()
    val hits = snapshot?.optJSONObject("rule_hits")
    val kinds = snapshot?.optJSONObject("rule_kinds")
    val targets = snapshot?.optJSONObject("rule_targets")
    val ranking = remember(hits, targets) { hits?.let { RuleRanking(it, targets) } }
    val maxHits = ranking?.leaders?.firstOrNull()?.second ?: 0L
    val size = total?.toInt() ?: 0
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("规则总数 / ${total ?: "未采样"}", Modifier.weight(1f), color = TitleInk.Rules.color, fontWeight = FontWeight.Bold)
        Pill("本地配置", small = true, onClick = openProfile)
    }
    if (size > FIELD_PAGE_SIZE) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action("上一页", Modifier.weight(1f), offset > 0) { offset -= FIELD_PAGE_SIZE }
        Action("下一页", Modifier.weight(1f), offset + FIELD_PAGE_SIZE < size) { offset += FIELD_PAGE_SIZE }
    }
    Reading("编号为比对顺序 │ 命中按当前规则集加载以来计")
    val connections = snapshot?.optJSONArray("connections")
    val observed = remember(connections) {
        buildSet { if (connections != null) for (i in 0 until connections.length()) connections.getJSONObject(i).countValue("rule_index")?.let { add(it) } }
    }
    val list = rememberLazyListState()
    LaunchedEffect(offset) { list.scrollToItem(0) }
    LazyColumn(Modifier.fillMaxSize(), state = list) {
        if (ranking != null && maxHits > 0) item {
            RuleRankingView(ranking, kinds, targets, showRequests)
        }
        if (size == 0) item {
            EmptyState(if (profile == null) "导入配置后可查看规则。" else "当前配置没有可列出的规则明细。")
        } else items((size - offset).coerceIn(0, FIELD_PAGE_SIZE)) { i ->
            val index = offset + i
            val count = hits?.let { if (it.has(index.toString())) it.countValue(index.toString()) else 0L }
            val kind = kinds?.opt(index.toString()) as? String
            val target = targets?.opt(index.toString()) as? String
            val label = current?.takeIf { it.total == size }?.rows?.getOrNull(i)
                ?: kind?.let { "$it › ${target.orEmpty().ifEmpty { "策略未确认" }}" }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("No.${index + 1}", style = EyebrowStyle, color = TitleInk.Rules.color)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    if (label != null) Text(label, style = MaterialTheme.typography.bodyMedium)
                    Reading("命中 ${count ?: "未采样"}")
                    if (maxHits > 0 && count != null) Box(Modifier.fillMaxWidth().height(3.dp).background(MaterialTheme.colorScheme.surfaceVariant)) {
                        Spacer(Modifier.fillMaxHeight().fillMaxWidth(count.toFloat() / maxHits).background(policySeries(target).color))
                    }
                }
                if ((count ?: 0L) > 0 || index.toLong() in observed) TextButton(onClick = { showRequests(index.toLong()) }) { Text("查看请求") }
            }
        }
    }
}
