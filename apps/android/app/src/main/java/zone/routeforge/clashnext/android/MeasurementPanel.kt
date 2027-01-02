package zone.routeforge.clashnext.android

import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable internal fun MeasurementEntry(vpn: VpnState, node: String? = null) {
    val session = Tunnel.session
    val ticket = session?.measurementTicket(vpn)
    var open by remember(ticket, node) { mutableStateOf(false) }
    Action(if (node == null) "主动连通性" else "测试此节点", Modifier.fillMaxWidth(), ticket != null, primary = ticket != null) {
        open = true
    }
    if (open && session != null && ticket != null) key(ticket, node) {
        MeasurementDialog(session, ticket, node) { open = false }
    }
}

@Composable private fun MeasurementDialog(session: Session, ticket: NetworkControls, node: String?, dismiss: () -> Unit) {
    val activity = LocalActivity.current as? ComponentActivity ?: return
    val scope = rememberCoroutineScope()
    val control = remember { Measurements(session, ticket) }
    fun close() { control.close(); dismiss() }
    DisposableEffect(control) {
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_PAUSE) close() }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer); control.close() }
    }
    LaunchedEffect(control) { control.refresh() }
    val page = control.reading
    if (page != null && page.phase != "idle") LaunchedEffect(control, page.running) {
        while (true) {
            delay(if (page.running) 500L else 1500L)
            control.refresh()
        }
    }
    Dialog(onDismissRequest = ::close, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        val scroll = rememberScrollState()
        val review = control.review
        val report = control.preview
        val status = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
        LaunchedEffect(page?.phase, page?.offset, review, report) { scroll.scrollTo(0) }
        Column(Modifier.fillMaxWidth().verticalScroll(scroll)) {
            Panel(if (session.local) "本地端口 / 主动测试" else "VPN / 主动测试", "CONNECTIVITY", TitleInk.Nodes) {
                if (control.message.isNotEmpty()) Text(control.message, status)
                when {
                    page == null -> if (control.busy) Text("正在读取测试状态…", status) else {
                        Action("刷新测试状态", Modifier.fillMaxWidth()) { scope.launch { control.refresh() } }
                    }
                    review != null -> {
                        val plan = review.plan
                        Text("确认本次主动测试？", fontWeight = FontWeight.Bold)
                        Reading("范围 / ${plan.target ?: "全部代理节点（最多 256 个）"}")
                        Reading("测试地址 / ${plan.url}")
                        Reading(if (plan.exitUrl == null) "不检查出口。" else "另行授权出口检查 / ${plan.exitUrl}")
                        HorizontalDivider()
                        Reading("每个节点会访问上述地址，可能触及局域网或第三方，接收方可见来源 IP。只授权可信目标。离开面板即停止并清空。")
                        Action(if (plan.exitUrl == null) "同意并开始测试" else "同意测试并检查出口", Modifier.fillMaxWidth(), primary = true) {
                            scope.launch { control.confirm(review) }
                        }
                        Action("取消本次测试", Modifier.fillMaxWidth(), onClick = control::cancelReview)
                    }
                    page.phase == "idle" -> MeasurementForm(control, node)
                    report != null -> {
                        Text("脱敏报告", fontWeight = FontWeight.Bold)
                        Reading("不含节点名、地址或出口 IP。确认后将以下内容交给系统分享。")
                        Action("确认分享报告", Modifier.fillMaxWidth(), !control.busy, primary = true) {
                            scope.launch {
                                control.report(page) { safe ->
                                    if (activity.lifecycle.currentState == Lifecycle.State.RESUMED) activity.shareRedacted(safe)
                                }
                            }
                        }
                        Action("返回结果", Modifier.fillMaxWidth(), !control.busy, onClick = control::dismissPreview)
                        Reading(report)
                    }
                    else -> MeasurementResults(control, page)
                }
                Action("关闭测试", Modifier.fillMaxWidth(), onClick = ::close)
            }
        }
    }
}

@Composable private fun MeasurementForm(control: Measurements, node: String?) {
    val names = remember { Tunnel.state.value.snapshot?.optJSONObject("nodes")?.keys()?.asSequence()?.sorted()?.toList().orEmpty() }
    var mode by remember { mutableIntStateOf(if (node == null) 0 else 1) }
    var selected by remember { mutableStateOf(node.orEmpty()) }
    var url by remember { mutableStateOf("") }
    var exit by remember { mutableStateOf(false) }
    var exitUrl by remember { mutableStateOf("") }
    val keyboard = LocalSoftwareKeyboardController.current
    val target = when (mode) { 0 -> "DIRECT"; 1 -> selected; else -> null }
    val plan = remember(target, url, exit, exitUrl) { MeasurementPlan.create(target, url, if (exit) exitUrl else null) }
    val enabled = !control.busy
    Segments(listOf("直连", "单节点", "全部节点"), mode, enabled, labelPrefix = "范围 / ") { mode = it }
    when (mode) {
        0 -> Reading("直连测试不经过代理节点。")
        1 -> if (names.isEmpty()) Reading("当前没有可选代理节点。") else {
            if (selected.isEmpty()) {
                var filter by remember { mutableStateOf("") }
                val matches = remember(filter) { if (filter.isEmpty()) names else names.filter { it.contains(filter, ignoreCase = true) } }
                var offset by remember(filter) { mutableIntStateOf(0) }
                OutlinedTextField(filter, { filter = it }, Modifier.fillMaxWidth(), singleLine = true,
                    label = { Text("搜索代理节点") }, enabled = enabled)
                if (matches.isEmpty()) Reading("没有匹配的节点，请调整搜索词。")
                for (i in offset until minOf(offset + MEASUREMENT_PAGE, matches.size)) {
                    val name = matches[i]
                    Action(name, Modifier.fillMaxWidth(), enabled) { selected = name; keyboard?.hide() }
                }
                Pager(offset, matches.size, enabled) { offset = it }
            } else {
                Reading("当前节点 / $selected")
                Action("更换节点", Modifier.fillMaxWidth(), enabled) { selected = "" }
            }
        }
        else -> Reading("全部代理节点 / ${names.size} 个。最多 256 个，逐个测试。")
    }
    val options = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false)
    OutlinedTextField(url, { url = it }, Modifier.fillMaxWidth(), singleLine = true, enabled = enabled,
        label = { Text("测试地址（HTTP 或 HTTPS）") }, keyboardOptions = options)
    Segments(listOf("不检查出口", "检查出口"), if (exit) 1 else 0, enabled, labelPrefix = "出口 / ") {
        exit = it == 1
        if (!exit) exitUrl = ""
    }
    if (exit) {
        OutlinedTextField(exitUrl, { exitUrl = it }, Modifier.fillMaxWidth(), singleLine = true, enabled = enabled,
            label = { Text("出口检查地址（HTTP 或 HTTPS）") }, keyboardOptions = options)
        Reading("仅使用可信的 IP 回显服务。出口 IP 仅在本面板显示。")
    }
    Reading("仅限无账号和片段的 HTTP(S) 地址，最长 1024 字节。确认前不发送请求。")
    Action("核对测试范围", Modifier.fillMaxWidth(), enabled && plan != null && (mode != 2 || names.size in 1..256), primary = true) {
        keyboard?.hide()
        plan?.let(control::prepare)
    }
}

@Composable private fun Pager(offset: Int, count: Int, enabled: Boolean, change: (Int) -> Unit) {
    if (count <= MEASUREMENT_PAGE) return
    Reading("第 ${offset + 1}–${minOf(count, offset + MEASUREMENT_PAGE)} 条 / 共 $count 条")
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action("上一页", Modifier.weight(1f), enabled && offset > 0) { change(offset - MEASUREMENT_PAGE) }
        Action("下一页", Modifier.weight(1f), enabled && offset + MEASUREMENT_PAGE < count) { change(offset + MEASUREMENT_PAGE) }
    }
}

@Composable private fun MeasurementResults(control: Measurements, page: MeasurementPage) {
    val scope = rememberCoroutineScope()
    val phase = when (page.phase) { "running" -> "测试中"; "complete" -> "已完成"; else -> "已取消" }
    Text("$phase / ${page.completed} / ${page.total}", Modifier.semantics { liveRegion = LiveRegionMode.Polite }, fontWeight = FontWeight.Bold)
    val remainder = page.total - page.completed
    if (page.running) {
        Reading("在测 1 个，未测 ${remainder - 1} 个。停止会中断请求，保留已有结果。")
        Action("停止测试", Modifier.fillMaxWidth(), !control.busy, primary = true) { scope.launch { control.stop(page) } }
    } else {
        if (remainder > 0) Reading("已取消 / $remainder 个节点未测完。")
        if (page.exportable) Action("查看脱敏报告", Modifier.fillMaxWidth(), !control.busy, primary = true) {
            scope.launch { control.report(page) }
        }
        Action("清空测试结果", Modifier.fillMaxWidth(), !control.busy) { scope.launch { control.clear(page) } }
    }
    Pager(page.offset, page.completed, !control.busy) { scope.launch { control.page(it) } }
    for (row in page.rows) {
        HorizontalDivider()
        Text("${row.index + 1} / ${row.name}", fontWeight = FontWeight.Bold)
        Reading(when (row.result) {
            "ok" -> "成功 │ 握手 ${row.handshake} ms │ 延迟 ${row.delay} ms"
            "timeout" -> "超时"
            "rejected" -> "失败 / 已拒绝"
            "connect" -> "失败 / 无法连接"
            "tls" -> "失败 / TLS 握手"
            "http" -> "失败 / HTTP 响应异常"
            else -> "失败 / 目标无效"
        })
        Reading(when {
            !page.exitRequested -> "出口 / 未测"
            row.exit != null -> "出口 IP / ${row.exit}"
            else -> "出口 / 未取得观测结果"
        })
    }
}
