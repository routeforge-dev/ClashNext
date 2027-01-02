package zone.routeforge.clashnext.android

import android.content.ActivityNotFoundException
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.util.UUID
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable internal fun CaptureTools(vpn: VpnState) {
    val session = Tunnel.session?.takeIf { it.id == vpn.sessionId && it.isLiveTun() }
    Panel("当前 TUN 抓包", "TUN CAPTURE", TitleInk.Requests) {
        if (session == null) {
            Reading("当前没有已授权且可用的 TUN。仅本地端口不接管系统流量。可在首页手动连接增强模式，或选择下方隔离样例。")
        } else key(session) {
            var open by remember { mutableStateOf(false) }
            Reading("只记录本次 VPN 中一个对端的固定包头。打开面板仅读取状态，不会自动抓包。")
            Action("打开当前抓包", Modifier.fillMaxWidth(), primary = true) { open = true }
            if (open) HeaderDialog(session) { open = false }
        }
    }
    Panel("隔离样例", "SAMPLE CAPTURE", TitleInk.Dns) {
        Reading("独立引擎生成一对 DNS 请求和响应，不读取当前连接。无需 VPN。")
        DnsLabEntry(capture = true)
    }
}

@Composable private fun HeaderDialog(session: Session, dismiss: () -> Unit) {
    val activity = LocalContext.current as? ComponentActivity ?: return
    val scope = rememberCoroutineScope()
    val control = remember(session) { TunCapture(session, activity.contentResolver) }
    val creator = rememberLauncherForActivityResult(CreateLocalFile) { uri -> scope.launch { control.save(uri) } }
    fun close() {
        control.close()
        dismiss()
    }
    DisposableEffect(control) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE && !control.saving) close()
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer); control.close() }
    }
    LaunchedEffect(control) { control.refresh() }
    if (control.reading?.phase == HeaderPhase.Recording) LaunchedEffect(control) {
        while (true) {
            delay(1000)
            control.refresh()
        }
    }
    Dialog(onDismissRequest = { if (!control.saving) close() },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        val scroll = rememberScrollState()
        val reading = control.reading
        val review = control.review
        val status = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
        LaunchedEffect(reading?.phase, review) { scroll.scrollTo(0) }
        Column(Modifier.fillMaxWidth().verticalScroll(scroll)) {
            Panel("当前 TUN 抓包", "TUN CAPTURE", TitleInk.Requests) {
                if (control.message.isNotEmpty()) Text(control.message, status)
                when {
                    control.saving -> Text("正在导出 PCAP…", status)
                    reading == null -> if (control.busy) Text("正在读取状态…", status) else {
                        Action("刷新抓包状态", Modifier.fillMaxWidth()) { scope.launch { control.refresh() } }
                    }
                    review != null -> {
                        val target = review.target
                        Text("确认仅本次抓包？", fontWeight = FontWeight.Bold)
                        Reading("对端 IP / ${target.peer}")
                        Reading("端口 / ${target.port}　${target.protocol.name} / ${target.direction.label}")
                        HorizontalDivider()
                        Reading("仅限有权记录的流量。固定包头含双方 IP 和端口，不含正文，不解密 TLS。最多 60 秒或 256 包，先到即停。离开即清除。")
                        Action("同意并开始抓包", Modifier.fillMaxWidth(), primary = true) { scope.launch { control.confirm(review) } }
                        Action("取消抓包", Modifier.fillMaxWidth(), onClick = control::cancelReview)
                    }
                    reading.phase == HeaderPhase.Idle -> HeaderForm(control)
                    else -> {
                        val label = when (reading.reason) {
                            "limit" -> "达到包数上限"
                            "timeout" -> "已到时限"
                            else -> if (reading.phase == HeaderPhase.Stopped) "已停止" else "抓包中"
                        }
                        Text("$label / ${reading.packets} 包", status, fontWeight = FontWeight.Bold)
                        Reading("最多 60 秒或 256 包。只在内存中保留固定包头，离开即清除。")
                        if (reading.phase == HeaderPhase.Recording) {
                            Action("停止抓包", Modifier.fillMaxWidth(), !control.busy, primary = true) {
                                scope.launch { control.stop(reading) }
                            }
                        } else if (reading.exportable) {
                            Reading("PCAP 含双方 IP 和端口，请只在本地私密目录新建文件。不会覆盖或分享。")
                            Action("另存 PCAP", Modifier.fillMaxWidth(), !control.busy, primary = true) {
                                if (control.approve(reading)) {
                                    try { creator.launch("ClashNext-TUN-${UUID.randomUUID()}.pcap") }
                                    catch (_: ActivityNotFoundException) { control.pickerFailed() }
                                    catch (_: SecurityException) { control.pickerFailed() }
                                }
                            }
                        } else Reading("没有匹配的包，清除后可重新设置目标。")
                        Action("清除抓包", Modifier.fillMaxWidth(), !control.busy) { scope.launch { control.clear(reading) } }
                    }
                }
                if (!control.saving) Action("关闭抓包", Modifier.fillMaxWidth(), onClick = ::close)
            }
        }
    }
}

@Composable private fun HeaderForm(control: TunCapture) {
    var peer by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("") }
    var protocol by remember { mutableStateOf(HeaderProtocol.TCP) }
    var direction by remember { mutableStateOf(HeaderDirection.Out) }
    val keyboard = LocalSoftwareKeyboardController.current
    val target = remember(peer, port, protocol, direction) { HeaderTarget.parse(peer, port, protocol, direction) }
    Reading("未抓包 / 仅限单个数值 IP 和端口，不接受域名、网段或通配符。")
    OutlinedTextField(peer, { peer = it }, Modifier.fillMaxWidth(), singleLine = true, enabled = !control.busy,
        label = { Text("对端 IP（IPv4 或 IPv6）") },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, autoCorrectEnabled = false))
    OutlinedTextField(port, { port = it }, Modifier.fillMaxWidth(), singleLine = true, enabled = !control.busy,
        label = { Text("端口（1–65535）") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
    Segments(HeaderProtocol.entries.map { it.name }, protocol.ordinal, !control.busy, labelPrefix = "协议 / ") {
        protocol = HeaderProtocol.entries[it]
    }
    Segments(HeaderDirection.entries.map { it.label }, direction.ordinal, !control.busy, labelPrefix = "方向 / ") {
        direction = HeaderDirection.entries[it]
    }
    Reading("出站：本机进入引擎。入站：引擎返回本机。")
    if (peer.isNotEmpty() && port.isNotEmpty() && target == null) Reading("请检查 IP 和端口，不能使用未指定地址或组播地址。")
    Action("核对抓包范围", Modifier.fillMaxWidth(), target != null && !control.busy, primary = true) {
        keyboard?.hide()
        target?.let(control::prepare)
    }
}
