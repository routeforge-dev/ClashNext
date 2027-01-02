package zone.routeforge.clashnext.android

import android.content.ActivityNotFoundException
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.util.UUID
import kotlinx.coroutines.launch

@Composable internal fun DnsLabEntry(capture: Boolean) {
    val activity = LocalContext.current as? ComponentActivity ?: return
    var open by remember { mutableStateOf(false) }
    Action(if (capture) "抓取隔离样例" else "DNS 自测", Modifier.fillMaxWidth()) { open = true }
    if (!open) return
    val scope = rememberCoroutineScope()
    val lab = remember(activity) { DnsLab(activity.contentResolver, scope) }
    val creator = rememberLauncherForActivityResult(CreateLocalFile) { uri -> scope.launch { lab.save(uri) } }
    fun close() {
        lab.close()
        open = false
    }
    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE && !lab.saving) close()
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer); lab.close() }
    }
    Dialog(onDismissRequest = { if (!lab.saving) close() },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        val scroll = rememberScrollState()
        val reading = lab.reading
        LaunchedEffect(reading, lab.message) { scroll.scrollTo(0) }
        Column(Modifier.fillMaxWidth().verticalScroll(scroll)) {
            Panel(if (capture) "隔离样例抓包" else "DNS 自测", if (capture) "SAMPLE CAPTURE" else "DNS TEST", TitleInk.Dns) {
                Reading("仅在应用内用独立 TUN 引擎自测 DNS。不联网、不改配置，不测试当前连接或真实出口。")
                Segments(LabMode.entries.map { it.label }, lab.mode.ordinal, enabled = !lab.saving,
                    labelPrefix = "自测模式 / ", fitLongLabels = true) { lab.select(LabMode.entries[it]) }
                val status = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
                when {
                    lab.running -> {
                        Text("正在自测 ${lab.mode.label}…", status)
                        Action("取消自测", Modifier.fillMaxWidth(), onClick = lab::clear)
                    }
                    lab.saving -> Text("正在导出 PCAP…", status)
                    else -> {
                        if (lab.message.isNotEmpty()) Text(lab.message, status)
                        if (reading != null) {
                            HorizontalDivider()
                            Text("自测成功 / ${reading.mode.label}", status, fontWeight = FontWeight.Bold)
                            Reading("解析地址 / ${reading.address}")
                            Reading("耗时 / ${reading.elapsedUs} 微秒　抓包 / ${reading.packets} 个")
                            if (capture && reading.packets > 0) {
                                Reading("仅新建本地文件，不覆盖、不分享。")
                                Action("导出 PCAP", Modifier.fillMaxWidth()) {
                                    if (lab.approve(reading)) {
                                        try { creator.launch("ClashNext-DNS-${UUID.randomUUID()}.pcap") }
                                        catch (_: ActivityNotFoundException) { lab.pickerFailed() }
                                        catch (_: SecurityException) { lab.pickerFailed() }
                                    }
                                }
                            }
                        }
                        if (reading != null || lab.message.isNotEmpty()) {
                            Action("清除结果", Modifier.fillMaxWidth(), onClick = lab::clear)
                            HorizontalDivider()
                        }
                        if (capture) {
                            Reading("只抓本次自测的 DNS 请求和响应，不抓设备流量。结果只留在内存，关闭即清除。")
                            Action("同意抓包并测试一次", Modifier.fillMaxWidth(), primary = true) { lab.start(capture = true) }
                        } else {
                            Action("开始测试（不抓包）", Modifier.fillMaxWidth(), primary = true) { lab.start(capture = false) }
                        }
                    }
                }
                if (!lab.saving) Action("关闭自测", Modifier.fillMaxWidth(), onClick = ::close)
            }
        }
    }
}
