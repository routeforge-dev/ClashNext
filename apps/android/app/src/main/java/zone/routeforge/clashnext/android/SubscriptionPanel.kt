package zone.routeforge.clashnext.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import java.text.DateFormat
import java.util.Date

@Composable internal fun SubscriptionEntry(inspector: ProfileInspector, vpn: VpnState, modifier: Modifier, initiallyOpen: Boolean) {
    val library = inspector.subscriptions
    var open by remember { mutableStateOf(initiallyOpen) }
    Action("管理订阅", modifier, enabled = !inspector.busy) { open = true }
    if (!open || !library.active) return
    DisposableEffect(library) {
        onDispose {
            library.addressInput = ""
            library.dismissReview()
        }
    }
    fun close() {
        if (!inspector.busy) {
            library.dismissReview()
            open = false
        }
    }
    Dialog(onDismissRequest = ::close, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        val review = library.review
        var adding by remember { mutableStateOf(false) }
        key(review, adding) {
            Column(Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState())) {
                Panel(if (review != null) "审阅${review.source.title}" else "配置订阅", "SUBSCRIPTIONS", TitleInk.Subscriptions) {
                    if (library.message.isNotEmpty()) Text(library.message, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    when {
                        review != null -> SubscriptionComparison(inspector, review)
                        adding -> SubscriptionInput(library) { adding = false }
                        else -> {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Action("添加订阅", Modifier.weight(1f), enabled = library.editable) { adding = true }
                                Action("关闭订阅", Modifier.weight(1f), enabled = !inspector.busy, onClick = ::close)
                            }
                            if (vpn.phase != Phase.Offline) Reading("连接中仅可管理和刷新。断开后才能审阅、切换或恢复。")
                            if (vpn.phase == Phase.Live) ProbeControls(vpn)
                            if (library.sources.isEmpty() && library.ready) Reading("添加 HTTPS 地址后，手动刷新并审阅配置。")
                            Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                for (source in library.sources) key(source.id) {
                                    val current = source.id == (Tunnel.session?.profile ?: inspector.profile)?.sourceId
                                    Action(source.title, Modifier.fillMaxWidth(), enabled = !inspector.busy,
                                        selected = library.selected == source.id) { library.select(source) }
                                    Reading(buildString {
                                        if (current) append("当前来源 / ")
                                        append(profileFormats[source.format])
                                        if (source.automatic) append(" / 自动更新")
                                        append(" / ")
                                        append(when {
                                            library.fetching == source.id -> "正在下载并校验…"
                                            !library.hasAddress(source) -> "需重新输入地址"
                                            source.problem != null -> source.problem.message
                                            source.pending != null -> "待审阅"
                                            source.succeeded != 0L -> "上次刷新成功"
                                            else -> "尚未刷新"
                                        })
                                    })
                                }
                            }
                            library.sources.find { it.id == library.selected }?.let { source ->
                                key(source.id) { SubscriptionControls(inspector, source, vpn.phase == Phase.Offline) }
                            }
                            Action("重新读取订阅", enabled = !library.busy && !inspector.busy, onClick = library::reload)
                        }
                    }
                }
            }
        }
    }
}

@Composable internal fun ProbeControls(vpn: VpnState) {
    val probes = vpn.probes
    val before = vpn.network
    if (vpn.phase != Phase.Live) {
        Reading("连接本地端口或 VPN 后，可为本次连接授权定期测速。")
        return
    }
    if (probes == null || before == null) {
        Reading("无法确认定期测速状态。请等待刷新或断开连接。")
        return
    }
    if (before.guard == KernelGuard.Blocked) {
        Reading("内核已阻断，定期测速已停止。请先在网络增强中解除阻断。")
        return
    }
    var confirming by remember(before) { mutableStateOf(false) }
    var busy by remember(before) { mutableStateOf(false) }
    fun request(enabled: Boolean) {
        confirming = false
        busy = !Tunnel.changeProbes(probes.session, enabled, before)
    }
    if (busy) Reading("连接繁忙或状态已变化，请重新核对。")
    if (probes.failed) Reading(if (probes.enabled) "未能停止，请重试或断开连接。" else "未开启测速，请检查是否有可测速的自动组。")
    when {
        probes.pending != null -> Reading("正在核对本次测速状态…")
        probes.enabled -> {
            Text("本次定期测速已开启 / 每轮结束后等待 300 秒")
            Reading("测速会访问配置指定的地址。重载或断开后授权失效。")
            Action("停止定期测速") { request(false) }
        }
        confirming -> {
            Text("仅为本次${if (probes.session.local) "本地端口" else "VPN"}连接开启定期测速？")
            Reading("立即访问配置指定的测速地址。每轮结束后等待 300 秒再测，并非固定每 300 秒启动。仅测 URL-Test、Fallback、LoadBalance、Smart 自动组。可能访问第三方和局域网，仅在信任配置时授权。重载或断开后授权失效。")
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Action("取消测速", Modifier.weight(1f)) { confirming = false }
                Action("授权本次测速", Modifier.weight(1f), primary = true) { request(true) }
            }
        }
        else -> {
            Reading("本次定期测速未开启。新连接需重新授权。")
            Action("开启定期测速", enabled = vpn.guardPending == null && vpn.capture?.pending == null) { confirming = true }
        }
    }
}
@Composable private fun SubscriptionInput(library: Subscriptions, close: () -> Unit) {
    val address = library.addressInput
    var format by remember { mutableIntStateOf(0) }
    val keyboard = LocalSoftwareKeyboardController.current
    Reading("使用公网域名和 HTTPS 443，最多 8192 字节。支持查询参数，不接受用户名、密码、片段或重定向。配置上限 8 MiB。")
    OutlinedTextField(address, { library.addressInput = it }, Modifier.fillMaxWidth(), singleLine = true,
        label = { Text("HTTPS 订阅地址") }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        visualTransformation = PasswordVisualTransformation())
    Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        profileFormats.forEachIndexed { index, label ->
            Action(label, Modifier.fillMaxWidth(), selected = format == index) { format = index }
        }
    }
    Reading("地址由 Android 密钥库加密。若不可用，地址仅留在本次前台会话。配置可能含凭据，将保存在不参与备份的应用私有目录。")
    Reading("添加不会发起下载。刷新使用当前网络，不绕过 VPN；不使用 HTTP 代理或 Cookie。")
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action("取消添加", Modifier.weight(1f)) { library.addressInput = ""; close() }
        Action("保存订阅", Modifier.weight(1f), enabled = address.isNotEmpty() && library.editable, primary = true) {
            keyboard?.hide()
            library.add(address, format)
            library.addressInput = ""
            close()
        }
    }
}

@Composable private fun SubscriptionControls(inspector: ProfileInspector, source: SubscriptionSource, offline: Boolean) {
    val library = inspector.subscriptions
    val enabled = library.editable && !inspector.busy
    val available = enabled && offline && inspector.canReviewSubscription
    var removing by remember(source) { mutableStateOf(false) }
    HorizontalDivider()
    Text("${source.title} / 版本与恢复", fontWeight = FontWeight.Bold)
    if (source.succeeded != 0L) Reading("上次成功 / " + remember(source.succeeded) {
        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(source.succeeded))
    })
    if (source.sealedAddress == null) Reading(if (library.hasAddress(source)) "地址仅在本次前台会话有效。"
        else "请通过添加订阅重新输入原地址，已有版本仍可审阅。")
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Action(if (source.problem == null) "手动刷新" else "重试刷新", Modifier.weight(1f),
            enabled = enabled && library.hasAddress(source)) { library.refresh(source) }
        Action(if (source.automatic) "关闭自动更新" else "开启自动更新", Modifier.weight(1f),
            enabled = enabled && (source.automatic || library.hasAddress(source))) { library.toggleAutomatic(source) }
    }
    Reading("默认关闭。开启后仅在应用前台每 6 小时检查一次；到期立即检查。只下载并校验，有待审阅版本时暂停，不自动应用。")
    fun preview(revision: String) = inspector.previewSubscription(source, revision)
    source.pending?.let {
        Action("审阅新版本", Modifier.fillMaxWidth(), enabled = available, primary = true) { preview(it) }
        Action("放弃新版本", enabled = enabled) { library.discard(source) }
    }
    source.confirmed?.let {
        Action("切换到已确认版本", Modifier.fillMaxWidth(), enabled = available) { preview(it) }
    }
    source.usable?.let {
        Action("恢复上次连接成功的版本", Modifier.fillMaxWidth(), enabled = available) { preview(it) }
    }
    source.previous?.takeUnless { it == source.usable }?.let {
        Action("回退到上一版本", Modifier.fillMaxWidth(), enabled = available) { preview(it) }
    }
    if (!removing) Action("移除订阅", enabled = enabled) { removing = true }
    else {
        Text("移除${source.title}的地址和全部订阅副本？当前配置、连接、已保存的策略选择和模块不会删除。")
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Action("取消移除", Modifier.weight(1f)) { removing = false }
            Pill("确认移除", Modifier.weight(1f), enabled = enabled, destructive = true) { library.remove(source) }
        }
    }
}

@Composable private fun SubscriptionComparison(inspector: ProfileInspector, review: SubscriptionReview) {
    val counts = review.profile.counts
    Reading("${profileFormats[review.profile.format]} / ${takeoverTitle(review.local)}")
    Reading("节点 ${counts.field("nodes")} / 策略组 ${counts.field("groups")} / 规则 ${counts.field("rules")}")
    Reading("SHA-256 / ${review.revision}")
    review.diff?.let { Diff(it, review.source.title) } ?: Reading("没有当前配置，无法对照原文。")
    if (review.invalidChoices) {
        Text(SubscriptionProblem.Choices.message)
        Reading("清除后将跟随此订阅的默认选择，可能使用直连。不会应用此版本，需再次审阅。")
        Action("确认清除此订阅的选择", enabled = !inspector.busy) { inspector.confirmSubscription(review, clear = true) }
    } else {
        Reading("下次连接 / ${modeTitle(review.mode)} / 已保存 ${review.selections.members?.size ?: 0} 项选择")
        if (counts.optInt("rules") == 0) Text("此配置没有路由规则。未匹配的流量可能直连。")
        Text("只替换当前离线配置，不连接、不授权。请核对路由模式与策略，默认成员可能为直连。")
        Action("确认切换订阅", Modifier.fillMaxWidth(), enabled = !inspector.busy, primary = true) {
            inspector.confirmSubscription(review, clear = false)
        }
    }
    Action("取消审阅订阅", enabled = !inspector.busy, onClick = inspector.subscriptions::dismissReview)
}
