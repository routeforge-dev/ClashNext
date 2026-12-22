@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package zone.routeforge.clashnext.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import kotlinx.coroutines.launch
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.activity.SystemBarStyle
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    private val inspector: ProfileInspector by viewModels()
    private var routingRequested by mutableStateOf(false)

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == OPEN_ROUTING) routingRequested = true
    }

    override fun onResume() {
        super.onResume()
        inspector.subscriptions.resume()
    }

    override fun onPause() {
        inspector.subscriptions.pause()
        super.onPause()
    }
    override fun onStop() {
        if (!isChangingConfigurations) inspector.stopLocal()
        super.onStop()
    }

    private val openDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(inspector::inspect)
    }
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        val approved = it.resultCode == RESULT_OK && runCatching { VpnService.prepare(this) == null }.getOrDefault(false)
        startAuthorized(approved)
    }
    private fun startAuthorized(approved: Boolean) {
        val p = inspector.consumeConsent(approved)
        if (p == null) {
            inspector.feedback = if (approved) "配置或连接状态已变化，请重新连接。"
                else "VPN permission declined. Offline inspection is available."
            return
        }
        val session = Tunnel.begin(p) ?: return
        try { startForegroundService(Intent(this, InstrumentVpnService::class.java).setAction(InstrumentVpnService.START)) }
        catch (_: RuntimeException) { Tunnel.finish(session, "VPN could not start.") }
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null && intent.action == OPEN_ROUTING) routingRequested = true
        setContent {
            val navigation = rememberSaveable { mutableStateOf(Page.Home) }
            LaunchedEffect(routingRequested) {
                if (routingRequested) {
                    navigation.value = Page.Policy
                    routingRequested = false
                }
            }
            val prefs = remember { getSharedPreferences("appearance", MODE_PRIVATE) }
            var theme by remember { mutableStateOf(prefs.getString("theme", "跟随系统") ?: "跟随系统") }
            val dark = theme == "深色" || (theme == "跟随系统" && isSystemInDarkTheme())
            SideEffect {
                val bars = if (dark) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    else SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.DKGRAY)
                enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT), navigationBarStyle = bars)
            }
            EndfieldTheme(dark) {
                val vpn by Tunnel.state.collectAsState()
                val scope = rememberCoroutineScope()
                Instrument(inspector, vpn, navigation, theme, setTheme = { choice ->
                    theme = choice
                    prefs.edit().putString("theme", choice).apply()
                }, open = {
                    try { openDocument.launch(arrayOf("*/*")) }
                    catch (_: ActivityNotFoundException) { inspector.feedback = "System document picker unavailable." }
                }, connect = connect@{
                    if (inspector.localOnly) {
                        inspector.startLocal()
                        return@connect
                    }
                    scope.launch {
                        if (inspector.preflightVpn() == null || !inspector.requestConsent()) return@launch
                        try {
                            val request = VpnService.prepare(this@MainActivity)
                            if (request == null) startAuthorized(true) else consent.launch(request)
                        } catch (_: RuntimeException) {
                            inspector.consumeConsent(false)
                            inspector.feedback = "VPN permission unavailable."
                        }
                    }
                }, share = { report ->
                    startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
                        .putExtra(Intent.EXTRA_TEXT, report), "Share redacted diagnostics"))
                })
            }
        }
    }
}

private val Signal: Color @Composable get() = MaterialTheme.colorScheme.tertiaryContainer
private val CommandInk = Color(0xFF161616)
private val CommandText = Color(0xFFECEDEF)
private val CommandMuted = Color(0xFFB4B7BF)
private val Cut = CutCornerShape(bottomEnd = 5.dp)
private val Mechanical = CubicBezierEasing(0.7f, 0f, 0.2f, 1f)

@OptIn(androidx.compose.ui.text.ExperimentalTextApi::class)
private fun saira(weight: Int, width: Float) = FontFamily(Font(R.font.saira,
    weight = FontWeight(weight),
    variationSettings = FontVariation.Settings(FontVariation.weight(weight), FontVariation.width(width))))

private val LabelFace = saira(600, 125f)
private val NumberFace = saira(700, 112f)
private val EyebrowStyle = TextStyle(fontFamily = LabelFace, fontWeight = FontWeight.SemiBold,
    fontSize = 11.sp, lineHeight = 16.sp, letterSpacing = 0.sp)

@Composable private fun EndfieldTheme(dark: Boolean, content: @Composable () -> Unit) {
    val square = CutCornerShape(0.dp)
    val scheme = if (dark) darkColorScheme(
        background = Color(0xFF15161C), surface = Color(0xFF1D1F27), surfaceContainer = Color(0xFF1D1F27),
        tertiaryContainer = Color(0xFFD6D119), onTertiaryContainer = CommandInk, inverseSurface = Color(0xFF2C2F3B),
        onBackground = CommandText, onSurface = CommandText, primary = CommandText, onPrimary = CommandInk,
        onSurfaceVariant = Color(0xFFA9ADB8), outline = Color(0xFF7D8190),
        outlineVariant = Color(0xFF3A3E4C), surfaceVariant = Color(0xFF262935), error = CommandText,
    ) else lightColorScheme(
        background = Color(0xFFF6F5F0), surface = Color.White, surfaceContainer = Color.White,
        tertiaryContainer = Color(0xFFE5DF19), onTertiaryContainer = CommandInk, inverseSurface = Color(0xFF33353D),
        onBackground = Color(0xFF1E2027), onSurface = Color(0xFF1E2027), primary = Color(0xFF1E2027), onPrimary = Color.White,
        onSurfaceVariant = Color(0xFF5E5A60), outline = Color(0xFF8E8A86),
        outlineVariant = Color(0xFFCFCCC0), surfaceVariant = Color(0xFFECEAE2), error = CommandInk,
    )
    MaterialTheme(colorScheme = scheme, shapes = Shapes(square, square, square, square, square), content = content)
}

@Composable private fun Eyebrow(text: String, color: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Text("// $text", Modifier.clearAndSetSemantics {}, color = color, style = EyebrowStyle)
}

@Composable private fun SectionTitle(title: String, label: String, large: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        if (label.isNotEmpty()) Eyebrow(label)
        Text(title, Modifier.semantics { heading() }, fontWeight = FontWeight.Bold,
            style = if (large) MaterialTheme.typography.headlineMedium else MaterialTheme.typography.titleMedium)
    }
}

@Composable internal fun Panel(title: String, label: String = "", content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)) {
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionTitle(title, label)
            content()
        }
    }
}

@Composable private fun Record(title: String, content: @Composable ColumnScope.() -> Unit) {
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    Column(Modifier.fillMaxWidth().padding(vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
        content()
    }
}

@Composable internal fun Reading(text: String) = Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant,
    style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"))

@Composable private fun EmptyState(text: String) {
    val colors = MaterialTheme.colorScheme
    Row(Modifier.fillMaxWidth().background(colors.surface), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(16.dp).height(48.dp).drawBehind {
            clipRect {
                var x = -size.height
                while (x < size.width) {
                    drawLine(colors.onSurface.copy(alpha = .22f), Offset(x, size.height), Offset(x + size.height, 0f), 1.5.dp.toPx())
                    x += 9.2.dp.toPx()
                }
            }
        })
        Text(text, Modifier.weight(1f).padding(12.dp), style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable internal fun Action(label: String, modifier: Modifier = Modifier, enabled: Boolean = true,
                               primary: Boolean = false, selected: Boolean? = null, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val focused by interaction.collectIsFocusedAsState()
    val wipe by animateFloatAsState(if (pressed) 1f else 0f, tween(if (pressed) 100 else 200, easing = Mechanical), label = "press")
    val accented = enabled && (primary || selected == true)
    val fill = if (accented) Signal else colors.surfaceVariant
    val text = if (accented) CommandInk else if (enabled) colors.onSurface else colors.onSurfaceVariant
    val input = if (selected == null) Modifier.clickable(interaction, indication = null, enabled = enabled, role = Role.Button, onClick = onClick)
        else Modifier.selectable(selected, interaction, indication = null, enabled = enabled, role = Role.RadioButton, onClick = onClick)
    Box(modifier.heightIn(min = 48.dp).clip(Cut).drawBehind {
        drawRect(fill)
        drawRect(text.copy(alpha = .12f), size = Size(size.width * wipe, size.height))
        if (enabled && (accented || colors.onSurface == CommandText)) {
            val edge = text.copy(alpha = if (accented) .66f else .48f)
            val inset = 3.dp.toPx()
            if (size.width > 2 * inset) {
                drawRect(edge, topLeft = Offset(inset, inset), size = Size(size.width - 2 * inset, size.height - 2 * inset),
                    style = androidx.compose.ui.graphics.drawscope.Stroke(1.dp.toPx()))
            }
            if (size.width >= 56.dp.toPx()) repeat(3) { i ->
                val x = size.width - (6 + 4 * i).dp.toPx()
                drawLine(text.copy(alpha = .3f), Offset(x, 5.dp.toPx()), Offset(x - 5.dp.toPx(), 10.dp.toPx()), 1.dp.toPx())
            }
        }
    }.then(if (focused) Modifier.border(2.dp, text, Cut) else if (accented) Modifier.border(1.dp, CommandInk, Cut) else Modifier).then(input)
        .padding(horizontal = 12.dp, vertical = 8.dp), contentAlignment = Alignment.Center) {
        Text(label, color = text, textAlign = TextAlign.Center, style = MaterialTheme.typography.labelLarge,
            fontWeight = if (primary || selected == true) FontWeight.Bold else FontWeight.Medium)
    }
}

private enum class Page(val tab: String, val english: String, val title: String, val section: String) {
    Home("首页", "HOME", "运行总览", "OVERVIEW"),
    Policy("策略", "POLICY", "路由策略", "ROUTING POLICY"),
    Connections("请求", "REQUESTS", "请求与实时连接", "REQUESTS"),
    Profile("配置", "PROFILE", "配置管理", "PROFILE MANAGEMENT"),
    More("更多", "MORE", "工具与设置", "TOOLS & SETTINGS"),
}

private val Phase.label: String get() = when (this) {
    Phase.Offline -> "VPN 已停止"
    Phase.Starting -> "VPN 正在启动"
    Phase.Live -> "VPN 已连接"
    Phase.Stopping -> "VPN 正在断开"
}

@Composable private fun CommandBar(vpn: VpnState) {
    Row(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.inverseSurface).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
        .padding(horizontal = 16.dp, vertical = 10.dp), horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text("ClashNext", Modifier.weight(1f), color = CommandText, fontFamily = LabelFace,
            fontWeight = FontWeight.SemiBold, fontSize = 18.sp)
        val state = when (vpn.phase) {
            Phase.Offline -> "未连接"
            Phase.Starting -> "启动中"
            Phase.Live -> "已连接"
            Phase.Stopping -> "断开中"
        }
        Text(state, Modifier.border(1.dp, CommandMuted).padding(horizontal = 8.dp, vertical = 4.dp),
            color = CommandText, style = MaterialTheme.typography.labelMedium)
    }
}

@Composable private fun Tabs(page: Page, onChange: (Page) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth().background(colors.surface)) {
        HorizontalDivider(color = colors.outlineVariant)
        Row(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
            .widthIn(max = 720.dp).fillMaxWidth().align(Alignment.CenterHorizontally).selectableGroup().padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(3.dp)) {
            listOf(Page.Home, Page.Policy, Page.Connections, Page.Profile).forEach { tab ->
                val selected = page == tab || (page == Page.More && tab == Page.Profile)
                val interaction = remember { MutableInteractionSource() }
                val focused by interaction.collectIsFocusedAsState()
                val pressed by interaction.collectIsPressedAsState()
                val foreground = if (selected) CommandInk else colors.onSurface
                val fill = if (selected) Signal else if (pressed) colors.surfaceVariant else colors.surface
                Column(Modifier.weight(1f).heightIn(min = 56.dp).clip(Cut).background(fill)
                    .then(if (focused) Modifier.border(2.dp, foreground, Cut) else if (selected) Modifier.border(1.5.dp, foreground, Cut) else Modifier)
                    .selectable(selected, interaction, indication = null, role = Role.Tab) { onChange(tab) }
                    .clearAndSetSemantics { contentDescription = tab.tab }
                    .padding(horizontal = 2.dp, vertical = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                    Text(tab.english, Modifier.clearAndSetSemantics {}, color = foreground,
                        style = EyebrowStyle.copy(fontSize = 9.sp), textAlign = TextAlign.Center)
                    Text(tab.tab, color = foreground, style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal, textAlign = TextAlign.Center)
                }
            }
        }
    }
}

@Composable private fun Instrument(inspector: ProfileInspector, vpn: VpnState, navigation: MutableState<Page>,
                                   theme: String, setTheme: (String) -> Unit,
                                   open: () -> Unit, connect: () -> Unit, share: (String) -> Unit) {
    var page by navigation
    inspector.modePreview?.let { ModeConfirmation(it, vpn, inspector) }
    inspector.selectionPreview?.let { SelectionConfirmation(it, inspector) }
    androidx.activity.compose.BackHandler(enabled = page == Page.More) { page = Page.Profile }
    val session = Tunnel.session
    LaunchedEffect(session, vpn.phase) {
        if (session != null && vpn.phase == Phase.Live) inspector.subscriptions.connected(session)
    }
    val command: (Command) -> Unit = { session?.commands?.offer(it) }
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            CommandBar(vpn)
            key(page) {
                val viewport = Modifier.weight(1f).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                if (page == Page.Home) {
                    BoxWithConstraints(viewport.fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                        Console(inspector, vpn, connect, { session?.let(Tunnel::stop) },
                            openProfile = { page = Page.Profile }, openPolicy = { page = Page.Policy },
                            openRequests = { page = Page.Connections }, wide = maxWidth >= 900.dp)
                    }
                } else Column(viewport
                    .widthIn(max = 720.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    SectionTitle(page.title, page.section, large = true)
                    if (vpn.note.isNotEmpty()) {
                        Text(vpn.note, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    }
                    when (page) {
                        Page.Home -> Unit
                        Page.Policy -> { Routes(inspector, vpn, command); Metrics(vpn.snapshot) }
                        Page.Connections -> {
                            vpn.capture?.let { capture ->
                                key(capture.session) { RequestPanel(capture) }
                            }
                            Connections(vpn, command)
                        }
                        Page.Profile -> Panel("本地配置", "LOCAL PROFILE") {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Action("工具与设置", Modifier.weight(1f)) { page = Page.More }
                                SubscriptionEntry(inspector, vpn, Modifier.weight(1f))
                            }
                            Text(inspector.feedback)
                            inspector.profile?.let { profile ->
                                Text(profileFormats[profile.format])
                                inspector.subscriptions.sources.find { it.id == profile.sourceId }?.let { Reading("当前来源 / ${it.title}") }
                                Reading("节点 ${profile.counts.field("nodes")} · 策略组 ${profile.counts.field("groups")} · 规则 ${profile.counts.field("rules")}")
                                if (session != null && session.local && vpn.phase == Phase.Live && !session.stopping &&
                                    session.profile === profile && profile.format == 0 && !profile.sampleOnly && profile.sourceId != null) {
                                    key(session) { SessionRewrite(inspector, session) }
                                }
                            }
                            Action(if (inspector.profile == null) "导入文件" else "比较新配置", primary = true,
                                enabled = !inspector.busy && inspector.comparison == null && vpn.phase == Phase.Offline, onClick = open)
                            if (inspector.comparison == null) {
                                Action("打开示例配置", enabled = !inspector.busy && vpn.phase == Phase.Offline,
                                    onClick = inspector::openSample)
                                if (inspector.profile != null && vpn.phase == Phase.Offline) {
                                    Action("编辑源文本", enabled = !inspector.busy, onClick = inspector::beginEdit)
                                    inspector.draft?.let { SourceEditor(inspector, it) }
                                }
                                if (vpn.phase == Phase.Offline && inspector.draft == null) {
                                    val current = inspector.profile
                                    var confirming by remember(current) { mutableStateOf(false) }
                                    Action("打开托管副本", enabled = !inspector.busy, onClick = inspector::openManaged)
                                    if (current != null && current.format == 0 && !current.sampleOnly) {
                                        SyncDialog(inspector, current)
                                        if (current.sourceId != null) {
                                            Action("本地模块", enabled = !inspector.busy) { inspector.openModules(current) }
                                            inspector.modules?.let { ModuleDialog(inspector, current, it) }
                                        }
                                        Action("保存托管副本", enabled = !inspector.busy) { confirming = true }
                                        if (confirming) AlertDialog(
                                            onDismissRequest = { confirming = false },
                                            title = { Text(if (current.managedRevision == null) "创建托管副本" else "更新托管副本") },
                                            text = { Text("配置可能含凭据，将以明文保存在应用私有目录。") },
                                            confirmButton = { Action("确认保存", primary = true) {
                                                confirming = false
                                                inspector.saveManaged(current)
                                            } },
                                            dismissButton = { Action("取消") { confirming = false } },
                                            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
                                        )
                                    }
                                }
                            }
                            inspector.comparison?.let { diff ->
                                Diff(diff)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Action("应用变更", Modifier.weight(1f), primary = true,
                                        enabled = !inspector.busy && vpn.phase == Phase.Offline) { inspector.resolve(true) }
                                    Action("保留当前配置", Modifier.weight(1f)) { inspector.resolve(false) }
                                }
                            }
                        }
                        Page.More -> {
                            Action("返回配置") { page = Page.Profile }
                            Panel("接管方式", "TAKEOVER") {
                                TakeoverChoices(inspector, vpn)
                                Reading(if (inspector.localOnly) "本地端口 / 仅前台" else "增强模式 / 系统 VPN")
                                RuntimeOverrides(inspector, vpn)
                            }
                            Panel("外观", "APPEARANCE") {
                                Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("浅色", "深色", "跟随系统").forEach { name ->
                                        Action(name, Modifier.weight(1f), selected = theme == name) { setTheme(name) }
                                    }
                                }
                            }
                            LocalCertificateSettings()
                            LocalCronPanel()
                            Panel("DNS 与 Fake-IP", "DNS & FAKE-IP") {
                                val takeover = vpn.snapshot?.getJSONObject("takeover")
                                if (takeover == null) EmptyState("启动本地端口或连接 VPN 后，可查询 DNS 和反查 Fake-IP。") else {
                                    Reading("DNS ${if (takeover.getBoolean("dns_enabled")) "已启用" else "已关闭"} · 嗅探 ${if (takeover.getBoolean("sniff_enabled")) "已启用" else "已关闭"}")
                                    val pool = takeover.optJSONObject("fake_ip_pool")
                                    if (pool == null) Text("暂无 Fake-IP 池观测") else {
                                        Reading("IPv4 ${pool.field("ipv4_used")} / ${pool.field("ipv4_capacity")}")
                                        Reading("IPv6 ${pool.field("ipv6_used")} / ${pool.field("ipv6_capacity")}")
                                    }
                                    if (session != null && vpn.phase == Phase.Live && !session.stopping) {
                                        key(session, vpn.liveMode) { DnsQuery(session) }
                                    }
                                }
                            }
                            RuntimeSettingsPanel(inspector, vpn)
                            Estimate(inspector)
                            Panel("脱敏诊断", "REDACTED DIAGNOSTICS") {
                                val report = diagnostics(vpn)
                                Text(report, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                Action("分享诊断") { share(report) }
                            }
                        }
                    }
                }
            }
            Tabs(page) { page = it }
        }
    }
}

@Composable private fun DnsQuery(session: Session) {
    var open by remember { mutableStateOf(false) }
    Action("DNS 查询与反查") { open = true }
    if (!open) return
    Dialog(onDismissRequest = { open = false }, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        var name by remember { mutableStateOf("") }
        var kind by remember { mutableStateOf(DnsKind.A) }
        val keyboard = LocalSoftwareKeyboardController.current
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Panel("DNS 查询", "DNS LOOKUP") {
                Reading(if (session.local) "本地端口 / 当前 DNS 策略" else "VPN / 当前 DNS 策略")
                Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    DnsKind.entries.forEach { option ->
                        Action(option.label, Modifier.weight(1f), selected = kind == option) {
                            if ((kind == DnsKind.Reverse) != (option == DnsKind.Reverse)) name = ""
                            kind = option
                        }
                    }
                }
                OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    label = { Text(if (kind == DnsKind.Reverse) "Fake-IP 地址" else "域名") })
                if (kind == DnsKind.Reverse) Reading("仅查本次连接已有的 Fake-IP 映射。")
                // Editing or dismissing disposes the old result and cancels delivery, even on A → AAAA → A.
                key(kind, name) {
                    val scope = rememberCoroutineScope()
                    var pending by remember { mutableStateOf(false) }
                    var result by remember { mutableStateOf<String?>(null) }
                    val target = name.trim()
                    val oversized = target.length > 255
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Action("关闭", Modifier.weight(1f)) { open = false }
                        Action(if (pending) "查询中…" else "查询", Modifier.weight(1f),
                            enabled = !pending && target.isNotEmpty() && !oversized, primary = true) {
                            keyboard?.hide()
                            pending = true
                            result = null
                            scope.launch {
                                val reply = session.queryDns(target, kind)
                                if (session === Tunnel.session && !session.stopping) result = reply
                                pending = false
                            }
                        }
                    }
                    if (oversized) Reading("查询内容不能超过 255 字节。")
                    result?.let {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                            style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"))
                    }
                }
            }
        }
    }
}

@Composable private fun ModeConfirmation(edit: SettingsEdit, vpn: VpnState, inspector: ProfileInspector) {
    val from = edit.before.value.routingMode ?: "跟随订阅"
    val to = edit.after.value.routingMode ?: "跟随订阅"
    val online = vpn.phase == Phase.Live
    val enabled = !inspector.busy && (online || vpn.phase == Phase.Offline)
    AlertDialog(onDismissRequest = inspector::dismissMode,
        title = { SectionTitle("保存本机路由模式？", "ROUTING MODE") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("$from → $to")
                if (online) Reading("当前运行 / ${vpn.liveMode ?: "未采样"}")
                if (edit.lanBlocked) Text(LAN_WARNING) else Reading("下次连接 / ${edit.effectiveMode ?: "跟随订阅"}")
                Reading("用于本机所有配置，不修改订阅原文。")
            }
        },
        confirmButton = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (online && edit.effectiveMode != vpn.liveMode) {
                    Action("保存并应用", enabled = enabled, primary = true) { inspector.saveMode(edit, applyNow = true) }
                }
                Action("确认保存", enabled = enabled, primary = !online || edit.effectiveMode == vpn.liveMode) {
                    inspector.saveMode(edit, applyNow = false)
                }
            }
        }, dismissButton = { Action("取消", onClick = inspector::dismissMode) })
}

// "已生效" needs a live read-back that equals the saved mode. A successful save alone never earns it.
internal fun modeReadback(live: String?, expected: String?) = when {
    live == null || expected == null -> "未确认"
    live == expected -> "已生效"
    else -> "待重连 / $expected"
}

@Composable private fun ModePreference(inspector: ProfileInspector, vpn: VpnState, quick: Boolean) {
    LaunchedEffect(vpn.phase) { inspector.refreshSettings() }
    if (inspector.settingsFeedback.isNotEmpty()) Text(inspector.settingsFeedback,
        Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    val settings = inspector.runtimeSettings
    if (settings == null) {
        Action("重新读取本机设置", enabled = !inspector.busy, onClick = inspector::reloadSettings)
        return
    }
    val enabled = inspector.canChooseTakeover && (vpn.phase == Phase.Live || vpn.phase == Phase.Offline)
    val live = vpn.liveMode
    val expected = settings.routingMode ?: Tunnel.session?.savedMode
    Reading("本机路由模式 / ${settings.routingMode ?: "跟随订阅"}")
    if (vpn.phase == Phase.Live) Reading("当前运行 / ${live ?: "未采样"} / ${modeReadback(live, expected)}")
    else Reading("下次连接使用本机设置。")
    if (quick && vpn.phase == Phase.Live) {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Action("保存当前模式", Modifier.weight(1f), enabled && live != null && live != settings.routingMode) {
                if (live != null) inspector.previewMode(live)
            }
            Action("恢复继承", Modifier.weight(1f), enabled && settings.routingMode != null) { inspector.previewMode(null) }
        }
    } else {
        SettingChoice("保存路由模式", listOf("跟随订阅" to null, "规则" to "rule", "全局" to "global", "直连" to "direct"),
            settings.routingMode, enabled, inspector::previewMode)
    }
}

@Composable private fun RuntimeSettingsPanel(inspector: ProfileInspector, vpn: VpnState) {
    Panel("本机运行设置", "LOCAL SETTINGS") {
        ModePreference(inspector, vpn, quick = false)
        val settings = inspector.runtimeSettings ?: return@Panel
        val enabled = inspector.canChooseTakeover && (vpn.phase == Phase.Live || vpn.phase == Phase.Offline)
        val status = when {
            vpn.phase != Phase.Live -> "网络与 DNS / 下次连接时校验"
            inspector.settingsPending -> "网络与 DNS 设置已保存，待重连。"
            else -> "网络与 DNS / 当前连接已加载"
        }
        Reading(status)
        val flags = listOf("跟随订阅" to null, "开启" to true, "关闭" to false)
        SettingChoice("网络 · IPv6", flags, settings.networkIPv6, enabled) { value ->
            inspector.saveSettings { it.copy(networkIPv6 = value) }
        }
        SettingChoice("DNS · IPv6", flags, settings.ipv6, enabled) { value -> inspector.saveSettings { it.copy(ipv6 = value) } }
        SettingChoice("DNS 开关", flags, settings.enabled, enabled) { value -> inspector.saveSettings { it.copy(enabled = value) } }
        if (settings.enabled == false) Text("系统 VPN 需要开启 DNS。", color = MaterialTheme.colorScheme.error)
        SettingChoice("DNS 增强模式", listOf("跟随订阅" to null, "Fake-IP" to "fake-ip", "Redir-Host" to "redir-host"),
            settings.mode, enabled) { value -> inspector.saveSettings { it.copy(mode = value) } }
        SettingChoice("Fake-IP 排除单标签主机名", flags, settings.excludeSimple, enabled) { value ->
            inspector.saveSettings { it.copy(excludeSimple = value) }
        }
        var editor by remember { mutableStateOf<DnsField?>(null) }
        for (field in DnsField.entries) {
            val value = settings.dns[field]
            val summary = remember(field, value) {
                when {
                    value == null -> "跟随订阅"
                    field.format == DnsFormat.Scalar -> value
                    else -> "已覆盖 ${if (value.isEmpty()) 0 else value.count { it == '\n' } + 1} 项"
                }
            }
            Action("${field.title} / $summary", Modifier.fillMaxWidth(), enabled) { editor = field }
        }
        editor?.let { field ->
            DnsEditor(field, settings, inspector, enabled, status) { editor = null }
        }
    }
}

@Composable private fun RuntimeOverrides(inspector: ProfileInspector, vpn: VpnState) {
    var open by remember { mutableStateOf(false) }
    val enabled = inspector.canChooseTakeover && (vpn.phase == Phase.Live || vpn.phase == Phase.Offline)
    Action("端口、局域网、日志、嗅探与 TUN", Modifier.fillMaxWidth(), enabled) { open = true }
    if (!open) return
    Dialog(onDismissRequest = { if (!inspector.busy) open = false },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        var editing by remember { mutableStateOf<RuntimeField?>(null) }
        val settings = inspector.runtimeSettings
        LaunchedEffect(editing) { inspector.refreshSettings() }
        val field = editing
        key(field) {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Panel(field?.title ?: "本机运行设置", "LOCAL SETTINGS") {
                    if (settings == null || field == null) {
                        Reading("用于本机所有配置。保存不会连接或更改系统接管方式。")
                        if (settings != null) {
                            for (option in RuntimeField.entries) {
                                val summary = option.summary(settings.overrides[option])
                                Action("${option.title} / $summary", Modifier.fillMaxWidth(), enabled) { editing = option }
                            }
                        }
                        if (inspector.settingsFeedback.isNotEmpty()) Text(inspector.settingsFeedback,
                            Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                        Action("重新读取本机设置", Modifier.fillMaxWidth(), enabled) {
                            editing = null
                            inspector.reloadSettings()
                        }
                        Action("关闭", Modifier.fillMaxWidth(), !inspector.busy) { open = false }
                    } else {
                        OverrideEditor(inspector, settings, field, enabled) { editing = null }
                    }
                }
            }
        }
    }
}

@Composable private fun OverrideEditor(inspector: ProfileInspector, settings: RuntimeSettings, field: RuntimeField,
                                       enabled: Boolean, back: () -> Unit) {
    val saved = settings.overrides[field]
    var input by remember(settings) { mutableStateOf(saved.orEmpty()) }
    var review by remember { mutableStateOf<SettingsEdit?>(null) }
    var submitted by remember { mutableStateOf(false) }
    val keyboard = LocalSoftwareKeyboardController.current
    fun preview(text: String?) {
        keyboard?.hide()
        submitted = true
        inspector.previewOverride(settings, field, text) { review = it }
    }
    Reading(field.key)
    Reading(field.hint)
    val edit = review
    if (edit != null) {
        val next = edit.after.value.overrides[field]
        Text("${field.summary(edit.before.value.overrides[field])} → ${field.summary(next)}")
        edit.candidateSummary?.let { Reading("合成候选 / $it") }
        edit.vpnWarning?.let { Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
        if (edit.lanBlocked) Text(LAN_WARNING, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        Reading("只保存本机设置，不修改订阅或当前连接。")
        Action("确认保存", Modifier.fillMaxWidth(), enabled, primary = true) {
            review = null
            inspector.saveOverride(edit)
        }
        Action("取消", Modifier.fillMaxWidth()) { review = null; submitted = false }
        return
    }
    Reading("已保存 / ${field.summary(saved)}")
    when (field) {
        RuntimeField.Lan -> {
            if (saved == null) {
                var note by remember(settings, inspector.profile) { mutableStateOf<String?>(null) }
                LaunchedEffect(settings, inspector.profile) { note = inspector.inheritedLanNote() }
                note?.let { Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
            }
            SettingChoice("下次连接", listOf("跟随订阅" to "", "仅本机" to "false"), input, enabled) {
                input = it.orEmpty()
                submitted = false
            }
        }
        RuntimeField.Port, RuntimeField.Mtu, RuntimeField.Skip -> {
            val list = field == RuntimeField.Skip
            OutlinedTextField(input, { input = it; submitted = false }, Modifier.fillMaxWidth(), enabled = enabled,
                singleLine = !list, minLines = if (list) 3 else 1, maxLines = if (list) 6 else 1,
                keyboardOptions = KeyboardOptions(keyboardType = if (list) KeyboardType.Password else KeyboardType.Number),
                label = { Text(field.title) })
        }
        else -> {
            val values = when (field) {
                RuntimeField.Log -> logLevels
                RuntimeField.Protocols -> listOf("tls", "http", "tls\nhttp")
                else -> listOf("true", "false")
            }
            Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                for (value in values) {
                    Action(field.summary(value), Modifier.fillMaxWidth(), enabled, selected = input == value) {
                        input = value
                        submitted = false
                    }
                }
            }
        }
    }
    if (submitted) Text(inspector.settingsFeedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    val proposed = if (field == RuntimeField.Lan && input.isEmpty()) null else input
    Action("校验并预览", Modifier.fillMaxWidth(), enabled && proposed != saved &&
        (proposed != "" || field == RuntimeField.Skip), primary = true) { preview(proposed) }
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Action("返回列表", Modifier.weight(1f), !inspector.busy, onClick = back)
        if (field != RuntimeField.Lan) {
            Action("恢复继承", Modifier.weight(1f), enabled && saved != null) { preview(null) }
        }
    }
}

@Composable private fun DnsEditor(field: DnsField, settings: RuntimeSettings, inspector: ProfileInspector,
                                  enabled: Boolean, status: String, dismiss: () -> Unit) {
    Dialog(onDismissRequest = dismiss, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        val keyboard = LocalSoftwareKeyboardController.current
        // Another writer may have replaced the settings since the panel last read them.
        LaunchedEffect(field) { inspector.refreshSettings() }
        val saved = settings.dns[field]
        var input by remember(field, settings) { mutableStateOf(saved.orEmpty()) }
        var submitted by remember { mutableStateOf(false) }
        val scalar = field.format == DnsFormat.Scalar
        fun save(value: String?) {
            keyboard?.hide()
            submitted = true
            inspector.saveSettings {
                if (it !== settings) throw SettingsConflict()
                it.edit(field, value)
            }
        }
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Panel(field.title, "DNS") {
                Reading(field.key)
                Reading(status)
                Reading(field.hint)
                if (field == DnsField.Servers) Reading("留空跟随订阅。")
                if (field.format == DnsFormat.Domains || field == DnsField.Filter) Reading("留空保存为空列表，跟随订阅则移除本机覆盖。")
                OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(), enabled = enabled,
                    singleLine = scalar, minLines = if (scalar) 1 else 2, maxLines = if (scalar) 1 else 6,
                    keyboardOptions = KeyboardOptions(keyboardType = if (field.sensitive) KeyboardType.Password else KeyboardType.Text),
                    visualTransformation = if (field.sensitive) PasswordVisualTransformation() else VisualTransformation.None,
                    label = { Text("${field.title} / ${if (saved == null) "跟随订阅" else "本机覆盖"}") })
                if (submitted) Text(inspector.settingsFeedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Action("关闭", Modifier.weight(1f), onClick = dismiss)
                    Action("跟随订阅", Modifier.weight(1f), enabled && saved != null) { save(null) }
                }
                Action(if (field == DnsField.Servers) "保存上游" else "保存此项", Modifier.fillMaxWidth(),
                    enabled && input != saved, primary = true) {
                    save(if (field == DnsField.Servers && input.isBlank()) null else input)
                }
            }
        }
    }
}

@Composable private fun <T> SettingChoice(title: String, choices: List<Pair<String, T?>>, current: T?,
                                      enabled: Boolean, select: (T?) -> Unit) {
    Text(title)
    Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        choices.forEach { (label, value) ->
            Action(label, Modifier.weight(1f), enabled, selected = value == current) { select(value) }
        }
    }
}

private fun JSONObject.countValue(key: String) = opt(key)?.toString()?.toLongOrNull()?.takeIf { it >= 0 }

internal fun classifiedCounts(counts: JSONObject?): List<Long>? {
    var total = 0L
    val values = listOf("direct_connections", "proxied_connections", "rejected_connections").map { key ->
        val value = counts?.countValue(key) ?: return null
        if (value > Long.MAX_VALUE - total) return null
        total += value
        value
    }
    return values.takeIf { total > 0 }
}

@Composable private fun SessionDistribution(counts: JSONObject?) {
    val colors = MaterialTheme.colorScheme
    val dark = colors.background == Color(0xFF15161C)
    val palette = if (dark) listOf(Color(0xFFC9A86A), Color(0xFF5A8CFF), Color(0xFF7D8A99))
        else listOf(Color(0xFFA88540), Color(0xFF3E7BFA), Color(0xFF6E7A88))
    val values = classifiedCounts(counts).orEmpty()
    val total = values.sum()
    val sampled = total > 0
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically) {
        Text("便携\n终端", Modifier.weight(1f).semantics { heading() }, fontWeight = FontWeight.Black,
            fontSize = 38.sp, lineHeight = 42.sp)
        if (sampled) Canvas(Modifier.size(88.dp).padding(4.dp)) {
            var start = -90f
            values.forEachIndexed { index, value ->
                val sweep = (360.0 * value / total).toFloat()
                if (value > 0) drawArc(palette[index], start, sweep, false,
                    style = androidx.compose.ui.graphics.drawscope.Stroke(5.dp.toPx()))
                start += sweep
            }
        }
    }
    if (!sampled) {
        Reading("本次连接分布 / 未采样")
        return
    }
    Reading("本次连接分布 / 已分类 $total 次")
    listOf("直连", "代理", "拒绝").forEachIndexed { index, label ->
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.size(9.dp).background(palette[index]))
            val percent = String.format(java.util.Locale.ROOT, "%.1f%%", 100.0 * values[index] / total)
            Reading("$label / ${values[index]} 次 / $percent")
        }
    }
}

@Composable private fun Console(inspector: ProfileInspector, vpn: VpnState, connect: () -> Unit,
                                disconnect: () -> Unit, openProfile: () -> Unit, openPolicy: () -> Unit,
                                openRequests: () -> Unit, wide: Boolean) {
    val controls: @Composable () -> Unit = {
        if (vpn.note.isNotEmpty() && vpn.phase != Phase.Offline) {
            Text(vpn.note, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        }
        ConnectionControls(inspector, vpn, connect, disconnect, openProfile, openPolicy, openRequests)
    }
    val traffic: @Composable ColumnScope.() -> Unit = {
        val snapshot = vpn.snapshot
        if (snapshot == null) EmptyState("连接后显示隧道流量与速率曲线。") else SnapshotSummary(snapshot)
    }
    if (wide) {
        Row(Modifier.widthIn(max = 1440.dp).fillMaxSize().padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            HomePane("隧道控制", "TUNNEL", Modifier.weight(1f)) { controls() }
            HomePane("实时流量", "LIVE TRAFFIC", Modifier.weight(1f)) {
                Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface).padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp), content = traffic)
            }
        }
    } else {
        Column(Modifier.widthIn(max = 720.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)) {
            controls()
            Panel("实时流量", "LIVE TRAFFIC", content = traffic)
        }
    }
}

@Composable private fun HomePane(title: String, label: String, modifier: Modifier, content: @Composable () -> Unit) {
    Column(modifier.fillMaxHeight(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SectionTitle(title, label)
        Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)) { content() }
    }
}

@Composable private fun TakeoverChoices(inspector: ProfileInspector, vpn: VpnState) {
    var pending by remember { mutableStateOf<Boolean?>(null) }
    val enabled = inspector.canChooseTakeover && (vpn.phase == Phase.Offline || vpn.phase == Phase.Live)
    Row(Modifier.fillMaxWidth().selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        for (local in listOf(false, true)) {
            Action(if (local) "仅本地端口" else "增强模式", Modifier.weight(1f), enabled = enabled,
                selected = inspector.localOnly == local) {
                if (local != inspector.localOnly || inspector.takeoverFeedback.isNotEmpty()) {
                    if (Tunnel.session == null) inspector.chooseTakeover(local) else pending = local
                }
            }
        }
    }
    if (inspector.takeoverFeedback.isNotEmpty()) Text(inspector.takeoverFeedback,
        Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    pending?.let { target ->
        AlertDialog(onDismissRequest = { pending = null },
            title = { Text("断开并切换接管方式？") },
            text = { Text("当前连接将停止，切换后需重新连接。") },
            confirmButton = { TextButton(onClick = { pending = null; inspector.chooseTakeover(target) }) { Text("断开并切换") } },
            dismissButton = { TextButton(onClick = { pending = null }) { Text("取消") } })
    }
}

@Composable private fun ConnectionControls(inspector: ProfileInspector, vpn: VpnState, connect: () -> Unit,
                                          disconnect: () -> Unit, openProfile: () -> Unit, openPolicy: () -> Unit,
                                          openRequests: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val snapshot = vpn.snapshot
    val counts = snapshot?.optJSONObject("counts")
    Column(Modifier.fillMaxWidth().background(colors.surface)) {
        Box(Modifier.width(52.dp).height(4.dp).background(colors.onSurface))
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SessionDistribution(counts)
            val local = Tunnel.session?.local ?: inspector.localOnly
            val phaseLabel = if (local) vpn.phase.label.replace("VPN", "本地端口") else vpn.phase.label
            Text(phaseLabel, Modifier.semantics { heading(); liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            TakeoverChoices(inspector, vpn)
            if (local) {
                val address = snapshot?.optJSONObject("takeover")?.optString("listen_addr").orEmpty()
                Reading(if (address.isBlank()) "仅前台运行 / 不接管系统流量" else "HTTP / SOCKS5 · $address")
            }
            // The only connect control. A non-empty note after an attempt is a failure; the
            // same button retries.
            val failed = vpn.phase == Phase.Offline && vpn.note.isNotEmpty()
            if (failed) Text("连接失败：${vpn.note}", Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            Action(when {
                    local && failed -> "重试 启动本地端口"
                    local && vpn.phase == Phase.Offline -> "启动本地端口"
                    local -> "停止本地端口"
                    failed -> "重试 连接 VPN"
                    vpn.phase == Phase.Offline -> "连接 VPN"
                    else -> "断开 VPN"
                }, Modifier.fillMaxWidth(),
                enabled = when (vpn.phase) {
                    Phase.Offline -> inspector.connectableProfile != null
                    Phase.Live, Phase.Starting -> true
                    Phase.Stopping -> false
                }, primary = vpn.phase == Phase.Offline,
                onClick = if (vpn.phase == Phase.Offline) connect else disconnect)
            if (vpn.phase == Phase.Offline) Text(inspector.feedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            val profile = inspector.profile?.counts
            val groups = snapshot?.optJSONArray("group_order")?.length()?.toLong() ?: profile?.countValue("groups")
            val active = counts?.countValue("active_connections")?.toString() ?: "未采样"
            val rules = snapshot?.countValue("rule_count") ?: profile?.countValue("rules")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action("策略组 / ${groups ?: "未采样"}", Modifier.weight(1f), onClick = openPolicy)
                Action("活跃连接 / $active", Modifier.weight(1f), onClick = openRequests)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action("规则 / ${rules ?: "未采样"}", Modifier.weight(1f), onClick = openProfile)
                Action("今日 DNS / 未采样", Modifier.weight(1f), enabled = false, onClick = {})
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action(if (profile == null) "导入配置" else "节点 / ${profile.countValue("nodes") ?: "未采样"}",
                    Modifier.weight(1f), onClick = openProfile)
                val subscriptions = inspector.subscriptions
                Action("订阅 / ${if (subscriptions.ready) subscriptions.sources.size.toString() else "未读取"}",
                    Modifier.weight(1f), onClick = openProfile)
            }
            HorizontalDivider(color = colors.outlineVariant)
            val mode = if (snapshot == null) "未运行" else vpn.liveMode ?: "未采样"
            Reading("路由模式 / $mode")
            snapshot?.optJSONArray("group_order")?.optString(0)?.takeIf { it.isNotEmpty() }?.let { group ->
                val member = snapshot.optJSONObject("groups")?.optJSONObject(group)?.opt("now") as? String
                Reading("策略组 $group / 当前成员 ${member?.takeIf { it.isNotBlank() } ?: "未采样"}")
            }
        }
    }
}

@Composable private fun Counter(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier) {
        Reading(label)
        Text(value, style = TextStyle(fontFamily = NumberFace, fontWeight = FontWeight.Bold,
            fontSize = 32.sp, lineHeight = 38.sp, fontFeatureSettings = "tnum"))
    }
}

private val logLevels = listOf("debug", "info", "warning", "error", "silent")

@Composable private fun NestedFields(inspector: ProfileInspector) {
    val enabled = !inspector.busy
    val page = inspector.fieldPage
    if (page == null) {
        Action("DNS、节点、策略组与规则", Modifier.fillMaxWidth(), enabled) { inspector.loadFields() }
        return
    }
    if (page.nested.isEmpty()) {
        Reading("草稿中没有可列出的嵌套字段。")
        return
    }
    if (page.total > FIELD_PAGE_SIZE) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action("上一页", Modifier.weight(1f), enabled && page.offset > 0) {
                inspector.loadFields(page.offset - FIELD_PAGE_SIZE, page)
            }
            Reading("${page.offset / FIELD_PAGE_SIZE + 1} / ${(page.total - 1) / FIELD_PAGE_SIZE + 1}")
            Action("下一页", Modifier.weight(1f), enabled && page.next != null) {
                page.next?.let { inspector.loadFields(it, page) }
            }
        }
    }
    var selected by remember(page) { mutableStateOf<DraftField?>(null) }
    Box {
        var expanded by remember(page) { mutableStateOf(false) }
        Action(selected?.label ?: "选择 DNS、节点、策略组或规则", Modifier.fillMaxWidth(), enabled) { expanded = true }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            for (field in page.nested) {
                DropdownMenuItem(text = { Text(field.label) }, onClick = {
                    expanded = false
                    selected = field
                })
            }
        }
    }
    val field = selected ?: return
    fun write(value: String) = inspector.patchDraft(field.path, value, page)
    when (field.kind) {
        "bool", "dns-mode" -> {
            val choices = if (field.kind == "bool") listOf("开启" to "true", "关闭" to "false")
                else listOf("虚拟地址 · fake-ip" to "fake-ip", "真实地址 · redir-host" to "redir-host")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for ((label, value) in choices) Action(label, Modifier.weight(1f), enabled) { write(value) }
            }
        }
        else -> {
            var input by remember(field) { mutableStateOf("") }
            val port = field.kind == "port"
            val label = when (field.kind) {
                "port" -> "新端口 · 1–65535"
                "server" -> "新地址 · 域名或 IP"
                "member" -> "新成员 · 节点或策略组名称"
                else -> "新规则 · 完整规则表达式"
            }
            val valid = if (port) input.toIntOrNull()?.let { it in 1..65535 && it.toString() == input } == true
                else input.isNotBlank() && input == input.trim() && input.none { it.isISOControl() }
            OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(), enabled = enabled, singleLine = true,
                label = { Text(label) }, shape = Cut,
                keyboardOptions = KeyboardOptions(keyboardType = if (port) KeyboardType.Number else KeyboardType.Text))
            Action("写入草稿", Modifier.fillMaxWidth(), enabled && valid) { write(input) }
        }
    }
}

@Composable private fun ClashFields(inspector: ProfileInspector, modifier: Modifier) {
    val enabled = !inspector.busy
    Column(modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        NestedFields(inspector)
        Text("模式 · mode")
        Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for ((value, label) in listOf("rule" to "规则", "global" to "全局", "direct" to "直连")) {
                Action(label, Modifier.weight(1f), enabled, selected = false) { inspector.patchDraft("mode", value) }
            }
        }
        var port by remember { mutableStateOf("") }
        val valid = port.toIntOrNull()?.let { it in 1..65535 && it.toString() == port } == true
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(port, { port = it }, Modifier.weight(1f), enabled = enabled, singleLine = true,
                label = { Text("mixed-port · 1–65535") }, shape = Cut,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
            Action("写入端口", enabled = enabled && valid) { inspector.patchDraft("mixed-port", port) }
        }
        for ((key, label) in listOf("allow-lan" to "允许局域网访问", "ipv6" to "IPv6")) {
            Text("$label · $key")
            Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action("开启", Modifier.weight(1f), enabled, selected = false) { inspector.patchDraft(key, "true") }
                Action("关闭", Modifier.weight(1f), enabled, selected = false) { inspector.patchDraft(key, "false") }
            }
        }
        Box {
            var expanded by remember { mutableStateOf(false) }
            Action("选择日志级别 · log-level", Modifier.fillMaxWidth(), enabled) { expanded = true }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                for (level in logLevels) {
                    DropdownMenuItem(text = { Text(level) }, onClick = {
                        expanded = false
                        inspector.patchDraft("log-level", level)
                    })
                }
            }
        }
    }
}

@Composable private fun SessionRewrite(inspector: ProfileInspector, session: Session) {
    var visible by remember { mutableStateOf(false) }
    Action("本次会话重写") { visible = true }
    if (!visible) return
    var state by remember { mutableStateOf<RewriteState?>(null) }
    var approval by remember { mutableStateOf<RewriteApproval?>(null) }
    var pending by remember { mutableStateOf(false) }
    var feedback by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    fun perform(message: String, action: suspend () -> Unit) {
        if (pending) return
        pending = true
        feedback = "正在处理…"
        scope.launch {
            try {
                action()
                feedback = message
                return@launch
            } catch (e: CancellationException) { throw e }
            catch (_: SettingsConflict) {
                feedback = "会话、订阅或模块已变化。请刷新后重新审阅。"
            } catch (_: LinkageError) {
                feedback = "运行库不可用。请停止本地端口。"
            } catch (_: Exception) {
                feedback = "操作失败，未确认当前状态。请刷新或停止本地端口。"
            } finally { pending = false }
            state = null
            approval = null
        }
    }
    fun refresh() = perform("已读取本次会话的实际命中。") {
        state = withContext(Dispatchers.IO) { session.rewriteStatus() }
    }
    fun dismiss() {
        if (pending) return
        if (approval == null) visible = false else {
            approval = null
            feedback = "已取消，当前计划未改变。"
        }
    }
    LaunchedEffect(Unit) { refresh() }
    Dialog(onDismissRequest = ::dismiss, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        val current = state
        val review = approval
        key(review) {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Panel("本次会话重写", "SESSION REWRITES") {
                    Text(feedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    if (review != null) {
                        Record("待加载 / 已启用模块 ${review.modules}") {
                            Reading("模块库版本 / ${review.revision.take(12)}")
                            Reading(review.rules.summary)
                            Reading("同一订阅中，靠后的模块优先。保存与试匹配不会加载规则。")
                        }
                        if (review.rules.available) {
                            Reading("仅限自有或获授权的流量。只改写本机代理的明文 HTTP/1.x，不处理 HTTPS、VPN 或文件映射，不启用 MITM。")
                            if (review.before.enabled) Reading("重新加载将替换当前计划并清零命中。加载失败保留原计划。")
                            Reading("停止本地端口即撤销授权。")
                            Action("取消审阅", Modifier.fillMaxWidth(), !pending, onClick = ::dismiss)
                            Action(if (review.before.enabled) "确认重新加载" else "确认本次启用",
                                Modifier.fillMaxWidth(), !pending, primary = true) {
                                perform("已加载本次会话计划。") {
                                    state = withContext(Dispatchers.IO) { inspector.confirmRewrite(review) }
                                    approval = null
                                }
                            }
                        } else {
                            Reading("没有可加载的重写规则。请停机后在本地模块中编辑。")
                            Action("取消审阅", Modifier.fillMaxWidth(), !pending, onClick = ::dismiss)
                        }
                    } else {
                        if (current != null) {
                            Record(if (current.enabled) "本次重写已启用" else "本次重写未启用") {
                                if (current.enabled) Reading("已加载规则\n${current.rules.summary}")
                                Reading("实际命中\n${current.hits}")
                            }
                            Reading("仅限本机明文 HTTP/1.x。模块变更不自动加载，停止本地端口即撤销授权。")
                            if (current.enabled) Action("撤销本次授权", Modifier.fillMaxWidth(), !pending) {
                                perform("已撤销本次授权，本地端口仍在运行。") {
                                    state = withContext(Dispatchers.IO) { session.revokeRewrite(current) }
                                }
                            }
                            Action(if (current.enabled) "审阅并重新加载" else "审阅重写计划", Modifier.fillMaxWidth(), !pending) {
                                perform("请核对待加载的规则。") {
                                    approval = withContext(Dispatchers.IO) { inspector.reviewRewrite(current) }
                                }
                            }
                        }
                        Action("刷新实际命中", Modifier.fillMaxWidth(), !pending) { refresh() }
                        Action("关闭", Modifier.fillMaxWidth(), !pending, onClick = ::dismiss)
                    }
                }
            }
        }
    }
}

@Composable private fun RewritePanel(inspector: ProfileInspector, current: Profile, before: ModuleList, close: () -> Unit) {
    var url by remember { mutableStateOf("") }
    var result by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf(true) }
    var generation by remember { mutableIntStateOf(0) }
    val scope = rememberCoroutineScope()
    val keyboard = LocalSoftwareKeyboardController.current
    suspend fun runCheck(input: String?, request: Int) {
        val summary = inspector.inspectRewrite(current, before, input)
        if (generation == request) result = summary
        pending = false
    }
    LaunchedEffect(Unit) { runCheck(null, 0) }
    Panel("重写检查", "REWRITE") {
        Reading("仅检查本配置已启用的模块，后者优先。离线未生效，不联网、不读取映射文件、不授权 MITM。启动本地端口后可在配置页审阅本次会话重写。")
        Text(if (pending) "正在检查…" else result, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        Reading("单个 HTTP 或 HTTPS 网址，不含用户信息，最多 8192 字节。")
        OutlinedTextField(url, {
            url = it
            generation++
            result = ""
        }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("试匹配网址") }, shape = Cut,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            visualTransformation = PasswordVisualTransformation())
        Action("试匹配", Modifier.fillMaxWidth(), !pending && url.isNotBlank(), primary = true) {
            keyboard?.hide()
            pending = true
            val request = generation
            val input = url
            scope.launch { runCheck(input, request) }
        }
        Action("返回模块库", Modifier.fillMaxWidth(), onClick = close)
    }
}

private class ModuleEditor(val index: Int?, val remote: Boolean)

@Composable private fun ModuleDialog(inspector: ProfileInspector, current: Profile, before: ModuleList) {
    val enabled = !inspector.busy
    val review = inspector.moduleReview
    var editing by remember(before) { mutableStateOf<ModuleEditor?>(null) }
    var checking by remember(current, before) { mutableStateOf(false) }
    DisposableEffect(current, before) {
        onDispose {
            if (editing?.remote == true && inspector.modules === before) inspector.closeModules()
        }
    }
    var source by remember(before, editing) { mutableStateOf("") }
    var arguments by remember(before, editing) { mutableStateOf("") }
    val keyboard = LocalSoftwareKeyboardController.current
    fun close() {
        if (!enabled) return
        when {
            review != null -> inspector.cancelModuleReview()
            checking -> checking = false
            editing != null -> editing = null
            else -> inspector.closeModules()
        }
    }
    Dialog(onDismissRequest = ::close, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        val target = editing
        val list = review?.result ?: before
        key(current, list, target, checking) {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                if (checking && review == null) {
                    RewritePanel(inspector, current, before, ::close)
                    return@Column
                }
                val remote = target?.remote == true || review?.remoteIndex != null
                Panel(review?.title ?: if (remote) "远程模块" else "本地模块", if (remote) "REMOTE MODULE" else "LOCAL MODULES") {
                    Text(inspector.feedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    Reading("离线候选只合成规则与主机映射。保存不启用脚本、重写或 MITM。")
                    if (review == null && target != null) {
                        val index = target.index
                        val title = when {
                            remote && index == null -> "HTTPS 添加模块（默认停用）"
                            remote -> "HTTPS 更新模块 ${checkNotNull(index) + 1}（保留启用状态）"
                            index == null -> "导入模块（默认停用）"
                            else -> "替换模块 ${index + 1} 的原文与参数"
                        }
                        Text(title, fontWeight = FontWeight.Bold)
                        Reading("原文与参数将以明文保存在应用私有目录。")
                        if (remote) {
                            Reading("仅支持公网域名的 HTTPS 地址（443 端口，最多 8192 字节），不能含凭据、查询或片段。地址不保存。")
                            if (index != null) Reading("更新将替换全部参数，留空即清除。")
                            OutlinedTextField(source, { source = it }, Modifier.fillMaxWidth(), enabled = enabled,
                                singleLine = true, label = { Text("HTTPS 模块地址") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                                visualTransformation = PasswordVisualTransformation())
                        } else {
                            OutlinedTextField(source, { source = it }, Modifier.fillMaxWidth(), enabled = enabled,
                                minLines = 3, maxLines = 8, label = { Text("本地模块原文") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                        }
                        OutlinedTextField(arguments, { arguments = it }, Modifier.fillMaxWidth(), enabled = enabled,
                            maxLines = 4, label = { Text("可选参数 / 每行 名称=值") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            visualTransformation = PasswordVisualTransformation())
                        Action(if (remote) "下载并预览" else "预览模块", Modifier.fillMaxWidth(), enabled && source.isNotBlank(), primary = true) {
                            keyboard?.hide()
                            val input = source
                            val parameters = arguments
                            inspector.previewModule(before, title, remote) { moduleImport(index, input, parameters, remote) }
                        }
                        Action("取消编辑", Modifier.fillMaxWidth(), enabled, onClick = ::close)
                        return@Panel
                    }
                    if (review == null) {
                        val canAdd = enabled && list.entries.size < 64
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Action("导入模块", Modifier.weight(1f), canAdd) { editing = ModuleEditor(null, false) }
                            Action("HTTPS 添加", Modifier.weight(1f), canAdd) { editing = ModuleEditor(null, true) }
                        }
                        if (list.rollback) Action("回滚上次更改", Modifier.fillMaxWidth(), enabled) {
                            inspector.previewModule(before, "回滚上次更改") { JSONObject().put("op", "rollback") }
                        }
                        Action("生成离线候选", Modifier.fillMaxWidth(), enabled &&
                            (list.entries.any { it.enabled } || current.moduleBase != null), primary = true) {
                            inspector.previewModule(before, "生成离线候选") { JSONObject().put("op", "render") }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Action("重新读取", Modifier.weight(1f), enabled) { inspector.openModules(current) }
                            Action("关闭模块库", Modifier.weight(1f), enabled, onClick = ::close)
                        }
                        Action("重写检查", Modifier.fillMaxWidth(), enabled) { checking = true }
                    } else {
                        Reading("当前连接和订阅原文不会改变。")
                        Action("取消预览", Modifier.fillMaxWidth(), enabled, onClick = ::close)
                    }
                    Reading("模块总数 / ${list.entries.size}")
                    for (row in list.entries) {
                        val n = row.index + 1
                        val toggle = if (row.enabled) "停用" else "启用"
                        val state = if (row.enabled) "已启用" else "已停用"
                        val detail = if (row.remoteHost == null) row.digest.take(12)
                            else if (review?.remoteIndex == row.index) "本次下载" else "远程来源"
                        Record("$n / $state / $detail") {
                            Reading(row.summary)
                            if (review != null) return@Record
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Action("$toggle $n", Modifier.weight(1f), enabled) {
                                    inspector.previewModule(before, "${toggle}模块 $n") {
                                        JSONObject().put("op", "enable").put("index", row.index).put("enabled", !row.enabled)
                                    }
                                }
                                Action("替换 $n", Modifier.weight(1f), enabled) { editing = ModuleEditor(row.index, false) }
                                Action("移除 $n", Modifier.weight(1f), enabled) {
                                    inspector.previewModule(before, "移除模块 $n") { JSONObject().put("op", "remove").put("index", row.index) }
                                }
                            }
                            Action("HTTPS 更新 $n", Modifier.fillMaxWidth(), enabled) { editing = ModuleEditor(row.index, true) }
                            if (list.entries.size > 1) Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                for (delta in listOf(-1, 1)) {
                                    val to = row.index + delta
                                    Action(if (delta < 0) "上移 $n" else "下移 $n", Modifier.weight(1f),
                                        enabled && to in list.entries.indices) {
                                        inspector.previewModule(before, "模块 $n 移至 ${to + 1}") {
                                            JSONObject().put("op", "move").put("index", row.index).put("to", to)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (review != null) {
                        val label = when {
                            review.remoteIndex != null -> {
                                Reading("确认时会再次下载。来源、内容、参数、模块库或配置有变化时，须重新预览。")
                                "再次下载并确认保存"
                            }
                            review.render -> "确认生成候选"
                            else -> "确认保存模块库"
                        }
                        Action(label, Modifier.fillMaxWidth(), enabled, primary = true) { inspector.confirmModule(review) }
                    }
                }
            }
        }
    }
}

@Composable private fun SyncDialog(inspector: ProfileInspector, current: Profile) {
    var visible by remember(current) { mutableStateOf(false) }
    Action("加密同步", enabled = !inspector.busy) { visible = true }
    if (!visible) return
    var s3 by remember { mutableStateOf(false) }
    var pathStyle by remember { mutableStateOf(false) }
    val values = remember(s3) { androidx.compose.runtime.mutableStateMapOf<String, String>() }
    val fields = linkedMapOf("endpoint" to if (s3) "HTTPS 服务地址" else "HTTPS 文件地址",
        "username" to if (s3) "Access Key ID" else "用户名",
        "secret" to if (s3) "Secret Access Key" else "服务密码", "password" to "同步加密口令")
    if (s3) fields.putAll(mapOf("region" to "区域", "bucket" to "存储桶", "key" to "对象键"))
    val enabled = fields.keys.all { !values[it].isNullOrBlank() } && !inspector.busy
    fun submit(action: String) {
        val request = org.json.JSONObject().put("action", action)
            .put("provider", if (s3) "s3" else "webdav").put("path_style", s3 && pathStyle)
        fields.keys.forEach { request.put(it, values[it]) }
        values.clear()
        visible = false
        inspector.syncProfile(current, request)
    }
    AlertDialog(onDismissRequest = { visible = false }, title = { Text("加密同步") },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Row {
                    RadioButton(selected = !s3, onClick = { s3 = false })
                    Text("WebDAV", Modifier.align(Alignment.CenterVertically))
                    RadioButton(selected = s3, onClick = { s3 = true })
                    Text("S3", Modifier.align(Alignment.CenterVertically))
                }
                for ((key, label) in fields) {
                    val secret = key == "password" || key == "secret" || (s3 && key == "username")
                    OutlinedTextField(values[key].orEmpty(), { values[key] = it.take(4096) },
                        label = { Text(label) }, singleLine = true,
                        visualTransformation = if (secret) androidx.compose.ui.text.input.PasswordVisualTransformation()
                            else androidx.compose.ui.text.input.VisualTransformation.None)
                }
                if (s3) Row {
                    Checkbox(pathStyle, { pathStyle = it })
                    Text("路径式寻址", Modifier.align(Alignment.CenterVertically))
                }
            }
        },
        confirmButton = {
            TextButton({ submit("status") }, enabled = enabled) { Text("状态") }
            TextButton({ submit("pull") }, enabled = enabled) { Text("拉取") }
            TextButton({ submit("push") }, enabled = enabled) { Text("推送") }
        },
        dismissButton = { TextButton({ visible = false }) { Text("取消") } })
}

@Composable private fun RuleList(inspector: ProfileInspector, page: RulePage, modifier: Modifier) {
    val enabled = !inspector.busy
    var selected by remember(page) { mutableStateOf<Int?>(null) }
    var action by remember(page) { mutableStateOf<RuleAction?>(null) }
    val index = selected
    val operation = action
    key(page, index, operation) {
        Column(modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (index == null) {
                Reading("规则总数 / ${page.total}")
                if (page.total > FIELD_PAGE_SIZE) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Action("上一页", Modifier.weight(1f), enabled && page.offset > 0) {
                            inspector.loadRules(page.offset - FIELD_PAGE_SIZE, page)
                        }
                        Action("下一页", Modifier.weight(1f), enabled && page.next != null) {
                            page.next?.let { inspector.loadRules(it, page) }
                        }
                    }
                }
                if (page.next == null) Action(if (page.total == 0) "插入第一条规则" else "在末尾添加规则",
                    Modifier.fillMaxWidth(), enabled) { selected = page.total; action = RuleAction.Insert }
                for ((row, text) in page.rows.withIndex()) {
                    val at = page.offset + row
                    Action("${at + 1} / $text", Modifier.fillMaxWidth(), enabled) { selected = at }
                }
            } else {
                val text = page.rows.getOrNull(index - page.offset)
                if (text != null) Text("规则 ${index + 1} / $text")
                if (operation == null) {
                    Action("在前面插入", Modifier.fillMaxWidth(), enabled) { action = RuleAction.Insert }
                    Action("替换规则", Modifier.fillMaxWidth(), enabled) { action = RuleAction.Replace }
                    Action("移动规则", Modifier.fillMaxWidth(), enabled && page.total > 1) { action = RuleAction.Move }
                    Action("删除规则", Modifier.fillMaxWidth(), enabled) { action = RuleAction.Delete }
                } else if (operation == RuleAction.Delete) {
                    Action("确认从草稿删除", Modifier.fillMaxWidth(), enabled) { inspector.editRule(page, operation, index) }
                } else {
                    var input by remember { mutableStateOf(if (operation == RuleAction.Replace) text.orEmpty() else "") }
                    val moving = operation == RuleAction.Move
                    val number = input.toIntOrNull()?.takeIf { it in 1..page.total && it != index + 1 }
                    val keyboard = LocalSoftwareKeyboardController.current
                    OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(), singleLine = true, enabled = enabled,
                        keyboardOptions = KeyboardOptions(keyboardType = if (moving) KeyboardType.Number else KeyboardType.Text),
                        label = { Text(if (moving) "最终位置 / 1 至 ${page.total}" else "第 ${index + 1} 条完整规则") })
                    Action("写入规则草稿", Modifier.fillMaxWidth(), enabled && (if (moving) number != null else input.isNotBlank()),
                        primary = true) {
                        keyboard?.hide()
                        inspector.editRule(page, operation, index, if (moving) (checkNotNull(number) - 1).toString() else input)
                    }
                }
                Action("返回规则列表", Modifier.fillMaxWidth(), enabled) { selected = null; action = null }
            }
        }
    }
}

@Composable private fun SourceEditor(inspector: ProfileInspector, source: String) {
    Dialog(onDismissRequest = {}, properties = DialogProperties(
        dismissOnBackPress = false, dismissOnClickOutside = false,
        securePolicy = SecureFlagPolicy.SecureOn, usePlatformDefaultWidth = false,
        decorFitsSystemWindows = false)) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.safeDrawingPadding().imePadding().padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SectionTitle("编辑源文本", "SOURCE")
                Text(inspector.feedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (inspector.canUndoField) {
                        Action("撤销", onClick = inspector::undoLastField)
                    }
                    Action("放弃编辑", Modifier.weight(1f), enabled = !inspector.busy) { inspector.updateDraft(null) }
                    Action("校验并比较", Modifier.weight(1f), enabled = !inspector.busy, primary = true,
                        onClick = inspector::previewEdit)
                }
                var fields by remember(source) { mutableStateOf(false) }
                var rules by remember { mutableStateOf(false) }
                val page = inspector.rulePage
                if (inspector.profile?.format == 0) {
                    Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Action("源文本", Modifier.weight(1f), !inspector.busy, selected = !fields && !rules) { fields = false; rules = false }
                        Action("修改字段", Modifier.weight(1f), !inspector.busy, selected = fields) { fields = true; rules = false }
                        Action("规则列表", Modifier.weight(1f), !inspector.busy, selected = rules) {
                            rules = true
                            fields = false
                            inspector.loadRules()
                        }
                    }
                }
                if (rules && page != null) RuleList(inspector, page, Modifier.weight(1f).fillMaxWidth())
                else if (rules) Action("重新读取规则", enabled = !inspector.busy) { inspector.loadRules() }
                else if (fields) ClashFields(inspector, Modifier.weight(1f).fillMaxWidth())
                else OutlinedTextField(source, { inspector.updateDraft(it) }, Modifier.weight(1f).fillMaxWidth(),
                    readOnly = inspector.busy, textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 14.sp),
                    label = { Text("配置源文本") })
            }
        }
    }
}

internal fun settingChanges(diff: JSONObject): List<String> {
    val changes = diff.optJSONObject("setting_changes") ?: return emptyList()
    return listOf("mixed-port", "allow-lan", "ipv6", "log-level", "dns.enable", "dns.ipv6", "dns.enhanced-mode").mapNotNull { key ->
        val pair = changes.optJSONArray(key) ?: return@mapNotNull null
        if (pair.length() != 2) return@mapNotNull null
        val old = pair.opt(0) as? String ?: return@mapNotNull null
        val next = pair.opt(1) as? String ?: return@mapNotNull null
        fun valid(value: String) = when (key) {
            "mixed-port" -> value.toIntOrNull()?.let { it in 0..65535 && it.toString() == value } == true
            "log-level" -> value in logLevels
            "dns.enhanced-mode" -> value == "fake-ip" || value == "redir-host"
            else -> value == "true" || value == "false"
        }
        if (old != next && valid(old) && valid(next)) "$key $old → $next" else null
    }
}

@Composable internal fun Diff(d: JSONObject) {
    SectionTitle("导入前差异预览", "IMPORT DIFF")
    Reading("模式 ${d.field("old_mode")} → ${d.field("new_mode")}")
    for (change in settingChanges(d)) Reading(change)
    for (key in listOf("nodes", "groups")) {
        val delta = d.getJSONObject(key)
        Reading("${if (key == "nodes") "节点" else "策略组"}  +${delta.getJSONArray("added").length()}  −${delta.getJSONArray("removed").length()}  修改 ${delta.getJSONArray("changed").length()}")
    }
    val rules = d.getJSONObject("rules")
    Reading("规则 ${rules.field("old_count")} → ${rules.field("new_count")} · ${if (rules.getBoolean("order_changed")) "顺序改变" else "顺序不变"}")
    Reading("样本路由变更 ${d.getJSONArray("target_changes").length()} / ${d.field("evaluated_targets")}")
    d.getJSONArray("target_changes").objects().forEach { change ->
        Reading("${change.field("target")} · ${change.field("old_final_action")} → ${change.field("new_final_action")}")
    }
}

@Composable private fun SnapshotSummary(s: JSONObject) {
    val traffic = s.getJSONObject("traffic"); val counts = s.getJSONObject("counts"); val takeover = s.getJSONObject("takeover")
    Reading("↑ ${traffic.field("up_bps")} B/s    ↓ ${traffic.field("down_bps")} B/s")
    val history = traffic.getJSONArray("history").objects()
    if (history.isNotEmpty()) {
        val peak = history.maxOf { maxOf(it.getLong("up_bps"), it.getLong("down_bps")) }
        val upColor = MaterialTheme.colorScheme.onSurface
        val downColor = MaterialTheme.colorScheme.onSurfaceVariant
        val first = history.first().getLong("unix_sec")
        val duration = (history.last().getLong("unix_sec") - first).coerceAtLeast(1)
        Canvas(Modifier.fillMaxWidth().height(48.dp)) {
            val dashes = PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 3.dp.toPx()))
            fun point(sample: JSONObject, field: String) = Offset(
                (sample.getLong("unix_sec") - first).toFloat() / duration * size.width,
                size.height * (1f - sample.getLong(field).toFloat() / peak.coerceAtLeast(1)))
            for (i in 1 until history.size) {
                val previous = history[i - 1]
                val current = history[i]
                drawLine(upColor, point(previous, "up_bps"), point(current, "up_bps"), 2.dp.toPx())
                drawLine(downColor, point(previous, "down_bps"), point(current, "down_bps"), 1.dp.toPx(), pathEffect = dashes)
            }
        }
        Reading("上传为实线 / 下载为虚线\n近期峰值 $peak B/s / ${history.size} 个样本")
    }
    Reading("累计上传 ${traffic.field("bytes_uploaded")} B · 下载 ${traffic.field("bytes_downloaded")} B")
    Reading("活跃 ${counts.field("active_connections")} / 累计 ${counts.field("total_connections")}")
    Reading("直连 ${counts.field("direct_connections")} · 代理 ${counts.field("proxied_connections")} · 拒绝 ${counts.field("rejected_connections")}")
    Reading("${s.field("engine")} · TUN ${if (takeover.getBoolean("tun_active")) "已启用" else "已关闭"}")
}

@Composable private fun SelectionConfirmation(edit: SelectionEdit, inspector: ProfileInspector) {
    val choice = edit.choice
    AlertDialog(onDismissRequest = inspector::dismissSelection,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { SectionTitle(if (choice == null) "清除本订阅的选择？" else "保存当前成员？", "POLICY GROUPS") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (choice == null) {
                    Reading("下次连接跟随订阅，可能使用直连。其他订阅不受影响。")
                } else {
                    Text(choice.group, fontWeight = FontWeight.Bold)
                    Reading("${edit.before.members?.get(choice.group) ?: "跟随订阅"} → ${choice.member}")
                    Reading("仅用于本机的当前订阅，下次连接时恢复。")
                }
            }
        },
        confirmButton = { Action(if (choice == null) "确认清除" else "确认保存", primary = true) {
            inspector.confirmSelection(edit)
        } },
        dismissButton = { Action("取消", onClick = inspector::dismissSelection) })
}

@Composable private fun SelectionStatus(inspector: ProfileInspector, saved: SelectionSnapshot?, offline: Boolean) {
    if (inspector.selectionSource == null) return
    val scope = rememberCoroutineScope()
    if (inspector.selectionFeedback.isNotEmpty()) Text(inspector.selectionFeedback,
        Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    if (saved == null) {
        Action("重新读取策略组选择", enabled = !inspector.busy) { scope.launch { inspector.refreshSelections() } }
        return
    }
    val members = saved.members
    when {
        members == null -> Reading("本订阅的选择记录已损坏，无法启动。")
        !offline -> Reading("切换仅本次生效 / 本订阅已保存 ${members.size} 项")
        members.isEmpty() -> Reading("下次连接跟随订阅。")
        else -> {
            Reading("下次连接 / 本订阅已保存 ${members.size} 项")
            members.forEach { (group, member) -> Reading("$group → $member") }
        }
    }
    if (offline && members?.isEmpty() != true) {
        Action("清除本订阅的选择", enabled = inspector.canChooseTakeover) { inspector.previewSelection(saved, null) }
    }
}

@Composable private fun Routes(inspector: ProfileInspector, vpn: VpnState, command: (Command) -> Unit) {
    val s = vpn.snapshot
    val source = inspector.selectionSource
    LaunchedEffect(source, vpn.phase) { inspector.refreshSelections() }
    val saved = inspector.selections?.takeIf { it.profile === source }
    val title = if (s == null) "路由模式" else "路由模式 · ${vpn.liveMode ?: "未采样"}"
    Panel(title, "ROUTING MODE") {
        if (s != null) {
            Reading("临时切换 / 仅本次连接")
            Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("规则", "全局", "直连").forEachIndexed { i, name ->
                    Action(name, Modifier.weight(1f), enabled = !inspector.busy, selected = vpn.liveMode == routingModes[i]) {
                        command(Command.Mode(i))
                    }
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        }
        ModePreference(inspector, vpn, quick = true)
    }
    if (s != null) {
        val groups = s.getJSONObject("groups")
        val order = s.getJSONArray("group_order").strings()
        Panel("策略组", "POLICY GROUPS") {
            SelectionStatus(inspector, saved, offline = false)
            if (order.isEmpty()) EmptyState("当前运行配置没有策略组。")
            order.forEach { key ->
                val group = groups.getJSONObject(key)
                Record(key) {
                    Reading("${group.field("kind")} / 当前成员 ${group.field("now")}")
                    if (group.field("kind") == "select") {
                        val current = group.opt("now") as? String
                        val pinned = saved?.members?.get(key)
                        if (saved?.members != null) Reading("下次连接 / ${pinned ?: "跟随订阅"}")
                        var expanded by remember(source, key) { mutableStateOf(false) }
                        Box {
                            Action("切换 $key 的成员", enabled = !inspector.busy) { expanded = true }
                            DropdownMenu(expanded, { expanded = false }, Modifier.widthIn(min = 140.dp, max = 320.dp)) {
                                group.getJSONArray("all").strings().forEach { member ->
                                    Action(member, Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 2.dp),
                                        selected = member == group.field("now")) {
                                        expanded = false
                                        command(Command.Select(key, member))
                                    }
                                }
                            }
                        }
                        if (saved?.members != null && current != null) {
                            Action("保存 $key 的当前成员", enabled = inspector.canChooseTakeover && pinned != current) {
                                inspector.previewSelection(saved, Command.Select(key, current))
                            }
                        }
                    }
                }
            }
        }
    } else Panel("策略组", "POLICY GROUPS") {
        if (source != null && vpn.phase == Phase.Offline) SelectionStatus(inspector, saved, offline = true)
        else EmptyState("连接后可临时切换模式与策略组。")
    }
}

@Composable private fun Connections(vpn: VpnState, command: (Command) -> Unit) {
    val snapshot = vpn.snapshot
    if (snapshot == null) {
        Panel("活跃连接", "ACTIVE CONNECTIONS") { EmptyState("连接 VPN 后可查看实时连接。") }
        return
    }
    var query by remember { mutableStateOf("") }
    val connections = snapshot.getJSONArray("connections").objects()
    Panel("活跃连接 / ${snapshot.getJSONObject("counts").field("active_connections")}", "ACTIVE CONNECTIONS") {
        OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), label = { Text("搜索地址、规则或出口") }, singleLine = true)
        Text("已有连接沿用建立时出口。")
    }
    val matches = connections.filter { c -> listOf(c.field("host"), c.field("destination_ip"), c.field("rule"), c.getJSONArray("chains").strings().joinToString()).any { it.contains(query, ignoreCase = true) } }
    if (matches.isEmpty()) EmptyState(if (connections.isEmpty()) "观测到的连接将显示在这里。" else "没有匹配的连接，请换一个搜索词。")
    vpn.observed?.let { Panel("最近观测的链路 · Observed trace") { Reading(it) } }
    if (matches.isNotEmpty()) Panel("连接列表", "CONNECTION LIST") {
        matches.forEach { c ->
            val host = c.optString("host").ifBlank { c.field("destination_ip") }
            Record("连接 #${c.field("id")}") {
                Reading("${c.field("network")} / ${c.field("rule")} / ${c.getJSONArray("chains").strings().joinToString(" → ")}")
                Reading("↑ ${c.field("upload_bps")} B/s / ↓ ${c.field("download_bps")} B/s")
                Action("查看链路 / $host:${c.field("destination_port")}") { command(Command.Trace(c.getLong("id"))) }
            }
        }
    }
}

@Composable private fun Estimate(inspector: ProfileInspector) {
    Panel("离线路由模拟", "OFFLINE ROUTE SIMULATION") {
        var target by remember { mutableStateOf("") }; var port by remember { mutableStateOf("") }; var udp by remember { mutableStateOf(false) }
        OutlinedTextField(target, { target = it }, Modifier.fillMaxWidth(), label = { Text("域名或 IP") }, singleLine = true)
        OutlinedTextField(port, { port = it }, Modifier.fillMaxWidth(), label = { Text("端口（可选）") }, singleLine = true)
        Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Action("TCP", Modifier.weight(1f), selected = !udp) { udp = false }
            Action("UDP", Modifier.weight(1f), selected = udp) { udp = true }
        }
        val number = if (port.isEmpty()) 0 else port.toIntOrNull() ?: -1
        Action("模拟路由", primary = true,
            enabled = inspector.profile != null && !inspector.busy && target.trim().encodeToByteArray().size in 1..255 && number in 0..65535) {
            inspector.trace(target, number, udp)
        }
        inspector.estimate?.let { Reading(it) }
    }
}

@Composable private fun Metrics(snapshot: JSONObject?) {
    val nodes = snapshot?.getJSONObject("nodes")
    if (nodes == null || nodes.length() == 0) {
        Panel("节点观测", "NODE OBSERVATIONS") { EmptyState(if (nodes == null) "连接 VPN 后显示节点样本。" else "当前配置没有代理节点。") }
        return
    }
    var query by remember { mutableStateOf("") }
    var sortByLatency by rememberSaveable { mutableStateOf(false) }
    Panel("节点观测 / ${nodes.length()}", "NODE OBSERVATIONS") {
        OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), label = { Text("搜索节点或协议") }, singleLine = true)
        Action("按探测延迟排序", selected = sortByLatency) { sortByLatency = !sortByLatency }
    }
    val matches = nodes.keys().asSequence().filter { key ->
        key.contains(query, true) || nodes.getJSONObject(key).field("protocol").contains(query, true)
    }.sorted().toList()
    if (matches.isEmpty()) EmptyState("没有匹配的节点，请换一个搜索词。")
    val ordered = if (sortByLatency) matches.sortedBy { nodes.getJSONObject(it).optLong("probe_rtt_ms", Long.MAX_VALUE) } else matches
    ordered.forEach { key ->
        val node = nodes.getJSONObject(key)
        Panel(key) {
            fun latency(field: String) = if (node.isNull(field)) "未采样" else "${node.getLong(field)} ms"
            Text("${node.field("protocol")} / HTTP(S) 探测 ${latency("probe_rtt_ms")}")
            Reading("握手 ${latency("handshake_rtt_ms")} · EWMA ${latency("ewma_rtt_ms")} · 最近 ${latency("last_rtt_ms")}")
            val exit = node.optJSONObject("exit_observation")
            Reading(if (exit == null) "出口 IP / ASN · 未观测" else
                "出口 ${exit.field("exit_ip")} · ${exit.field("country_code")} · ASN ${exit.field("asn")}\n采样时间 ${exit.field("observed_unix_ms")} ms Unix")
        }
    }
}

// Export by allowlist. Event detail, subjects, hosts, names and profile contents never enter the report.
internal fun diagnostics(vpn: VpnState): String = buildString {
    append("ClashNext · ${vpn.phase.name}")
    vpn.snapshot?.let { s ->
        val counts = s.getJSONObject("counts")
        append("\nContract v${s.getInt("schema_version")} · rules ${s.getInt("rule_count")}")
        append("\nConnections ${counts.getLong("total_connections")} · rejected ${counts.getLong("rejected_connections")}")
        val known = setOf("mode_changed", "group_selected", "profile_reloaded", "rules_updated", "node_failure", "probe_completed", "dns_error", "memory_warning")
        s.getJSONArray("events").objects().takeLast(12).forEach {
            append("\n#${it.getLong("seq")}  ${it.optString("kind").takeIf(known::contains) ?: "event"}")
        }
    }
}
