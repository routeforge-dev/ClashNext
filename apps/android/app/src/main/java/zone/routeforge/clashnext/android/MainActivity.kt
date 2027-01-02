@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package zone.routeforge.clashnext.android

import android.app.NotificationManager
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.activity.SystemBarStyle
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ScrollState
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.geometry.Offset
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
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
    private var shortcutPage by mutableStateOf<Page?>(null)

    // This activity is exported. Launcher and tile intents only navigate; never consume commands or extras.
    private fun navigateShortcut(intent: Intent) {
        when (intent.action) {
            OPEN_ROUTING -> shortcutPage = Page.Policy
            OPEN_CONNECTION -> shortcutPage = Page.Home
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        navigateShortcut(intent)
    }

    override fun onResume() {
        super.onResume()
        Tunnel.expireSnapshot()
        inspector.subscriptions.resume()
    }

    override fun onPause() {
        inspector.syncSession?.let(inspector::cancelSync)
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
        if (it.resultCode != RESULT_OK) {
            inspector.consumeConsent(false)
            Tunnel.prompt(ConnectionPrompt.Declined)
        } else {
            startAuthorized(runCatching { VpnService.prepare(this) == null }.getOrDefault(false))
        }
    }
    private fun startAuthorized(approved: Boolean) {
        val p = inspector.consumeConsent(approved)
        if (p == null) {
            if (approved) Tunnel.prompt(ConnectionPrompt.Review) else Tunnel.reject("VPN 授权不可用，请重新授权。")
            return
        }
        startVpn(this, p)
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) navigateShortcut(intent)
        setContent {
            val navigation = rememberSaveable { mutableStateOf(Page.Home) }
            val homeScroll = rememberScrollState()
            val policySection = rememberSaveable { mutableStateOf(PolicySection.Groups) }
            val modeExpanded = rememberSaveable { mutableStateOf(false) }
            LaunchedEffect(shortcutPage) {
                val page = shortcutPage ?: return@LaunchedEffect
                if (page == Page.Policy) policySection.value = PolicySection.Groups
                modeExpanded.value = page == Page.Policy
                navigation.value = page
                if (page == Page.Home) homeScroll.scrollTo(0)
                shortcutPage = null
            }
            val prefs = remember { getSharedPreferences("appearance", MODE_PRIVATE) }
            var theme by remember { mutableStateOf(prefs.getString("theme", "跟随系统") ?: "跟随系统") }
            val dark = theme == "深色" || (theme == "跟随系统" && isSystemInDarkTheme())
            val onHome = navigation.value == Page.Home
            SideEffect {
                val bars = if (dark) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    else SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.DKGRAY)
                val status = if (onHome) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT) else bars
                enableEdgeToEdge(statusBarStyle = status, navigationBarStyle = bars)
            }
            EndfieldTheme(dark) {
                val vpn by Tunnel.state.collectAsState()
                val scope = rememberCoroutineScope()
                Instrument(inspector, vpn, navigation, homeScroll, policySection, modeExpanded, theme, setTheme = { choice ->
                    theme = choice
                    prefs.edit().putString("theme", choice).apply()
                }, open = {
                    try { openDocument.launch(arrayOf("*/*")) }
                    catch (_: ActivityNotFoundException) { inspector.feedback = "无法打开系统文件选择器。" }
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
                            Tunnel.reject("VPN 授权不可用，请重试。")
                        }
                    }
                }, share = { report -> shareRedacted(report) })
            }
        }
    }
}


internal fun android.content.Context.shareRedacted(report: String) {
    startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
        .putExtra(Intent.EXTRA_TEXT, report), "分享脱敏诊断"))
}

private val applicationTypography = Typography().run {
    val family = FontFamily(Font(R.font.hytangmeiren55w))
    fun TextStyle.withFace() = copy(fontFamily = family)
    copy(displayLarge = displayLarge.withFace(), displayMedium = displayMedium.withFace(), displaySmall = displaySmall.withFace(),
        headlineLarge = headlineLarge.withFace(), headlineMedium = headlineMedium.withFace(), headlineSmall = headlineSmall.withFace(),
        titleLarge = titleLarge.withFace(), titleMedium = titleMedium.withFace(), titleSmall = titleSmall.withFace(),
        bodyLarge = bodyLarge.withFace(), bodyMedium = bodyMedium.withFace(), bodySmall = bodySmall.withFace(),
        labelLarge = labelLarge.withFace(), labelMedium = labelMedium.withFace(), labelSmall = labelSmall.withFace())
}

@Composable internal fun EndfieldTheme(dark: Boolean, content: @Composable () -> Unit) {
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
    MaterialTheme(colorScheme = scheme, typography = applicationTypography, shapes = Shapes(square, square, square, square, square)) {
        // Shortcut activities host dialogs directly, outside the main screen's Surface.
        CompositionLocalProvider(LocalContentColor provides scheme.onSurface, content = content)
    }
}

@Composable private fun SectionTitle(title: String, label: String, ink: TitleInk = TitleInk.Requests) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        if (label.isNotEmpty()) Text("// $label", Modifier.clearAndSetSemantics {}, color = ink.color, style = EyebrowStyle)
        Text(title, Modifier.semantics { heading() }, color = ink.color, fontWeight = FontWeight.Bold,
            style = MaterialTheme.typography.titleMedium)
    }
}

@Composable internal fun Panel(title: String, label: String = "", ink: TitleInk = TitleInk.Requests,
                               content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)) {
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionTitle(title, label, ink)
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

@Composable internal fun EmptyState(text: String) {
    val colors = MaterialTheme.colorScheme
    Box(Modifier.fillMaxWidth().border(1.dp, colors.outlineVariant).hatch(colors.outline.copy(alpha = .3f)).padding(14.dp)) {
        Text(text, Modifier.background(colors.background).padding(8.dp), style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable internal fun Action(label: String, modifier: Modifier = Modifier, enabled: Boolean = true,
                               primary: Boolean = false, selected: Boolean? = null, onClick: () -> Unit) {
    if (selected == null) {
        Pill(label, modifier, enabled, primary, onClick = onClick)
        return
    }
    val colors = MaterialTheme.colorScheme
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val focused by interaction.collectIsFocusedAsState()
    val ink = if (selected || focused) CommandInk else if (enabled) colors.onSurface else colors.onSurfaceVariant
    val chip = if (selected || focused) Modifier.signalPlate() else Modifier.clip(Cut).background(colors.surfaceVariant)
    Box(modifier.heightIn(min = 48.dp).then(chip)
        .then(if (pressed) Modifier.background(ink.copy(alpha = .12f)) else Modifier)
        .then(if (focused) Modifier.border(2.dp, ink, Cut) else Modifier)
        .selectable(selected, interaction, indication = null, enabled = enabled, role = Role.RadioButton, onClick = onClick)
        .padding(horizontal = 6.dp, vertical = 6.dp), contentAlignment = Alignment.Center) {
        Text(label, color = ink, textAlign = TextAlign.Center, style = MaterialTheme.typography.labelLarge,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium)
    }
}

private enum class Page(val tab: String, val title: String, val icon: MobileIcon) {
    Home("首页", "运行总览", MobileIcon.Home),
    Policy("策略", "路由策略", MobileIcon.Policies),
    Connections("请求", "请求与实时连接", MobileIcon.Requests),
    Enhance("增强", "增强", MobileIcon.Enhance),
    Profile("配置", "配置管理", MobileIcon.Profiles),
    More("设置", "设置", MobileIcon.Settings),
}

private enum class Menu(val title: String, val icon: MobileIcon, val parent: Menu? = null) {
    Tools("工具", MobileIcon.Tools),
    Tests("测试", MobileIcon.Tools, Tools),
    RouteTest("路由追踪", MobileIcon.Policies),
    Capture("抓包", MobileIcon.Requests, Tools),
    Diagnostics("诊断", MobileIcon.Tools, Tools),
    Settings("设置", MobileIcon.Settings),
    Network("网络增强", MobileIcon.Dns, Settings),
    Extensions("证书与扩展", MobileIcon.Enhance, Settings),
    System("系统偏好", MobileIcon.Settings, Settings),
}

@Composable private fun Tabs(page: Page, enhance: Boolean, onChange: (Page) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth().background(colors.surface)) {
        HorizontalDivider(color = colors.outlineVariant)
        Row(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
            .widthIn(max = 720.dp).fillMaxWidth().align(Alignment.CenterHorizontally).selectableGroup()
            .padding(start = 8.dp, top = 4.dp, end = 8.dp, bottom = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            Page.entries.forEach { tab ->
                if (tab == Page.More || (tab == Page.Enhance && !enhance)) return@forEach
                val selected = page == tab || (page == Page.More && tab == Page.Profile)
                val interaction = remember { MutableInteractionSource() }
                val focused by interaction.collectIsFocusedAsState()
                val pressed by interaction.collectIsPressedAsState()
                val foreground = if (selected || focused) CommandInk else tab.icon.ink.color
                val plate = if (selected || focused) Modifier.signalPlate() else Modifier.clip(Cut)
                Column(Modifier.weight(1f).heightIn(min = 48.dp).then(plate)
                    .then(if (pressed) Modifier.background(foreground.copy(alpha = .12f)) else Modifier)
                    .then(if (focused) Modifier.border(3.dp, foreground, Cut) else Modifier)
                    .selectable(selected, interaction, indication = null, role = Role.Tab) { onChange(tab) }
                    .clearAndSetSemantics { contentDescription = tab.tab }
                    .padding(horizontal = 2.dp, vertical = 2.dp),
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterVertically)) {
                    Glyph(tab.icon, foreground)
                    Text(tab.tab, color = foreground, fontSize = 13.sp, lineHeight = 17.sp,
                        fontWeight = if (selected) FontWeight.ExtraBold else FontWeight.SemiBold, textAlign = TextAlign.Center)
                }
            }
        }
    }
}

@Composable private fun Instrument(inspector: ProfileInspector, vpn: VpnState, navigation: MutableState<Page>, homeScroll: ScrollState,
                                   policySection: MutableState<PolicySection>, modeExpanded: MutableState<Boolean>,
                                   theme: String, setTheme: (String) -> Unit,
                                   open: () -> Unit, connect: () -> Unit, share: (String) -> Unit) {
    var page by navigation
    inspector.modePreview?.let { ModeConfirmation(it, vpn, inspector) }
    inspector.selectionPreview?.let { SelectionConfirmation(it, inspector) }
    var section by policySection
    var preferredGrid by rememberSaveable { mutableStateOf<Boolean?>(null) }
    var showSubscriptions by rememberSaveable { mutableStateOf(false) }
    var moreFrom by rememberSaveable { mutableStateOf(Page.Profile) }
    var menu by rememberSaveable { mutableStateOf(Menu.Settings) }
    var directNetwork by rememberSaveable { mutableStateOf(false) }
    fun menuParent(): Menu? = menu.parent.takeUnless { directNetwork && menu == Menu.Network }
    var unavailable by rememberSaveable { mutableStateOf(false) }
    var requestRule by remember(vpn.sessionId) { mutableStateOf<Long?>(null) }
    val session = Tunnel.session
    val caps = vpn.snapshot?.capabilities
    val enhance = caps != null && (caps.modules || caps.rewrite || caps.scripts || caps.mitm)
    val scope = rememberCoroutineScope()
    fun navigate(to: Page) {
        modeExpanded.value = false
        if (to == Page.Profile) showSubscriptions = false
        if (to == Page.Connections) requestRule = null
        if (to == Page.Policy) section = PolicySection.Groups
        page = to
        // Explicit navigation (including reselecting Home) reveals the switch.
        // Live readings and configuration changes must not interrupt scrolling.
        if (to == Page.Home) scope.launch { homeScroll.scrollTo(0) }
    }
    LaunchedEffect(enhance, page) {
        if (!enhance && page == Page.Enhance) { navigate(Page.Home); unavailable = true }
    }
    fun openMenu(destination: Menu) {
        moreFrom = page
        directNetwork = destination == Menu.Network
        menu = destination
        page = Page.More
    }
    fun back() {
        // BackHandler is retained across subpages and foreground transitions.
        // Resolve the parent from the current navigation state at dispatch.
        val parent = menuParent()
        if (parent == null) navigate(moreFrom) else menu = parent
    }
    androidx.activity.compose.BackHandler(enabled = page == Page.More, onBack = ::back)
    LaunchedEffect(session, vpn.phase) {
        if (session != null && vpn.phase == Phase.Live) inspector.subscriptions.connected(session)
    }
    val command: (Command) -> Unit = { session?.commands?.offer(it) }
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            val subpage = menu.takeIf { page == Page.More }
            key(page, subpage) {
                if (page == Page.Home) {
                    BrandBar(network = { openMenu(Menu.Network) }, tools = { openMenu(Menu.Tools) }, settings = { openMenu(Menu.Settings) })
                    if (unavailable) Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("该功能在当前设备不可用", Modifier.weight(1f).padding(start = 16.dp))
                        TextButton(onClick = { unavailable = false }) { Text("关闭") }
                    }
                } else PageHeader(subpage?.icon ?: page.icon, subpage?.title ?: page.tab, subpage?.title ?: page.title) {
                    when (page) {
                        Page.Profile -> Pill("设置", small = true) { openMenu(Menu.Settings) }
                        Page.Policy -> if (vpn.probes != null) ProbeButton(vpn)
                        Page.Connections -> Reading(vpn.snapshot?.optJSONObject("counts")?.countValue("active_connections")
                            ?.let { "$it 个活动连接" } ?: "活动连接 / 未采样")
                        Page.Enhance -> if (caps != null) Reading(enhancementNames(caps))
                        Page.More -> {
                            menuParent()?.let { parent -> TextButton(onClick = ::back) { Text("返回${parent.title}") } }
                            TextButton(onClick = { navigate(moreFrom) }) {
                                Text(if (moreFrom == Page.Profile) "返回配置" else "返回首页")
                            }
                        }
                        Page.Home -> Unit
                    }
                }
                val viewport = Modifier.weight(1f).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                if (page == Page.Home) {
                    BoxWithConstraints(viewport.fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                        Console(inspector, vpn, homeScroll, connect, { session?.let(Tunnel::stop) }, command,
                            openProfile = { navigate(Page.Profile) }, openPolicy = { section = it; page = Page.Policy },
                            openRequests = { navigate(Page.Connections) }, openSubscriptions = { showSubscriptions = true; page = Page.Profile },
                            tools = { openMenu(Menu.RouteTest) }, wide = maxWidth >= 900.dp)
                    }
                } else if (page == Page.Policy) {
                    val grid = preferredGrid ?: (LocalDensity.current.fontScale <= 1.2f)
                    Policies(viewport, inspector, vpn, command, section, { section = it }, grid, { preferredGrid = it }, modeExpanded,
                        openProfile = { navigate(Page.Profile) }, showRequests = { requestRule = it; page = Page.Connections })
                } else Column(viewport.widthIn(max = 720.dp).fillMaxWidth().verticalScroll(
                    // A completed comparison removes the bottom action row. Start the resulting
                    // page at its receipt, even when enlarged text filled several viewports.
                    key(page == Page.Profile && inspector.syncSession != null,
                        page == Page.Profile && inspector.comparison != null) { rememberScrollState() }
                ).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (vpn.note.isNotEmpty()) {
                        Text(vpn.note, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    }
                    vpn.prompt?.let { Text(it.detail, Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
                    when (page) {
                        Page.Home, Page.Policy -> Unit
                        Page.Enhance -> if (caps != null && enhance) {
                            if (caps.modules) {
                                SectionTitle("模块", "MODULES", TitleInk.Rules)
                                Action("本地配置") { navigate(Page.Profile) }
                            }
                            if (caps.rewrite) {
                                SectionTitle("改写", "REWRITE", TitleInk.Rules)
                                if (session != null && session.local && !session.stopping) {
                                    key(session) { SessionRewrite(inspector, session) }
                                } else Reading("当前连接已启用改写。")
                            }
                            if (caps.scripts) LocalCronPanel()
                            if (caps.mitm) {
                                SectionTitle("HTTPS 解密", "MITM", TitleInk.Dns)
                                LocalCertificateSettings()
                            }
                        }
                        Page.Connections -> {
                            val capture = vpn.capture
                            requestRule?.let { rule ->
                                Action("规则 No.${rule + 1} / 移除规则筛选") { requestRule = null }
                                Reading("本次连接 │ 仅显示建立时命中的活动连接与已授权保留的匿名摘要。")
                            }
                            if (capture != null && capture.enabled) key(capture.session) { RequestPanel(capture, requestRule) }
                            Connections(vpn, command, requestRule) { requestRule = null }
                        }
                        Page.Profile -> {
                            val current = inspector.profile
                            if (current == null) EmptyState("导入一个配置文件或订阅，就可以开始使用。")
                            SectionTitle("本地配置", "PROFILES", TitleInk.Subscriptions)
                            HorizontalDivider(color = MaterialTheme.colorScheme.onSurface)
                            Text(inspector.feedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                                style = MaterialTheme.typography.bodySmall)
                            current?.let { profile ->
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text("No.01", Modifier.signalPlate().padding(horizontal = 7.dp, vertical = 2.dp),
                                        color = CommandInk, style = FigureStyle.copy(fontSize = 12.sp, lineHeight = 16.sp))
                                    Text(profileFormats[profile.format], fontWeight = FontWeight.Bold)
                                    Text(if (profile.sampleOnly) "示例" else "已选", Modifier.border(1.dp, MaterialTheme.colorScheme.onSurface)
                                        .padding(horizontal = 5.dp), fontSize = 12.sp)
                                }
                                inspector.subscriptions.sources.find { it.id == profile.sourceId }?.let { Reading("当前来源 / ${it.title}") }
                                Reading("节点 ${profile.counts.field("nodes")} · 策略组 ${profile.counts.field("groups")} · 规则 ${profile.counts.field("rules")}")
                                if (session != null && session.local && vpn.phase == Phase.Live && !session.stopping &&
                                    session.profile === profile && profile.format == 0 && !profile.sampleOnly && profile.sourceId != null) {
                                    key(session) { SessionRewrite(inspector, session) }
                                }
                            }
                            SectionTitle("订阅", "SUBSCRIPTIONS", TitleInk.Subscriptions)
                            HorizontalDivider(color = MaterialTheme.colorScheme.onSurface)
                            SubscriptionEntry(inspector, vpn, Modifier.fillMaxWidth(), showSubscriptions)
                            NodeListEntry()
                            ReviewedDocumentEntries()
                            if (current != null && inspector.comparison == null) {
                                TextButton(onClick = { section = PolicySection.Nodes; page = Page.Policy }) {
                                    Text("节点 / ${current.counts.field("nodes")}　›")
                                }
                            }
                            SectionTitle("导入", "IMPORT", TitleInk.Subscriptions)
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
                                    if (current != null && inspector.canUndoEdit) {
                                        Action("撤销上次编辑") { inspector.previewUndoEdit(current) }
                                    }
                                    Action("打开托管副本", enabled = !inspector.busy, onClick = inspector::openManaged)
                                    SyncEntry(inspector)
                                    if (current != null && current.format == 0 && !current.sampleOnly) {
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
                                val undo = inspector.reviewingEditUndo
                                Diff(diff, inspector.comparisonSource)
                                Reading(if (undo) "只恢复本次编辑前的离线配置，不改动原文件或托管副本。下次连接时生效。"
                                    else "只替换离线配置，不修改原文件。下次连接时生效。")
                                val applyLabel = if (undo) "确认撤销编辑" else "应用变更"
                                val canApply = !inspector.busy && vpn.phase == Phase.Offline
                                BoxWithConstraints(Modifier.fillMaxWidth()) {
                                    if (maxWidth < 300.dp * LocalDensity.current.fontScale) {
                                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                            Action(applyLabel, Modifier.fillMaxWidth(), primary = true, enabled = canApply) { inspector.resolve(diff, true) }
                                            Action("保留当前配置", Modifier.fillMaxWidth(), enabled = !inspector.busy) { inspector.resolve(diff, false) }
                                        }
                                    } else Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Action(applyLabel, Modifier.weight(1f), primary = true, enabled = canApply) { inspector.resolve(diff, true) }
                                        Action("保留当前配置", Modifier.weight(1f), enabled = !inspector.busy) { inspector.resolve(diff, false) }
                                    }
                                }
                            }
                        }
                        Page.More -> when (menu) {
                            Menu.Tools -> Panel("工具目录", "TOOLS", TitleInk.Diagnostics) {
                                Action("测试", Modifier.fillMaxWidth()) { menu = Menu.Tests }
                                Reading("主动连通性、批量测速、路径与规则命中、DNS 自测和定期测速。")
                                HorizontalDivider()
                                Action("抓包", Modifier.fillMaxWidth()) { menu = Menu.Capture }
                                Reading("当前 TUN 固定包头或独立样例，按次授权。")
                                HorizontalDivider()
                                Action("诊断", Modifier.fillMaxWidth()) { menu = Menu.Diagnostics }
                                Reading("查看和分享脱敏的运行统计。")
                            }
                            Menu.RouteTest -> {
                                Estimate(inspector)
                                Action("查看全部测试", Modifier.fillMaxWidth()) { menu = Menu.Tests }
                            }
                            Menu.Tests -> {
                                Panel("连通性与解析测试", "CONNECTIVITY & DNS", TitleInk.Dns) {
                                    Reading(when {
                                        vpn.network?.guard == KernelGuard.Blocked -> "内核阻断了主动测试。可运行离线 DNS 自测。"
                                        session?.measurementTicket(vpn) == null -> "本地端口或 VPN 就绪后可主动测试。DNS 自测无需连接。"
                                        else -> "主动测试单个或全部节点，按次确认。DNS 自测离线比较 Redir-Host 和 Fake-IP。"
                                    })
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Box(Modifier.weight(1f)) { MeasurementEntry(vpn) }
                                        Box(Modifier.weight(1f)) { DnsLabEntry(capture = false) }
                                    }
                                }
                                Panel("自动组测速", "SPEED TEST", TitleInk.Nodes) { ProbeControls(vpn) }
                                Estimate(inspector)
                                Panel("路径与规则命中", "PATH & RULES", TitleInk.Trace) {
                                    Reading(if (caps?.pathProbe == true) "在节点详情查看已采样的逐跳路径。"
                                        else "当前没有可用的系统逐跳探测权限。可在请求中点选活动连接，查看实际转发链路；离线路由模拟只做规则估算。")
                                    Action("查看节点路径", Modifier.fillMaxWidth(), vpn.snapshot != null) {
                                        section = PolicySection.Nodes; page = Page.Policy
                                    }
                                    Action("查看活动连接链路", Modifier.fillMaxWidth(), vpn.snapshot != null) { navigate(Page.Connections) }
                                    Action("查看规则与命中", Modifier.fillMaxWidth()) { section = PolicySection.Rules; page = Page.Policy }
                                }
                            }
                            Menu.Capture -> CaptureTools(vpn)
                            Menu.Diagnostics -> Panel("脱敏诊断", "REDACTED DIAGNOSTICS", TitleInk.Diagnostics) {
                                val report = diagnostics(vpn)
                                Text(report, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                Action("分享诊断") { share(report) }
                            }
                            Menu.Settings -> {
                                Panel("普通功能", "BASIC", TitleInk.Policies) {
                                    Reading("路由决定转发路径，与接管方式和 DNS 模式无关。")
                                    ModePreference(inspector, vpn, quick = false)
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                    Text("外观与版本", fontWeight = FontWeight.Bold)
                                    val choices = listOf("浅色", "深色", "跟随系统")
                                    Segments(choices, choices.indexOf(theme)) { setTheme(choices[it]) }
                                    val context = LocalContext.current
                                    val version = remember(context) { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
                                    Reading("版本 / $version")
                                }
                                Panel("增强功能", "ADVANCED", TitleInk.Diagnostics) {
                                    Text("接管方式", Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
                                    Reading("增强模式通过系统 VPN 接管流量。增强 DNS 可单独设置：Fake-IP 或 Redir-Host。")
                                    TakeoverChoices(inspector, vpn)
                                    Reading(if (inspector.localOnly) "本地端口 / 仅前台" else "增强模式（系统 VPN）")
                                    RuntimeOverrides(inspector, vpn)
                                    Action("网络增强", Modifier.fillMaxWidth()) { menu = Menu.Network }
                                    Action("证书与扩展", Modifier.fillMaxWidth()) { menu = Menu.Extensions }
                                }
                                Action("系统偏好", Modifier.fillMaxWidth()) { menu = Menu.System }
                            }
                            Menu.Network -> {
                                Panel("接管方式", "TAKEOVER", TitleInk.Diagnostics) {
                                    Reading("增强模式通过系统 VPN 接管 TUN 流量，不改变路由模式。")
                                    TakeoverChoices(inspector, vpn)
                                    GuardControls(vpn)
                                }
                                val readings = NetworkReadings(vpn, inspector.runtimeSettings, session?.startupNetwork)
                                Panel("嗅探与覆写", "SNIFFING & OVERRIDES", TitleInk.Trace) {
                                    SniffReadings(readings)
                                    RuntimeOverrides(inspector, vpn)
                                }
                                DnsPanel(inspector, vpn, readings)
                                RuntimeSettingsPanel(inspector, vpn, readings)
                            }
                            Menu.Extensions -> {
                                LocalCertificateSettings()
                                LocalCronPanel()
                            }
                            Menu.System -> {
                                VpnNotificationSettings()
                                ConnectionWidgetSettings()
                            }
                        }
                    }
                }
            }
            Tabs(if (page == Page.More) moreFrom else page, enhance, ::navigate)
        }
    }
}

private fun enhancementNames(caps: RuntimeCapabilities) = buildList {
    if (caps.modules) add("模块")
    if (caps.rewrite) add("改写")
    if (caps.scripts) add("脚本")
    if (caps.mitm) add("MITM")
}.joinToString(" / ")

@Composable private fun ProbeButton(vpn: VpnState) {
    var open by remember(vpn.sessionId) { mutableStateOf(false) }
    Pill("自动组测速", small = true) { open = true }
    if (open) Dialog(onDismissRequest = { open = false }) {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Panel("定期测速", "SPEED TEST", TitleInk.Nodes) {
                ProbeControls(vpn)
                Action("关闭") { open = false }
            }
        }
    }
}

@Composable private fun GuardControls(vpn: VpnState) {
    val session = Tunnel.session
    val before = vpn.network
    if (vpn.phase != Phase.Live) {
        Reading("连接后可单独开启内核故障阻断，仅本次连接有效。")
        return
    }
    if (vpn.guardPending != null) {
        Reading("正在核对内核故障阻断状态…")
        return
    }
    if (session == null || session.id != vpn.sessionId || before == null) {
        Reading("无法确认内核控制状态，请等待刷新或重新连接。")
        return
    }
    val action = when (before.guard) {
        KernelGuard.Off -> "开启故障阻断"
        KernelGuard.Armed -> "关闭故障阻断"
        KernelGuard.Blocked -> "重置阻断并保留待命"
        else -> return
    }
    var review by remember(before) { mutableStateOf(false) }
    var rejected by remember(before) { mutableStateOf(false) }
    if (vpn.guardFailed || rejected) Text("操作未确认，请核对当前状态后再操作。",
        Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    if (!review) {
        Action(action, Modifier.fillMaxWidth(), enabled = vpn.probes?.pending == null && vpn.capture?.pending == null) {
            review = true
        }
        return
    }
    Text("仅本次${if (session.local) "本地端口" else "VPN"}连接 / $action？", fontWeight = FontWeight.Bold)
    Reading(when (before.guard) {
        KernelGuard.Off -> "开启后进入待命。发生内核故障时，会阻断经过内核的流量，包括直连。断开后失效。"
        KernelGuard.Blocked -> "请先排除故障。重置将解除阻断并允许新连接，内核故障阻断仍待命，不会恢复已停止的测速。"
        else -> "关闭后，内核发生故障时不再阻断流量。"
    })
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action("取消", Modifier.weight(1f)) { review = false }
        Action("确认$action", Modifier.weight(2f), primary = true) {
            review = false
            rejected = !Tunnel.changeGuard(session, before)
        }
    }
}

@Composable private fun SniffReadings(readings: NetworkReadings) {
    Text("当前嗅探 / ${readings.currentSniff}", fontWeight = FontWeight.Bold)
    Reading("已保存 / 下次连接 / ${readings.nextSniff}")
    if (readings.sniffPending) Text("嗅探设置待重启连接。")
}

@Composable private fun DnsPanel(inspector: ProfileInspector, vpn: VpnState, readings: NetworkReadings, includeSniff: Boolean = false) {
    val session = Tunnel.session
    LaunchedEffect(vpn.sessionId) { inspector.refreshSettings() }
    Panel("DNS 与 Fake-IP", "DNS & FAKE-IP", TitleInk.Dns) {
        val takeover = vpn.activeTakeover
        Text("当前 DNS / ${readings.currentDns}", fontWeight = FontWeight.Bold)
        Reading("已保存 / 下次连接 / ${readings.nextDns}")
        if (readings.dnsPending) Text("DNS 设置待重启连接。")
        if (includeSniff) SniffReadings(readings)
        if (takeover == null) EmptyState("启动本地端口或连接 VPN 后，可查询 DNS 和反查 Fake-IP。") else {
            val pool = takeover.optJSONObject("fake_ip_pool")
            if (pool == null) Text("暂无 Fake-IP 池观测") else {
                Reading("IPv4 ${pool.field("ipv4_used")} / ${pool.field("ipv4_capacity")}")
                Reading("IPv6 ${pool.field("ipv6_used")} / ${pool.field("ipv6_capacity")}")
            }
            if (session != null && vpn.phase == Phase.Live && !session.stopping) key(session, vpn.liveMode) {
                DnsQuery(session)
                val entries = vpn.snapshot?.countValue("dns_cache_entries")
                if (entries != null) DnsCache(session, entries) else Reading("缓存条目 / 未采样")
            }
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
            Panel("DNS 查询", "DNS LOOKUP", TitleInk.Dns) {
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
    val from = modeTitle(edit.before.value.routingMode, "跟随订阅")
    val to = modeTitle(edit.after.value.routingMode, "跟随订阅")
    val online = vpn.phase == Phase.Live
    val enabled = !inspector.busy && (online || vpn.phase == Phase.Offline)
    AlertDialog(onDismissRequest = inspector::dismissMode,
        title = { SectionTitle("保存本机路由模式？", "ROUTING MODE", TitleInk.Policies) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("$from → $to")
                if (online) Reading("当前运行 / ${modeTitle(vpn.liveMode)}")
                if (edit.lanBlocked) Text(LAN_WARNING) else Reading("下次连接 / ${modeTitle(edit.effectiveMode, "跟随订阅")}")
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
    else -> "待重连 / ${modeTitle(expected)}"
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
    Reading("本机路由模式 / ${modeTitle(settings.routingMode, "跟随订阅")}")
    if (vpn.phase == Phase.Live) Reading("当前运行 / ${modeTitle(live)} / ${modeReadback(live, expected)}")
    else Reading("下次连接使用本机设置。")
    if (quick && vpn.phase == Phase.Live) {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Action("保存当前模式", Modifier.weight(1f), enabled && live != null && live != settings.routingMode) {
                if (live != null) inspector.previewMode(live)
            }
            Action("恢复继承", Modifier.weight(1f), enabled && settings.routingMode != null) { inspector.previewMode(null) }
        }
    } else {
        SettingChoice("保存路由模式", listOf("跟随订阅" to null) + modeNames.zip(routingModes),
            settings.routingMode, enabled, inspector::previewMode)
    }
}

@Composable private fun RuntimeSettingsPanel(inspector: ProfileInspector, vpn: VpnState, readings: NetworkReadings) {
    Panel("网络与增强 DNS", "NETWORK & ENHANCED DNS", TitleInk.Dns) {
        if (inspector.settingsFeedback.isNotEmpty()) Text(inspector.settingsFeedback,
            Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        val settings = inspector.runtimeSettings
        if (settings == null) {
            Action("重新读取本机设置", enabled = !inspector.busy, onClick = inspector::reloadSettings)
            return@Panel
        }
        val enabled = inspector.canChooseTakeover && (vpn.phase == Phase.Live || vpn.phase == Phase.Offline)
        val status = when {
            vpn.phase != Phase.Live -> "网络与 DNS / 下次连接时校验"
            inspector.settingsPending || readings.dnsPending || readings.sniffPending -> "网络与 DNS 设置已保存，待重连。"
            vpn.network == null -> "网络与 DNS / 当前连接未确认"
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
        Reading("Fake-IP 返回映射地址，Redir-Host 返回解析地址。更改解析模式不会切换路由或开启 VPN。")
        SettingChoice("DNS 解析模式", listOf("跟随订阅" to null, "Fake-IP" to "fake-ip", "Redir-Host" to "redir-host"),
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
                Panel(field?.title ?: "本机运行设置", "LOCAL SETTINGS", TitleInk.Diagnostics) {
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
            Panel(field.title, "DNS", TitleInk.Dns) {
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

internal fun JSONObject.countValue(key: String) = when (val raw = opt(key)) {
    is Long -> raw.takeIf { it >= 0 }
    is Int -> raw.toLong().takeIf { it >= 0 }
    else -> null
}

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

@Composable private fun ConnectionWidgetSettings() {
    val context = LocalContext.current
    val manager = context.getSystemService(android.appwidget.AppWidgetManager::class.java) ?: return
    var unsupported by remember { mutableStateOf(!manager.isRequestPinAppWidgetSupported) }
    Panel("桌面小组件", "HOME WIDGET", TitleInk.Diagnostics) {
        Reading("显示连接状态、路由模式、出口样本和实时速率。添加后不会自动连接。")
        if (unsupported) {
            Reading("请长按桌面空白处，在小组件列表中选择 ClashNext。")
        } else {
            Action("添加到桌面") {
                val provider = android.content.ComponentName(context, ConnectionWidget::class.java)
                // A true return means the launcher accepted the request, not that the user pinned it.
                unsupported = !manager.requestPinAppWidget(provider, null, null)
            }
        }
    }
}

@Composable private fun VpnNotificationSettings() {
    val context = LocalContext.current
    val manager = context.getSystemService(NotificationManager::class.java) ?: return
    fun enabled() = manager.areNotificationsEnabled() &&
        manager.getNotificationChannel(TUNNEL_CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE
    var allowed by remember { mutableStateOf(enabled()) }
    var unavailable by remember { mutableStateOf(false) }
    val settings = androidx.activity.compose.rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()) { allowed = enabled() }
    Panel("VPN 通知", "VPN NOTIFICATIONS", TitleInk.Diagnostics) {
        Reading(if (allowed) "已允许通知，可在通知中查看模式或断开 VPN。" else "通知已关闭，不影响 VPN 连接。")
        Action("管理 VPN 通知") {
            val channel = manager.areNotificationsEnabled() && manager.getNotificationChannel(TUNNEL_CHANNEL) != null
            val action = if (channel) Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS else Settings.ACTION_APP_NOTIFICATION_SETTINGS
            try {
                settings.launch(Intent(action).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                    .putExtra(Settings.EXTRA_CHANNEL_ID, TUNNEL_CHANNEL))
            } catch (_: ActivityNotFoundException) { unavailable = true }
        }
        if (unavailable) Reading("请在系统设置中打开 ClashNext 的通知。")
    }
}

@Composable private fun Console(inspector: ProfileInspector, vpn: VpnState, homeScroll: ScrollState, connect: () -> Unit,
                                disconnect: () -> Unit, command: (Command) -> Unit, openProfile: () -> Unit,
                                openPolicy: (PolicySection) -> Unit, openRequests: () -> Unit, openSubscriptions: () -> Unit,
                                tools: () -> Unit, wide: Boolean) {
    val controls: @Composable () -> Unit = {
        MobileHome(inspector, vpn, connect, disconnect, command, openProfile, openPolicy, openRequests, openSubscriptions, tools)
    }
    val traffic: @Composable ColumnScope.() -> Unit = {
        val snapshot = vpn.snapshot
        if (snapshot == null) EmptyState("连接后显示隧道流量与速率曲线。") else SnapshotSummary(snapshot)
    }
    if (wide) {
        Row(Modifier.widthIn(max = 1440.dp).fillMaxSize().padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            HomePane("隧道控制", "TUNNEL", Modifier.weight(1f), homeScroll) { controls() }
            HomePane("实时流量", "LIVE TRAFFIC", Modifier.weight(1f)) {
                Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface).padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp), content = traffic)
            }
        }
    } else {
        Column(Modifier.widthIn(max = 536.dp).fillMaxWidth().verticalScroll(homeScroll)
            .padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            controls()
            Panel("实时流量", "LIVE TRAFFIC", content = traffic)
        }
    }
}

@Composable private fun HomePane(title: String, label: String, modifier: Modifier, scroll: ScrollState = rememberScrollState(),
                                 content: @Composable () -> Unit) {
    Column(modifier.fillMaxHeight(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SectionTitle(title, label)
        Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(scroll),
            verticalArrangement = Arrangement.spacedBy(12.dp)) { content() }
    }
}

@Composable internal fun BlockedTrafficNotice() {
    val flag = Signal
    Text("经过本内核的流量已阻断，包括直连。端口监听不代表可用。排除故障后请手动重置。",
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface).drawBehind {
            drawRect(flag, size = size.copy(width = 4.dp.toPx()))
        }.padding(start = 12.dp, end = 8.dp, top = 6.dp, bottom = 6.dp).semantics { liveRegion = LiveRegionMode.Polite },
        style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Bold)
}

@Composable internal fun TakeoverChoices(inspector: ProfileInspector, vpn: VpnState, saved: (() -> Unit)? = null) {
    var pending by remember(inspector.localOnly, vpn.sessionId) { mutableStateOf<Boolean?>(null) }
    val enabled = inspector.canChooseTakeover && (vpn.phase == Phase.Offline || vpn.phase == Phase.Live)
    val local = pending ?: inspector.localOnly
    Segments(listOf(ENHANCED_TITLE, LOCAL_PORT_TITLE), if (local) 1 else 0, enabled) { index ->
        pending = (index == 1).takeIf { it != inspector.localOnly || inspector.takeoverFeedback.isNotEmpty() }
    }
    Reading(if (local) "范围：仅本机代理端口，限前台运行。" else "范围：经系统授权的 VPN 流量。")
    if (inspector.takeoverFeedback.isNotEmpty()) Text(inspector.takeoverFeedback,
        Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    pending?.let { target ->
        val live = vpn.phase == Phase.Live
        Reading(if (live) "保存将停止当前连接，需手动重新连接。" else "保存后下次连接生效。")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action("放弃更改", Modifier.weight(1f), enabled) { pending = null }
            Action(if (live) "断开并切换" else "保存接管方式", Modifier.weight(1f), enabled, primary = true) {
                inspector.chooseTakeover(target)
                pending = null
                saved?.invoke()
            }
        }
    }
    val status = connectionStatus(vpn)
    Reading("内核故障阻断 / ${status.guard.reading}")
    if (status.blocked) BlockedTrafficNotice()
    Reading("本应用不提供系统级断网保护。即使使用增强模式或严格路由，应用退出或隧道断开后，系统仍可能直连。")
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
                else listOf("虚拟地址（Fake-IP）" to "fake-ip", "真实地址（Redir-Host）" to "redir-host")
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
            for (value in routingModes) {
                Action(modeTitle(value), Modifier.weight(1f), enabled, selected = false) { inspector.patchDraft("mode", value) }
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
                    DropdownMenuItem(text = { Text(RuntimeField.Log.summary(level)) }, onClick = {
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
                Panel("本次会话重写", "SESSION REWRITES", TitleInk.Rules) {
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
    Panel("重写检查", "REWRITE", TitleInk.Rules) {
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
                Panel(review?.title ?: if (remote) "远程模块" else "本地模块", if (remote) "REMOTE MODULE" else "LOCAL MODULES", TitleInk.Rules) {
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

@OptIn(ExperimentalLayoutApi::class)
@Composable private fun SourceEditor(inspector: ProfileInspector, source: String) {
    Dialog(onDismissRequest = {}, properties = DialogProperties(
        dismissOnBackPress = false, dismissOnClickOutside = false,
        securePolicy = SecureFlagPolicy.SecureOn, usePlatformDefaultWidth = false,
        decorFitsSystemWindows = false)) {
        Surface(Modifier.fillMaxSize()) {
            BoxWithConstraints(Modifier.safeDrawingPadding().imePadding().padding(16.dp)) {
                // Leave room for the focused editor even when large text wraps the controls above the IME.
                val controls = Modifier.heightIn(max = maxHeight * .65f).verticalScroll(rememberScrollState())
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    var fields by remember(source) { mutableStateOf(false) }
                    var rules by remember { mutableStateOf(false) }
                    val page = inspector.rulePage
                    Column(controls, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        SectionTitle("编辑源文本", "SOURCE", TitleInk.Subscriptions)
                        Text(inspector.feedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (inspector.canUndoDraft) Action("撤销") { inspector.undoDraft(source) }
                            Action("放弃编辑", enabled = !inspector.busy) { inspector.updateDraft(null) }
                            Action("校验并比较", enabled = !inspector.busy, primary = true, onClick = inspector::previewEdit)
                        }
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

internal fun ruleChangeReading(rules: JSONObject): String {
    val change = when {
        rules.getBoolean("equal") -> "未变"
        !rules.getBoolean("order_changed") -> "内容改变"
        rules.getJSONArray("added_lines").length() > 0 || rules.getJSONArray("removed_lines").length() > 0 -> "内容和顺序改变"
        else -> "顺序改变"
    }
    return "规则 ${rules.field("old_count")} → ${rules.field("new_count")} · $change"
}

// Never coerce a missing field, a string or a fractional number to a zero-length range.
internal fun sourceRangeReading(diff: JSONObject): String {
    val unavailable = "原文范围不可用，请重新比较。"
    val range = diff.optJSONObject("source_range") ?: return unavailable
    fun number(key: String) = (range.opt(key) as? Int)?.takeIf { it in 0..LIMIT }
    val old = number("old_lines") ?: return unavailable
    val next = number("new_lines") ?: return unavailable
    val left = number("old_span") ?: return unavailable
    val right = number("new_span") ?: return unavailable
    if (old == 0 || next == 0 || left > old || right > next || old - left != next - right) return unavailable
    val before = diff.opt("old_profile_id") as? String ?: return unavailable
    val after = diff.opt("new_profile_id") as? String ?: return unavailable
    if (!digestPattern.matches(before) || !digestPattern.matches(after)) return unavailable
    if (range.opt("first_line") === JSONObject.NULL) {
        return if (left == 0 && right == 0 && before == after) "原文一致 / 共 $old 行" else unavailable
    }
    val first = number("first_line") ?: return unavailable
    // Both sides must leave the same nonnegative suffix after the common prefix.
    if (before == after || left + right == 0 || first !in 1..(old - left + 1)) return unavailable
    fun span(count: Int, empty: String) = when (count) {
        0 -> "0 行（$empty）"
        1 -> "第 $first 行"
        else -> "第 $first 至 ${first + count - 1} 行"
    }
    return "原文有变更 / $old → $next 行\n首处差异 / 第 $first 行\n" +
        "原范围 / ${span(left, "插入")}\n新范围 / ${span(right, "删除")}\n" +
        "对照包含注释和换行。范围内可能有未改动的行。"
}

@Composable internal fun Diff(d: JSONObject, source: String) {
    SectionTitle("配置差异", "PROFILE DIFF", TitleInk.Subscriptions)
    Record("原文对照") {
        Reading("当前配置 → $source")
        Reading(remember(d) { sourceRangeReading(d) })
    }
    Reading("模式 ${modeTitle(d.field("old_mode"))} → ${modeTitle(d.field("new_mode"))}")
    for (change in settingChanges(d)) Reading(change)
    for (key in listOf("nodes", "groups")) {
        val delta = d.getJSONObject(key)
        Reading("${if (key == "nodes") "节点" else "策略组"}  +${delta.getJSONArray("added").length()}  −${delta.getJSONArray("removed").length()}  修改 ${delta.getJSONArray("changed").length()}")
    }
    Reading(ruleChangeReading(d.getJSONObject("rules")))
    val evaluated = d.getInt("evaluated_targets")
    Reading(if (evaluated == 0) "未比较样本路由" else "预计样本路由变更 ${d.getJSONArray("target_changes").length()} / $evaluated")
}

@Composable private fun SnapshotSummary(s: JSONObject) {
    val traffic = s.getJSONObject("traffic"); val counts = s.getJSONObject("counts"); val takeover = s.getJSONObject("takeover")
    Text(directionalReading("${traffic.field("up_bps")} B/s", "${traffic.field("down_bps")} B/s"),
        style = MaterialTheme.typography.bodyMedium)
    val history = if (s.capabilities.trafficHistory) traffic.getJSONArray("history").objects() else emptyList()
    if (history.isNotEmpty()) {
        val peak = history.maxOf { maxOf(it.getLong("up_bps"), it.getLong("down_bps")) }
        val upColor = Series.Steel.color
        val downColor = Series.Teal.color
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
        title = { SectionTitle(if (choice == null) "清除本订阅的选择？" else "保存当前成员？", "POLICY GROUPS", TitleInk.Policies) },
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

@Composable private fun Policies(modifier: Modifier, inspector: ProfileInspector, vpn: VpnState, command: (Command) -> Unit,
                                 section: PolicySection, select: (PolicySection) -> Unit, grid: Boolean, setGrid: (Boolean) -> Unit,
                                 modeExpanded: MutableState<Boolean>, openProfile: () -> Unit, showRequests: (Long) -> Unit) {
    val source = inspector.selectionSource
    LaunchedEffect(source, vpn.phase) { inspector.refreshSelections() }
    val saved = inspector.selections?.takeIf { it.profile === source }
    val modes: @Composable () -> Unit = {
        Panel("路由模式", "ROUTING MODE", TitleInk.Policies) {
            if (vpn.snapshot != null) {
                Reading("临时切换 / 仅本次连接")
                Segments(modeNames, routingModes.indexOf(vpn.liveMode), enabled = !inspector.busy && vpn.phase == Phase.Live) {
                    command(Command.Mode(it))
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            }
            ModePreference(inspector, vpn, quick = true)
            SelectionStatus(inspector, saved, offline = vpn.phase == Phase.Offline)
        }
    }
    BoxWithConstraints(modifier.fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
        val wide = maxWidth >= 900.dp
        Column(Modifier.widthIn(max = if (wide) 1440.dp else 720.dp).fillMaxSize().padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Segments(PolicySection.entries.map { it.title }, section.ordinal, labelPrefix = "显示") { select(PolicySection.entries[it]) }
            if (vpn.note.isNotEmpty()) Text(vpn.note, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            vpn.prompt?.let { Text(it.detail, Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
            if (inspector.selectionFeedback.isNotEmpty() && vpn.snapshot != null) Reading(inspector.selectionFeedback)
            key(section) {
                when (section) {
                    PolicySection.Groups, PolicySection.Nodes -> {
                        val nodes = section == PolicySection.Nodes
                        Row(Modifier.weight(1f).fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                            MemberInventory(Modifier.weight(1f), inspector, vpn, command, grid, setGrid, nodes, modeExpanded, modes)
                            if (wide) MemberInventory(Modifier.weight(1f), inspector, vpn, command, grid, setGrid, !nodes, modeExpanded, modes)
                        }
                    }
                    PolicySection.Rules -> RuleInventory(Tunnel.session?.profile ?: inspector.profile, vpn.snapshot, openProfile, showRequests)
                    PolicySection.Dns -> Column(Modifier.weight(1f).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        DnsPanel(inspector, vpn, NetworkReadings(vpn, inspector.runtimeSettings, Tunnel.session?.startupNetwork), includeSniff = true)
                        DailyDns(vpn.snapshot)
                    }
                }
            }
        }
    }
}

private enum class Destination(val title: String) {
    All("全部"), Proxy("代理"), Direct("直连"), Reject("拦截")
}

private fun JSONObject.destination() = when (optJSONArray("chains")?.optString(0)) {
    "DIRECT" -> Destination.Direct
    "REJECT", "REJECT-DROP" -> Destination.Reject
    "", null -> null
    else -> Destination.Proxy
}

private val requestTime = java.time.format.DateTimeFormatter.ofPattern("HH╱mm:ss", java.util.Locale.ROOT)

@Composable private fun Connections(vpn: VpnState, command: (Command) -> Unit, rule: Long?, clearRule: () -> Unit) {
    val snapshot = vpn.snapshot
    if (snapshot == null) {
        Panel("活跃连接", "ACTIVE CONNECTIONS") { EmptyState("连接 VPN 后可查看实时连接。") }
        return
    }
    var query by remember { mutableStateOf("") }
    var destination by remember { mutableStateOf(Destination.All) }
    val connections = remember(snapshot, rule) {
        val items = snapshot.getJSONArray("connections")
        buildList<JSONObject> {
            for (i in 0 until items.length()) {
                val c = items.getJSONObject(i)
                if (rule == null || c.countValue("rule_index") == rule) add(c)
            }
        }.sortedByDescending { it.optLong("started_unix_ms") }
    }
    OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), singleLine = true,
        leadingIcon = { Text("//", style = EyebrowStyle, color = TitleInk.Requests.color) }, placeholder = { Text("搜索地址、规则或出口") })
    Row(Modifier.fillMaxWidth().selectableGroup(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
        Destination.entries.forEach { option ->
            val count = if (option == Destination.All) connections.size else connections.count { it.destination() == option }
            Action("${option.title} $count", Modifier.weight(1f), selected = destination == option) { destination = option }
        }
    }
    val capture = vpn.capture
    if (capture != null && !capture.enabled) key(capture.session) { RequestPanel(capture, rule) }
    vpn.observed?.let { trace ->
        if (rule == null || connections.any { trace.startsWith("连接 #${it.field("id")}\n") }) {
            Panel("最近观测的链路", "OBSERVED TRACE", TitleInk.Trace) { Reading(trace) }
        }
    }
    var shown = 0
    connections.forEach { c ->
        if (destination != Destination.All && c.destination() != destination) return@forEach
        val chain = c.getJSONArray("chains").strings()
        if (query.isNotBlank() && !c.field("host").contains(query, true) && !c.field("destination_ip").contains(query, true) &&
            !c.field("rule").contains(query, true) && !c.field("selected_node").contains(query, true) &&
            c.optJSONObject("exit_observation")?.field("country_code")?.contains(query, true) != true &&
            chain.none { it.contains(query, true) }) return@forEach
        shown++
        key(c.getLong("id")) { ConnectionRow(c, chain, command) }
    }
    if (shown == 0 && rule != null && connections.isEmpty()) {
        EmptyState("这条规则当前没有活动连接。历史命中不代表仍有连接，匿名摘要需单独授权。")
        Action("移除规则筛选", onClick = clearRule)
    } else if (shown == 0) EmptyState(if (connections.isEmpty()) "观测到的连接将显示在这里。" else "没有匹配的连接，请换一个搜索词。")
    Reading("活跃连接 / ${snapshot.optJSONObject("counts")?.countValue("active_connections") ?: "未采样"} · 已有连接沿用建立时出口。")
}

@Composable private fun ConnectionRow(c: JSONObject, chain: List<String>, command: (Command) -> Unit) {
    val colors = MaterialTheme.colorScheme
    val data = routeSeries(chain.firstOrNull(), chain.lastOrNull()).color
    val host = (c.opt("host") as? String)?.takeIf { it.isNotBlank() } ?: c.field("destination_ip")
    val start = c.countValue("started_unix_ms")
    val time = remember(start) { start?.let { requestTime.format(localTime(it)) } }
    Column(Modifier.fillMaxWidth().clickable(role = Role.Button, onClickLabel = "查看链路") { command(Command.Trace(c.getLong("id"))) }
        .drawBehind {
            drawLine(colors.outlineVariant, Offset(0f, size.height), Offset(size.width, size.height), 1.dp.toPx())
            drawLine(data, Offset(0f, size.height), Offset(38.dp.toPx(), size.height), 2.dp.toPx())
        }.padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(buildAnnotatedString {
                append(time?.take(5) ?: "未采样")
                if (time != null) withStyle(SpanStyle(fontSize = 12.sp)) { append(time.takeLast(3)) }
            }, style = FigureStyle)
            val network = c.field("network")
            Text(when (network) { "tcp" -> "TCP"; "udp" -> "UDP"; else -> network },
                Modifier.weight(1f), fontFamily = LabelFace, fontSize = 12.sp, color = colors.onSurfaceVariant)
            Text("下行 ${c.countValue("download")?.let(::byteLabel) ?: "未采样"}", fontSize = 12.sp)
        }
        val address = (if (':' in host && !host.startsWith('[')) "[$host]" else host) + ":${c.field("destination_port")}"
        Text(address, Modifier.clearAndSetSemantics { contentDescription = "查看链路 / $address" },
            color = TitleInk.Requests.color, fontFamily = FontFamily.Monospace, fontSize = 15.sp)
        Text(c.field("rule"), fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = colors.onSurfaceVariant)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Spacer(Modifier.size(9.dp).background(data))
            Text(chain.asReversed().joinToString(" › ") { it.ifEmpty { "策略未确认" } }.ifEmpty { "未采样" }, fontSize = 13.sp)
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("选中 / ${(c.opt("selected_node") as? String) ?: "未采样"}", Modifier.weight(1f), fontSize = 13.sp)
            Text("实际 / ${chain.firstOrNull().orEmpty().ifEmpty { "未采样" }}", Modifier.weight(1f), fontSize = 13.sp)
        }
        val reason = when (c.opt("fallback_reason")) {
            "candidate_failed" -> "回退 / 候选节点连接失败"
            "selection_changed" -> "选择已变更"
            else -> null
        }
        if (reason != null) Text(reason, Modifier.signalPlate().padding(horizontal = 8.dp, vertical = 3.dp), color = CommandInk, fontSize = 12.sp)
        val exit = c.optJSONObject("exit_observation")
        if (exit == null) SeriesTag(Series.Slate, "出口未确认") else {
            SeriesTag(regionSeries(exit.opt("country_code") as? String), "实测出口 ${exit.field("country_code")} │ ${exit.field("exit_ip")} │ ASN ${exit.field("asn")}")
        }
        Text(directionalReading("${c.field("upload_bps")} B/s", "${c.field("download_bps")} B/s",
            prefix = "连接 #${c.field("id")} / ", separator = " / "), fontSize = 12.sp, color = colors.onSurfaceVariant)
    }
}

@Composable private fun Estimate(inspector: ProfileInspector) {
    Panel("离线路由模拟", "OFFLINE ROUTE SIMULATION", TitleInk.Trace) {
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
