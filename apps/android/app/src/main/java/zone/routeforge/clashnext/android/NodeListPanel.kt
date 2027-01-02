package zone.routeforge.clashnext.android

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.util.UUID
import kotlinx.coroutines.launch

internal object OpenLocalFile : ActivityResultContracts.OpenDocument() {
    override fun createIntent(context: Context, input: Array<String>): Intent =
        super.createIntent(context, input).putExtra(Intent.EXTRA_LOCAL_ONLY, true)
}

internal object CreateLocalFile : ActivityResultContracts.CreateDocument("application/octet-stream") {
    override fun createIntent(context: Context, input: String): Intent =
        super.createIntent(context, input).putExtra(Intent.EXTRA_LOCAL_ONLY, true)
}

@Composable internal fun NodeListEntry() {
    val activity = LocalContext.current as? ComponentActivity ?: return
    var open by remember { mutableStateOf(false) }
    Action("节点转换", Modifier.fillMaxWidth()) { open = true }
    if (!open) return
    val lists = remember(activity) { NodeLists(activity.contentResolver, activity.noBackupFilesDir) }
    var recipePage by remember { mutableStateOf<RecipePage?>(null) }
    val scope = rememberCoroutineScope()
    var choosing by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(OpenLocalFile) { uri ->
        if (choosing) {
            choosing = false
            scope.launch { lists.append(uri) }
        }
    }
    val creator = rememberLauncherForActivityResult(CreateLocalFile) { uri ->
        scope.launch { lists.save(uri) }
    }
    fun close() {
        lists.close()
        open = false
    }
    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE && !choosing && !lists.saving) close()
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer); lists.close() }
    }
    fun launchPicker(launch: () -> Unit) {
        try { launch(); return }
        catch (_: ActivityNotFoundException) { }
        catch (_: SecurityException) { }
        choosing = false
        lists.cancel("无法打开系统文件选择器。")
    }
    val review = lists.preview
    val page = recipePage
    fun navigate(next: RecipePage?) {
        lists.cancel()
        recipePage = next
        if (next is RecipePage.Library) scope.launch { lists.listRecipes() }
    }
    fun dismiss() {
        when {
            review != null -> lists.cancel()
            page == null || lists.busy -> close()
            page == RecipePage.Steps -> navigate(null)
            else -> navigate(RecipePage.Steps)
        }
    }
    Dialog(onDismissRequest = ::dismiss, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        // Do not restore form text or approval after leaving this dialog or recreating the Activity.
        CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
            val focus = LocalFocusManager.current
            val keyboard = LocalSoftwareKeyboardController.current
            fun finishInput() { keyboard?.hide(); focus.clearFocus(force = true) }
            key(review, page) {
                val scroll = rememberScrollState()
                LaunchedEffect(lists.message) { if (lists.message.isNotEmpty()) scroll.scrollTo(0) }
                Column(Modifier.fillMaxWidth().imePadding().verticalScroll(scroll)) {
                    val title = page?.title ?: if (review == null) "节点转换" else "转换预览"
                    Panel(title, if (page == null) "NODE CONVERSION" else "NODE RECIPE", TitleInk.Subscriptions) {
                        when {
                            lists.busy || choosing || lists.saving -> Text("正在处理本地文件…",
                                Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                            review != null -> {
                                Text(review.summary, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                                for (step in review.steps) {
                                    HorizontalDivider()
                                    Reading(step.summary)
                                }
                                HorizontalDivider()
                                Text("导出的文件含明文凭据。请只保存到可信的本地位置，不要分享或同步。",
                                    fontWeight = FontWeight.Bold)
                                Reading("仅新建文件，不覆盖原件，不应用到当前配置。取消后需重新预览。")
                                Action("取消并返回修改", Modifier.fillMaxWidth(), onClick = { lists.cancel() })
                                Action("确认导出明文", Modifier.fillMaxWidth(), primary = true) {
                                    if (lists.approve(review)) launchPicker {
                                        val suffix = when (lists.options.to) {
                                            NodeFormat.Clash, NodeFormat.Stash, NodeFormat.Egern, NodeFormat.Mihomo, NodeFormat.Shadowrocket -> "yaml"
                                            NodeFormat.Links, NodeFormat.V2ray -> "txt"
                                            NodeFormat.Surge, NodeFormat.SurgeMac, NodeFormat.Qx, NodeFormat.Loon, NodeFormat.Surfboard -> "list"
                                            else -> "json"
                                        }
                                        creator.launch("ClashNext-节点-${UUID.randomUUID().toString().take(8)}.$suffix")
                                    }
                                }
                            }
                            else -> {
                                if (lists.message.isNotEmpty()) {
                                    Text(lists.message, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                                }
                                if (page != null) {
                                    NodeRecipePanel(page, lists, scope, ::finishInput, ::navigate)
                                } else {
                                    NodeForm(lists, add = {
                                        finishInput()
                                        choosing = true
                                        launchPicker { picker.launch(arrayOf("*/*")) }
                                    }, recipe = {
                                        finishInput()
                                        navigate(RecipePage.Steps)
                                    }, prepare = {
                                        finishInput()
                                        scope.launch { lists.prepare() }
                                    })
                                    Action("关闭转换", Modifier.fillMaxWidth(), onClick = ::close)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable internal fun NodeChoices(count: Int, modifier: Modifier = Modifier,
                                     choice: @Composable (Int, Modifier) -> Unit) {
    BoxWithConstraints(modifier.fillMaxWidth()) {
        val paired = maxWidth >= 320.dp * LocalDensity.current.fontScale
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (paired) {
                // Give the long URI source its own row, then keep each pair at equal width.
                if (count % 2 != 0) choice(0, Modifier.fillMaxWidth())
                for (index in count % 2 until count step 2) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        choice(index, Modifier.weight(1f))
                        choice(index + 1, Modifier.weight(1f))
                    }
                }
            } else repeat(count) { choice(it, Modifier.fillMaxWidth()) }
        }
    }
}

@Composable private fun NodeForm(lists: NodeLists, add: () -> Unit, recipe: () -> Unit, prepare: () -> Unit) {
    val options = lists.options
    Reading("仅在本机合并和转换节点，不联网、不启动连接。关闭后清除本次输入。")
    Text("来源格式", Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
    NodeChoices(NodeFormat.sources.size, Modifier.selectableGroup()) { index, modifier ->
        val format = NodeFormat.sources[index]
        Action(format.label, modifier, selected = options.from == format) {
            lists.configure(lists.options.copy(from = format))
        }
    }
    Reading("混合格式请选择逐文件自动识别。UTF-8 文件合计不超过 8 MiB，URI 列表每份不超过 4 MiB。")
    repeat(lists.count) { index ->
        val number = index + 1
        HorizontalDivider()
        Reading("列表 $number / ${lists.sizeAt(index)} 字节")
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (index > 0) Pill("上移", Modifier.weight(1f), description = "上移列表 $number") { lists.moveUp(index) }
            Pill("移除", Modifier.weight(1f), description = "移除列表 $number") { lists.remove(index) }
        }
    }
    Action("添加列表文件", Modifier.fillMaxWidth(), onClick = add)
    if (lists.count > 0) Action("清空列表", Modifier.fillMaxWidth(), onClick = lists::clearInputs)
    HorizontalDivider()
    Text("目标格式", Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
    val targets = NodeFormat.primary
    Segments(listOf("Clash", "sing-box", "URI 列表", "Surge"), targets.indexOf(options.to)) {
        lists.configure(lists.options.copy(to = targets[it]))
    }
    var expanded by remember { mutableStateOf(false) }
    Action(if (options.to in targets) "更多目标格式" else "目标 / ${options.to.label}", Modifier.fillMaxWidth()) {
        expanded = !expanded
    }
    if (expanded) Column(Modifier.selectableGroup()) {
        for (format in NodeFormat.additional) {
            Action(format.label, Modifier.fillMaxWidth(), selected = options.to == format) {
                lists.configure(lists.options.copy(to = format))
                expanded = false
            }
        }
    }
    Text("按节点名称筛选（可选）", Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
    OutlinedTextField(options.filter, { lists.configure(lists.options.copy(filter = it)) }, Modifier.fillMaxWidth(),
        singleLine = true, label = { Text("包含正则表达式") }, keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
    OutlinedTextField(options.exclude, { lists.configure(lists.options.copy(exclude = it)) }, Modifier.fillMaxWidth(),
        singleLine = true, label = { Text("排除正则表达式") }, keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
    if (!lists.recipeEnabled) {
        NodeOption("按名称排序", options.sort) { lists.configure(lists.options.copy(sort = it)) }
    }
    NodeOption("去除完全相同的节点", options.deduplicate) { lists.configure(lists.options.copy(deduplicate = it)) }
    Action("处理链", Modifier.fillMaxWidth(), onClick = recipe)
    if (lists.recipeEnabled) Reading("已启用 ${lists.steps.size} 步 / 仅按处理链排序。")
    else if (lists.steps.isNotEmpty()) Reading("处理链已停用 / 保留 ${lists.steps.size} 步。")
    Action("预览转换", Modifier.fillMaxWidth(), enabled = lists.count > 0, primary = true, onClick = prepare)
}

@Composable private fun NodeOption(label: String, checked: Boolean, change: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).toggleable(checked, role = Role.Checkbox, onValueChange = change),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Checkbox(checked, onCheckedChange = null)
        Text(label)
    }
}
