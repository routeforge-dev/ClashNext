package zone.routeforge.clashnext.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

// These pages replace the form inside its secure, non-restorable dialog, never in another window.
internal sealed class RecipePage(val title: String) {
    data object Steps : RecipePage("处理链")
    data object Choose : RecipePage("选择操作")
    class Edit(val index: Int, val step: NodeStep) : RecipePage("第 ${index + 1} 步 / ${step.op.title}")
    class Library : RecipePage("本机处理链") {
        var name by mutableStateOf("")
    }
}

@Composable internal fun NodeRecipePanel(page: RecipePage, lists: NodeLists, scope: CoroutineScope,
                                         finishInput: () -> Unit, navigate: (RecipePage?) -> Unit) {
    when (page) {
        RecipePage.Steps -> {
            Reading("合并、筛选和去重后，按下列顺序处理。仅在本机运行内置操作，不读取订阅脚本。")
            val size = lists.steps.size
            Text("步骤 $size / $MAX_NODE_STEPS", Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
            Action("添加步骤", Modifier.fillMaxWidth(), enabled = size < MAX_NODE_STEPS, primary = true) {
                navigate(RecipePage.Choose)
            }
            Action("本机保存与载入", Modifier.fillMaxWidth()) { navigate(RecipePage.Library()) }
            if (size > 0) {
                Action(if (lists.recipeEnabled) "停用处理链" else "启用处理链", Modifier.fillMaxWidth()) {
                    lists.enableRecipe(!lists.recipeEnabled)
                }
                lists.steps.forEachIndexed { index, step ->
                    val number = index + 1
                    HorizontalDivider()
                    Action("第 $number 步 / ${step.op.title} / 编辑", Modifier.fillMaxWidth()) {
                        navigate(RecipePage.Edit(index, step))
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Pill("上移", Modifier.weight(1f), enabled = index > 0, small = true,
                            description = "上移第 $number 步") { lists.moveStep(index, index - 1) }
                        Pill("下移", Modifier.weight(1f), enabled = number < size, small = true,
                            description = "下移第 $number 步") { lists.moveStep(index, index + 1) }
                        Pill("删除", Modifier.weight(1f), small = true, destructive = true,
                            description = "删除第 $number 步") { lists.removeStep(index) }
                    }
                }
                HorizontalDivider()
                Reading("清空只移除本次步骤，不删除已保存的处理链。")
                Action("清空处理链", Modifier.fillMaxWidth(), onClick = lists::clearRecipe)
            }
            Action("返回节点转换", Modifier.fillMaxWidth()) { navigate(null) }
        }
        RecipePage.Choose -> {
            NodeChoices(NodeOperation.entries.size) { index, modifier ->
                val op = NodeOperation.entries[index]
                Action(op.title, modifier) { navigate(RecipePage.Edit(lists.steps.size, NodeStep(op))) }
            }
            Action("取消添加", Modifier.fillMaxWidth()) { navigate(RecipePage.Steps) }
        }
        is RecipePage.Edit -> {
            var draft by remember(page) { mutableStateOf(page.step) }
            StepFields(draft) {
                if (lists.message.isNotEmpty()) lists.cancel()
                draft = it
            }
            Action("完成步骤", Modifier.fillMaxWidth(), primary = true) {
                finishInput()
                if (lists.putStep(page.index, draft)) navigate(RecipePage.Steps)
            }
            Action("放弃修改", Modifier.fillMaxWidth()) { navigate(RecipePage.Steps) }
        }
        is RecipePage.Library -> {
            Reading("仅保存操作和条件，不保存节点、来源或审批。处理链最多 64 KiB，请勿填写凭据。")
            if (lists.steps.isNotEmpty()) {
                RecipeField("名称（最多 40 字）", page.name) { page.name = it }
                Action("新建本机处理链", Modifier.fillMaxWidth(), enabled = page.name.isNotBlank(), primary = true) {
                    finishInput()
                    scope.launch { lists.saveRecipe(page.name.trim()) }
                }
            }
            HorizontalDivider()
            if (lists.savedNames.isEmpty()) Reading("本机暂无已保存的处理链。") else {
                Reading("载入会替换本次步骤并启用，返回节点转换后请重新预览。")
                for (name in lists.savedNames) {
                    Action("载入 / $name", Modifier.fillMaxWidth()) {
                        finishInput()
                        scope.launch { if (lists.loadRecipe(name)) navigate(RecipePage.Steps) }
                    }
                }
            }
            Action("返回处理链", Modifier.fillMaxWidth()) { navigate(RecipePage.Steps) }
        }
    }
}

@Composable private fun RecipeField(label: String, value: String, numeric: Boolean = false, multi: Boolean = false,
                                     change: (String) -> Unit) {
    OutlinedTextField(value, change, Modifier.fillMaxWidth(), singleLine = !multi, minLines = if (multi) 3 else 1,
        label = { Text(label) }, keyboardOptions = KeyboardOptions(autoCorrectEnabled = false,
            keyboardType = if (numeric) KeyboardType.Number else KeyboardType.Text))
}

@Composable private fun BooleanChoice(label: String, value: Boolean?, setting: Boolean = false, change: (Boolean?) -> Unit) {
    Text(label, fontWeight = FontWeight.Bold)
    val labels = if (setting) listOf("不修改", "开启", "关闭") else listOf("不限", "是", "否")
    Segments(labels, when (value) { null -> 0; true -> 1; false -> 2 }, labelPrefix = "$label / ") {
        change(when (it) { 0 -> null; 1 -> true; else -> false })
    }
}

@Composable private fun StepFields(step: NodeStep, change: (NodeStep) -> Unit) {
    if (step.op.conditional) {
        Reading("至少设置一个条件。节点须满足所有已填条件，协议和地区各匹配所选一项即可。预览时校验正则。")
        RecipeField("名称正则表达式", step.pattern) { change(step.copy(pattern = it)) }
        RecipeField("地区代码（逗号分隔）", step.regions) { change(step.copy(regions = it)) }
        Reading("只匹配名称中唯一的地区提示，不代表实测出口。可选代码不区分大小写：${nodeRegions.joinToString()}。")
        BooleanChoice("端点格式有效", step.endpointValid) { change(step.copy(endpointValid = it)) }
        Reading("只检查地址和端口的格式，不联网测试能否连接。")
        RecipeField("协议标记，如 SS, SOCKS5", step.protocols) { change(step.copy(protocols = it)) }
        RecipeField("最小端口（含）", step.minPort, numeric = true) { change(step.copy(minPort = it)) }
        RecipeField("最大端口（含）", step.maxPort, numeric = true) { change(step.copy(maxPort = it)) }
        RecipeField("来源列表编号（从 1 开始）", step.source, numeric = true) { change(step.copy(source = it)) }
        BooleanChoice("IPv6 地址", step.ipv6) { change(step.copy(ipv6 = it)) }
        BooleanChoice("已启用 TLS", step.tls) { change(step.copy(tls = it)) }
        BooleanChoice("已启用 UDP", step.udp) { change(step.copy(udp = it)) }
    }
    when (step.op) {
        NodeOperation.Keep, NodeOperation.Remove -> Unit
        NodeOperation.Set -> {
            HorizontalDivider()
            Reading("对匹配节点至少修改一项。")
            BooleanChoice("设置 UDP", step.setUdp, setting = true) { change(step.copy(setUdp = it)) }
            BooleanChoice("设置 TFO", step.setTfo, setting = true) { change(step.copy(setTfo = it)) }
        }
        NodeOperation.Flag -> {
            Reading("仅当名称指向一个地区时处理。添加时不重复，移除时只去掉开头的旗帜。地区不代表实测出口。")
            Segments(listOf("添加旗帜", "移除旗帜"), if (step.remove) 1 else 0) { change(step.copy(remove = it == 1)) }
        }
        NodeOperation.Deduplicate -> {
            Reading("只合并名称不同、其余配置完全相同的节点。凭据、TLS 或依赖不同的节点都会保留。")
            Segments(listOf("保留首个", "保留末个"), if (step.keepLast) 1 else 0) { change(step.copy(keepLast = it == 1)) }
        }
        NodeOperation.Sort -> {
            Text("排序字段", fontWeight = FontWeight.Bold)
            Segments(NodeSortKey.entries.map { it.title }, step.by.ordinal) { change(step.copy(by = NodeSortKey.entries[it])) }
            Segments(listOf("升序", "降序"), if (step.descending) 1 else 0) { change(step.copy(descending = it == 1)) }
        }
        NodeOperation.Priority -> {
            Reading("按首个匹配的行号排序，未匹配的节点排在末尾。预览时校验正则。")
            RecipeField("名称正则，每行一个，最多 16 行", step.priority, multi = true) { change(step.copy(priority = it)) }
        }
        NodeOperation.Rename -> {
            Reading("替换所有匹配片段。替换文字按原样使用，留空即删除匹配片段。预览时校验正则。")
            RecipeField("名称正则表达式", step.pattern) { change(step.copy(pattern = it)) }
            RecipeField("替换文字", step.text) { change(step.copy(text = it)) }
        }
        NodeOperation.Prefix, NodeOperation.Suffix -> RecipeField("添加文字", step.text) { change(step.copy(text = it)) }
    }
}
