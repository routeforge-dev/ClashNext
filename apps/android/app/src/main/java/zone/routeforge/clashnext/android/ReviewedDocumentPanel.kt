package zone.routeforge.clashnext.android

import android.content.ActivityNotFoundException
import android.net.Uri
import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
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
import androidx.lifecycle.withResumed
import java.util.UUID
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable internal fun ReviewedDocumentEntries() {
    val activity = LocalContext.current as? ComponentActivity ?: return
    var open by remember { mutableStateOf<DocumentTool?>(null) }
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        if (maxWidth >= 320.dp * LocalDensity.current.fontScale) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (tool in DocumentTool.entries) Action(tool.title, Modifier.weight(1f)) { open = tool }
            }
        } else Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            for (tool in DocumentTool.entries) Action(tool.title, Modifier.fillMaxWidth()) { open = tool }
        }
    }
    val tool = open ?: return
    val documents = remember(activity, tool) { ReviewedDocuments(tool, activity.contentResolver) }
    fun close() { documents.close(); open = null }
    DisposableEffect(documents) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_PAUSE -> if (documents.picker == null) close()
                Lifecycle.Event.ON_RESUME -> documents.review?.let(documents::expire)
                else -> Unit
            }
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer); documents.close() }
    }
    val review = documents.review
    if (review != null) LaunchedEffect(review) {
        delay((review.expires - SystemClock.elapsedRealtime()).coerceAtLeast(0L))
        documents.expire(review)
    }
    val scope = rememberCoroutineScope()
    // Each launch gets a distinct, non-restored ActivityResult registration. Never bind a delayed
    // result to whatever review happens to be on screen after a cancellation or recreation.
    CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
        documents.picker?.let { pick ->
            key(pick) {
                fun result(uri: Uri?) {
                    scope.launch {
                        val current = activity.lifecycle.withResumed { documents.picker === pick }
                        if (current) documents.complete(pick, uri)
                    }
                }
                val source = rememberLauncherForActivityResult(OpenLocalFile, ::result)
                val output = rememberLauncherForActivityResult(CreateLocalFile, ::result)
                LaunchedEffect(pick) {
                    fun failed() { documents.cancel("无法打开系统文件选择器。") }
                    try {
                        val approved = pick.review
                        if (approved == null) source.launch(arrayOf("*/*"))
                        else output.launch("ClashNext-${UUID.randomUUID()}.${approved.counts.suffix}")
                    } catch (_: ActivityNotFoundException) { failed() }
                    catch (_: SecurityException) { failed() }
                }
            }
        }
    }
    fun back() {
        if (documents.review != null && !documents.busy) documents.cancel() else close()
    }
    Dialog(onDismissRequest = ::back, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
            val waiting = documents.busy || documents.picker != null
            key(review, waiting) {
                val scroll = rememberScrollState()
                val status = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
                Column(Modifier.fillMaxWidth().verticalScroll(scroll)) {
                    Panel(if (review == null) tool.title else "导出预览", tool.caption, TitleInk.Subscriptions) {
                        when {
                            waiting -> Text("正在处理本地文件…", status)
                            review != null -> {
                                Text(review.counts.type, Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
                                Text(review.counts.summary, status)
                                HorizontalDivider()
                                Text("文件可能含明文凭据。请只在本机私密目录新建，不要分享或同步。", fontWeight = FontWeight.Bold)
                                Reading("不覆盖原件，不应用到当前配置。两分钟内有效，取消后需重新预览。")
                                Action("取消并返回修改", Modifier.fillMaxWidth(), onClick = ::back)
                                Action("确认并新建文件", Modifier.fillMaxWidth(), primary = true) { documents.approve(review) }
                            }
                            else -> {
                                if (documents.message.isNotEmpty()) Text(documents.message, status)
                                if (tool == DocumentTool.Artifact) TemplateForm() else ProfileForm(documents)
                                val choose = if (tool == DocumentTool.Artifact) "选择并预览模板" else "选择并预览配置"
                                Action(choose, Modifier.fillMaxWidth(), primary = true, onClick = documents::choose)
                                Action("返回配置管理", Modifier.fillMaxWidth(), onClick = ::close)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun TemplateForm() {
    Reading("选择一份本地 UTF-8 JSON 模板（version 为 1，最多 16 MiB）。按 artifact.kind 生成文件，不联网、不启用订阅。")
    HorizontalDivider()
    Text("规则集 / rule-set", fontWeight = FontWeight.Bold)
    Reading("填写 rules、行为 behavior 和格式 format（text 或 json）。规则不附加策略。")
    Text("模块 / module", fontWeight = FontWeight.Bold)
    Reading("填写 name 和 rules，可添加 hosts。不接受脚本或拦截设置。")
    Text("订阅配置 / subscription", fontWeight = FontWeight.Bold)
    Reading("填写策略组名 selector、节点请求 nodes（to 为 clash）和有序 rules，生成 Clash 配置。")
}

@Composable private fun ProfileForm(documents: ReviewedDocuments) {
    Reading("选择一份完整的本地 UTF-8 配置（最多 8 MiB）。同时核对节点、策略组、规则和其他设置，不联网。无法无损转换时不导出。")
    Text("来源格式", Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
    Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        for (format in ProfileSyntax.entries) {
            Action("读取 ${format.label}", Modifier.fillMaxWidth(), selected = documents.from == format) {
                documents.configure(format, documents.to)
            }
        }
    }
    Text("目标格式", Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
    Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        for (format in ProfileSyntax.entries) {
            if (format == ProfileSyntax.Surge) continue
            Action("输出 ${format.label}", Modifier.fillMaxWidth(), selected = documents.to == format) {
                documents.configure(documents.from, format)
            }
        }
    }
}
