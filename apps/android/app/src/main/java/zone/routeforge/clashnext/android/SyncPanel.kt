package zone.routeforge.clashnext.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import org.json.JSONObject

@Composable internal fun SyncEntry(inspector: ProfileInspector) {
    Action(if (inspector.profile == null) "从加密备份恢复" else "加密同步", enabled = inspector.canOpenSync) {
        inspector.openSync()
    }
    if (inspector.canRecoverSync) Action("撤销上次拉取", enabled = inspector.canOpenSync) {
        inspector.openSync(undo = true)
    }
    val session = inspector.syncSession ?: return
    fun close() = inspector.cancelSync(session)
    DisposableEffect(session) { onDispose { close() } }
    Dialog(onDismissRequest = ::close, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        // Also exclude text-field internals from Activity/Compose state restoration.
        CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
            val keyboard = LocalSoftwareKeyboardController.current
            val focus = LocalFocusManager.current
            fun closeForm() {
                keyboard?.hide()
                focus.clearFocus(force = true)
                close()
            }
            val review = session.review
            val undo = session.recovery != null
            // Form and review share one foreground-only authorization, never a saved state.
            val form = remember(session) { SyncFields(session) }
            DisposableEffect(form) { onDispose { form.clear() } }
            val title = when {
                undo -> "撤销上次拉取"
                review?.readOnly == true -> "远端版本对照"
                review != null -> "审阅拉取版本"
                else -> "加密同步"
            }
            key(session, review) {
                val scroll = rememberScrollState()
                LaunchedEffect(session.message) { if (session.message.isNotEmpty()) scroll.scrollTo(0) }
                Column(Modifier.fillMaxWidth().imePadding().verticalScroll(scroll)) {
                    Panel(title, "PROFILE SYNC", TitleInk.Subscriptions) {
                        if (session.message.isNotEmpty() && (review == null || inspector.busy)) {
                            Text(session.message, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                        }
                        if (review != null) {
                            Reading("来源 / ${review.source}")
                            Reading("内容指纹 / ${review.originalRevision?.take(16) ?: "本机为空"} → ${review.revision.take(16)}")
                            val counts = review.candidate.counts
                            Reading("候选 / ${review.candidate.bytes.size} 字节 / 节点 ${counts.field("nodes")} / 策略组 ${counts.field("groups")} / 规则 ${counts.field("rules")}")
                            review.diff?.let { Diff(it) }
                            if (!undo) RemoteYaml(review.candidate.bytes)
                            if (review.readOnly) {
                                Text("仅供对照。请保留本地修改，核对远端差异后再手动编辑，不能强制覆盖。")
                            } else {
                                Text("下次连接 / ${takeoverTitle(session.local)} / ${modeTitle(review.mode)}")
                                if (review.mode == "direct") Text("此模式会直连，请确认符合预期。")
                                Reading(when {
                                    undo -> "仅恢复本次会话的离线配置，不修改远端、同步基线或托管文件。下次同步会识别为本地修改。"
                                    session.original == null -> "仅采用为本次会话的离线配置并保存同步基线。需要长期保留时，请另存托管副本。"
                                    else -> "仅替换本次会话的离线配置并保存同步基线。切换配置或退出前，可在配置页撤销。"
                                })
                                if (!undo) Reading("确认时会重新读取远端。版本或内容已变化时，请重新拉取并审阅。")
                                Action(if (undo) "确认离线撤销" else "确认采用远端版本", Modifier.fillMaxWidth(),
                                    enabled = !inspector.busy, primary = true) {
                                    inspector.confirmSync(session, review, if (undo) null else form.request())
                                }
                            }
                        } else if (!undo) {
                            SyncForm(inspector, session, form)
                        }
                        Action(if (review == null) "关闭同步" else "保留当前配置", Modifier.fillMaxWidth(), onClick = ::closeForm)
                    }
                }
            }
        }
    }
}

// The semantic diff cannot show changes to every rule, comment or extension. Let the user
// inspect the authenticated bytes without putting a large YAML into a text field or clipboard.
@Composable private fun RemoteYaml(bytes: ByteArray) {
    var page by remember(bytes) { mutableIntStateOf(-1) }
    if (page < 0) {
        Action("查看远端原文", Modifier.fillMaxWidth()) { page = 0 }
        return
    }
    val pageSize = 2048
    val last = (bytes.size - 1) / pageSize
    val text = remember(bytes, page) {
        fun boundary(index: Int): Int {
            var at = minOf(index * pageSize, bytes.size)
            while (at < bytes.size && bytes[at].toInt() and 0xc0 == 0x80) at++
            return at
        }
        bytes.decodeToString(boundary(page), boundary(page + 1), throwOnInvalidSequence = true)
    }
    Reading("远端原文 / ${page + 1} / ${last + 1}")
    Text(text, Modifier.fillMaxWidth().heightIn(max = 280.dp).verticalScroll(key(page) { rememberScrollState() }),
        fontFamily = FontFamily.Monospace)
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Action("上一页", Modifier.weight(1f), page > 0) { page-- }
        Action("下一页", Modifier.weight(1f), page < last) { page++ }
        Action("收起", Modifier.weight(1f)) { page = -1 }
    }
}

internal class SyncFields(private val session: SyncSession) {
    var s3 by mutableStateOf(false)
        private set
    var pathStyle by mutableStateOf(false)
        private set
    private val values = mutableStateMapOf<String, String>()

    operator fun get(name: String) = values[name].orEmpty()
    val ready: Boolean get() = this["endpoint"].isNotBlank() && this["username"].isNotBlank() &&
        this["secret"].isNotBlank() && this["password"].isNotBlank() &&
        (!s3 || (this["region"].isNotBlank() && this["bucket"].isNotBlank() && this["key"].isNotBlank()))

    private fun edited() {
        session.conflict = null
        session.retry = null
        session.message = ""
    }

    private fun clearAuth() {
        values.remove("username")
        values.remove("secret")
        values.remove("password")
    }

    fun clear() = values.clear()

    fun provider(useS3: Boolean) {
        if (s3 == useS3) return
        edited()
        clear()
        pathStyle = false
        s3 = useS3
    }

    fun addressing(on: Boolean) {
        if (pathStyle == on) return
        edited()
        clearAuth()
        pathStyle = on
    }

    fun edit(name: String, value: String) {
        if (value.length > 4096 || this[name] == value) return
        edited()
        if (name != "secret" && name != "password") clearAuth()
        values[name] = value
    }

    fun request() = JSONObject(values).put("provider", if (s3) "s3" else "webdav")
        .put("path_style", s3 && pathStyle)
}

@Composable private fun SyncForm(inspector: ProfileInspector, session: SyncSession, form: SyncFields) {
    val s3 = form.s3
    val keyboard = LocalSoftwareKeyboardController.current
    val idle = !inspector.busy
    val ready = idle && form.ready
    @Composable fun field(name: String, label: String, sensitive: Boolean = false) {
        OutlinedTextField(form[name], { form.edit(name, it) }, Modifier.fillMaxWidth(), enabled = idle,
            label = { Text(label) }, singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = if (sensitive) KeyboardType.Password else KeyboardType.Uri),
            visualTransformation = if (sensitive) PasswordVisualTransformation() else VisualTransformation.None)
    }
    fun submit(op: SyncOperation) {
        keyboard?.hide()
        inspector.syncProfile(session, op, form.request())
    }
    Reading(if (session.original == null) "本机未选择配置。拉取后请先核对来源和内容，再决定是否采用。"
        else "只同步所选 Clash YAML，包含注释。请勿在文件或地址中放入凭据。不会上传本机设置或授权。")
    Reading("先核对目标，再填写凭据。更换目标或账号需重新输入口令。关闭或离开应用后清除凭据。")
    Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        for (provider in listOf(false, true)) {
            Action(if (provider) "S3" else "WebDAV", Modifier.weight(1f), enabled = idle, selected = provider == s3) {
                form.provider(provider)
            }
        }
    }
    key(s3) {
        field("endpoint", if (s3) "HTTPS 服务地址" else "HTTPS 文件地址")
        if (s3) {
            field("region", "区域")
            field("bucket", "存储桶")
            field("key", "对象键")
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                .toggleable(form.pathStyle, enabled = idle, role = Role.Checkbox, onValueChange = form::addressing),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Checkbox(form.pathStyle, onCheckedChange = null, enabled = idle)
                Text("路径式寻址")
            }
        }
        field("username", if (s3) "Access Key ID" else "用户名", sensitive = true)
        field("secret", if (s3) "Secret Access Key" else "服务密码", sensitive = true)
        field("password", "同步加密口令", sensitive = true)
    }
    val retry = session.retry
    if (session.conflict != null) {
        Action(if (retry == SyncOperation.Compare) "重试对照远端" else "对照远端（只读）", Modifier.fillMaxWidth(),
            enabled = ready, primary = true) { submit(SyncOperation.Compare) }
    }
    if (session.original != null) Action(if (retry == SyncOperation.Status) "重试检查状态" else "检查状态",
        Modifier.fillMaxWidth(), enabled = ready) { submit(SyncOperation.Status) }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action(if (retry == SyncOperation.Pull) "重试拉取" else "拉取", Modifier.weight(1f), enabled = ready) {
            submit(SyncOperation.Pull)
        }
        if (session.original != null) Action(if (retry == SyncOperation.Push) "重试推送" else "推送",
            Modifier.weight(1f), enabled = ready && session.conflict == null) { submit(SyncOperation.Push) }
    }
}
