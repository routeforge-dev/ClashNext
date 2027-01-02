package zone.routeforge.clashnext.android

import android.content.ActivityNotFoundException
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.LocalWindowInfo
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
import java.util.UUID
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.dropWhile
import kotlinx.coroutines.flow.first
import org.json.JSONObject
import okio.utf8Size

@Composable internal fun SyncEntry(inspector: ProfileInspector) {
    // The picker outlives its originating dialog. Keep neither passwords nor
    // pending writes in saved-instance state; a recreated Activity cannot replay one.
    var opening by remember { mutableStateOf<BackupTicket?>(null) }
    var exporting by remember { mutableStateOf<BackupExport?>(null) }
    var openingPreferences by remember { mutableStateOf(false) }
    var exportingPreferences by remember { mutableStateOf<PreferenceExport?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val ticket = opening
        opening = null
        val preferences = openingPreferences
        openingPreferences = false
        if (uri != null && ticket != null) {
            if (preferences) inspector.openPreferences(ticket, uri)
            else inspector.openBackup(ticket, BackupTarget.Restore(uri))
        }
    }
    val creator = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val pending = exporting
        exporting = null
        if (pending != null) {
            if (uri == null) inspector.feedback = "已取消保存，当前配置未改变。"
            else inspector.saveBackup(pending, uri)
        }
    }
    val preferenceCreator = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val pending = exportingPreferences
        exportingPreferences = null
        if (pending != null) {
            if (uri == null) inspector.feedback = "已取消保存偏好文件。"
            else inspector.savePreferences(pending, uri)
        }
    }
    fun pick(preferences: Boolean) {
        opening = (if (preferences) inspector.preferenceTicket() else inspector.backupTicket()) ?: return
        openingPreferences = preferences
        try { picker.launch(arrayOf("*/*")) }
        catch (_: ActivityNotFoundException) {
            opening = null
            openingPreferences = false
            inspector.feedback = "无法打开系统文件选择器。"
        }
    }
    val available = inspector.canOpenPreferences && opening == null && exporting == null && exportingPreferences == null
    if (inspector.supportsProfileSync) {
        Action(if (inspector.profile == null) "从 WebDAV / S3 恢复" else "加密同步", enabled = available) {
            inspector.openSync()
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (inspector.profile != null) Action("新建加密备份", Modifier.weight(1f), enabled = available) {
                inspector.backupTicket()?.let { inspector.openBackup(it, BackupTarget.Export) }
            }
            Action("从加密文件恢复", Modifier.weight(1f), enabled = available) { pick(false) }
        }
        if (inspector.canRecoverSync) Action("撤销上次替换", enabled = available) {
            inspector.openSync(undo = true)
        }
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Action("导出偏好文件", Modifier.weight(1f), enabled = available) {
            inspector.preferenceTicket()?.let { inspector.openPreferences(it) }
        }
        Action("导入偏好文件", Modifier.weight(1f), enabled = available) { pick(true) }
    }
    if (inspector.canUndoPreferences) Action("撤销偏好导入", enabled = available) {
        inspector.preferenceTicket()?.let { inspector.openPreferences(it, undo = true) }
    }
    Reading("WebDAV / S3 偏好同步使用独立对象，不含配置原文。")
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        for (op in listOf(SyncOperation.Pull, SyncOperation.Push)) {
            Action("${op.title}远端偏好", Modifier.weight(1f), enabled = available) {
                inspector.preferenceTicket()?.let { inspector.openPreferences(it, remote = op) }
            }
        }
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
            if (session.document is PreferenceDocument) {
                PreferenceForm(inspector, session, session.document, ::closeForm) { pending ->
                    exportingPreferences = pending
                    try { preferenceCreator.launch("ClashNext-偏好-${UUID.randomUUID().toString().take(8)}.cns") }
                    catch (_: ActivityNotFoundException) {
                        exportingPreferences = null
                        inspector.feedback = "无法打开系统保存窗口。"
                    }
                }
                return@CompositionLocalProvider
            }
            val review = session.review
            val undo = session.recovery != null
            // Form and review share one foreground-only authorization, never a saved state.
            val form = remember(session) { SyncFields(session) }
            DisposableEffect(form) { onDispose { form.clear() } }
            val document = session.document
            val title = when {
                undo -> "撤销上次替换"
                document == BackupTarget.Export -> "新建加密备份"
                document != null -> if (review == null) "打开加密文件" else "审阅备份版本"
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
                            review.diff?.let { diff ->
                                Diff(diff, when {
                                    undo -> "上次替换前的配置"
                                    document != null -> "加密备份"
                                    else -> "远端版本"
                                })
                            } ?: Reading("没有当前配置，无法对照原文。")
                            if (!undo) ReviewYaml(review.candidate.bytes, if (document != null) "备份原文" else "远端原文")
                            if (review.readOnly) {
                                Text("仅供对照。请保留本地修改，核对远端差异后再手动编辑，不能强制覆盖。")
                            } else {
                                Text("下次连接 / ${takeoverTitle(session.local)} / ${modeTitle(review.mode)}")
                                if (review.mode == "direct") Text("此模式会直连，请确认符合预期。")
                                Reading(when {
                                    undo -> "仅恢复本次会话的离线配置，不修改远端、同步基线或托管文件。下次同步会识别为本地修改。"
                                    document != null -> "确认时将重新读取同一文件，内容变化则不会采用。仅恢复到本次会话，不修改原文件或同步基线。"
                                    session.original == null -> "仅采用为本次会话的离线配置并保存同步基线。需要长期保留时，请另存托管副本。"
                                    else -> "仅替换本次会话的离线配置并保存同步基线。切换配置或退出前，可在配置页撤销。"
                                })
                                if (!undo && document == null) Reading("确认时会重新读取远端。版本或内容已变化时，请重新拉取并审阅。")
                                val confirm = when {
                                    undo -> "确认离线撤销"
                                    document != null -> "核对文件并恢复"
                                    else -> "确认采用远端版本"
                                }
                                Action(confirm, Modifier.fillMaxWidth(), enabled = !inspector.busy, primary = true) {
                                    inspector.confirmSync(session, review, if (undo || document != null) null else form.request())
                                }
                            }
                        } else if (document != null) {
                            BackupPassword(document == BackupTarget.Export, inspector.busy) { password ->
                                keyboard?.hide()
                                focus.clearFocus(force = true)
                                if (document == BackupTarget.Export) {
                                    inspector.prepareBackup(session, password) { pending ->
                                        exporting = pending
                                        try { creator.launch("ClashNext-${UUID.randomUUID().toString().take(8)}.cns") }
                                        catch (_: ActivityNotFoundException) {
                                            exporting = null
                                            inspector.feedback = "无法打开系统保存窗口。"
                                        }
                                    }
                                } else inspector.readBackup(session, password)
                            }
                        } else if (!undo) {
                            SyncForm(inspector, session, form)
                        }
                        val closeLabel = if (review != null) "保留当前配置" else if (document != null) "取消文件操作" else "关闭同步"
                        Action(closeLabel, Modifier.fillMaxWidth(), onClick = ::closeForm)
                    }
                }
            }
        }
    }
}

@Composable private fun PreferenceForm(inspector: ProfileInspector, session: SyncSession, document: PreferenceDocument,
                                      close: () -> Unit, choose: (PreferenceExport) -> Unit) {
    val window = LocalWindowInfo.current
    val keyboard = LocalSoftwareKeyboardController.current
    val focus = LocalFocusManager.current
    // Observe the secure dialog, not the activity window hidden by this dialog.
    LaunchedEffect(session) {
        snapshotFlow { window.isWindowFocused }.dropWhile { !it }.first { !it }
        close()
    }
    LaunchedEffect(document) {
        delay(document.expires - SystemClock.elapsedRealtime())
        if (inspector.syncSession === session) {
            close()
            if (!document.pushing) inspector.feedback = "偏好操作已过期，请重新打开并审阅。"
        }
    }
    val review = document.review
    val preview = document.preview
    val form = session.preferenceFields
    var pendingRead by remember(session) { mutableStateOf<Long?>(null) }
    if (form != null) pendingRead?.let { version ->
        // Keep the protected window attached while its IME surface is being removed.
        // An immediate local refusal can otherwise close both windows in the same frame.
        val ime = WindowInsets.ime
        val density = LocalDensity.current
        LaunchedEffect(version) {
            snapshotFlow { ime.getBottom(density) }.first { it == 0 }
            pendingRead = null
            if (window.isWindowFocused && inspector.syncSession === session && form.version == version && form.ready) {
                inspector.syncPreferences(session)
            }
        }
    }
    val undo = document.recovery != null
    val title = when {
        preview != null -> if (document.export) "审阅推送偏好" else "审阅拉取偏好"
        document.remote != null -> "${document.remote.title}远端偏好"
        undo -> "撤销偏好导入"
        review != null -> "审阅所选偏好"
        document.export -> "导出偏好文件"
        else -> "导入偏好文件"
    }
    key(session, review, preview) {
        val scroll = rememberScrollState()
        LaunchedEffect(session.message) { if (session.message.isNotEmpty()) scroll.scrollTo(0) }
        Column(Modifier.fillMaxWidth().imePadding().verticalScroll(scroll)) {
            Panel(title, "", TitleInk.Subscriptions) {
                if (session.message.isNotEmpty()) Text(session.message, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                val before = document.before
                if (preview != null) {
                    Text(preview.target)
                    val old = RuntimeSettings().mergePortable(preview.before)
                    val next = RuntimeSettings().mergePortable(preview.selected)
                    for (field in preview.transfer.selection) {
                        val prior = if (document.export && field !in preview.before) "尚未写入" else field.describe(old)
                        Text(field.title)
                        Reading("$prior → ${field.describe(next)}")
                    }
                    if (preview.changed) {
                        if (next.routingMode == "direct") Reading("此模式会直连，请确认符合预期。")
                        Reading(if (document.export) "仅更新远端偏好。若版本已变化，请重新审阅。"
                            else "仅保存到本机，下次连接时生效。可离线撤销。")
                        Action(if (document.export) "确认推送偏好" else "确认拉取偏好", Modifier.fillMaxWidth(),
                            enabled = !inspector.busy, primary = true) { inspector.syncPreferences(session, preview) }
                    } else Reading("所选偏好一致，无需写入。")
                } else if (review != null) {
                    for (field in review.selected) {
                        Text(field.title)
                        Reading("当前：${field.describe(review.edit.before.value)}　将写入：${field.describe(review.edit.after.value)}")
                    }
                    if (review.edit.after.value.routingMode == "direct" && PortablePreference.Mode in review.selected)
                        Reading("此模式会直连，请确认符合预期。")
                    Reading(if (undo) "只恢复上述偏好，无需原文件和口令。"
                        else "确认时将重新核对同一文件和本机设置。仅写入所选项，不启动连接。")
                    Action(if (undo) "确认撤销偏好" else "确认导入偏好", Modifier.fillMaxWidth(), !inspector.busy, primary = true) {
                        inspector.confirmPreferences(session, review)
                    }
                } else if (before != null && !undo) {
                    Reading(when {
                        form != null && !document.export -> "选择要拉取的偏好。先核对本机当前值，再读取远端。"
                        !document.export -> "选择要导入的项目，右侧为本机当前值。文件中没有所选项时不会导入。"
                        PortablePreference.entries.none { it.value(before.value) != null } ->
                            "目前全部跟随订阅。请先在工具与设置中保存路由模式或网络与 DNS 偏好。"
                        else -> "仅可导出本机明确设置的偏好。跟随订阅的项目不可选。"
                    })
                    for (field in PortablePreference.entries) {
                        val checked = field in document.selected
                        val enabled = !inspector.busy && pendingRead == null && (!document.export || field.value(before.value) != null)
                        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                            .toggleable(checked, enabled = enabled, role = Role.Checkbox) {
                                document.toggle(field, it)
                                form?.clear()
                                session.message = ""
                            }, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Checkbox(checked, onCheckedChange = null, enabled = enabled)
                            Text("${field.title} / ${field.describe(before.value)}")
                        }
                    }
                    Reading("已选 ${document.selected.size} 项 / 不含配置原文、端口、地址或授权。")
                    if (form != null && document.selected.isNotEmpty()) {
                        Reading("填写独立的偏好文件地址或对象键，不要使用配置地址。审阅前不会写入。")
                        val idle = !inspector.busy && pendingRead == null
                        StorageFields(form, idle)
                        Action("读取并审阅偏好", Modifier.fillMaxWidth(), enabled = idle && form.ready, primary = true) {
                            pendingRead = form.version
                            keyboard?.hide()
                            focus.clearFocus(force = true)
                        }
                    } else if (document.selected.isNotEmpty()) {
                        BackupPassword(document.export, inspector.busy, preferences = true) { password ->
                            keyboard?.hide()
                            focus.clearFocus(force = true)
                            inspector.submitPreferences(session, password, choose)
                        }
                    }
                }
                Action(when {
                    preview != null -> if (preview.changed) "取消偏好同步" else "关闭审阅"
                    review == null -> "取消偏好操作"
                    else -> "保留当前偏好"
                }, Modifier.fillMaxWidth(), onClick = close)
            }
        }
    }
}

@Composable private fun BackupPassword(create: Boolean, busy: Boolean, preferences: Boolean = false, submit: (String) -> Unit) {
    var password by remember { mutableStateOf("") }
    var repeated by remember { mutableStateOf("") }
    Reading(when {
        preferences && create -> "新建独立加密偏好文件。请另存口令，丢失后无法找回。"
        create -> "只备份当前 Clash 原文，包含注释。不要在配置中放入密钥。请另存口令，丢失后无法找回。"
        else -> "请输入此 .cns 文件的独立加密口令。验证后先审阅，不会自动连接。"
    })
    @Composable fun field(label: String, value: String, change: (String) -> Unit) {
        OutlinedTextField(value, change, Modifier.fillMaxWidth(), enabled = !busy, singleLine = true,
            label = { Text(label) }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            visualTransformation = PasswordVisualTransformation())
    }
    field("独立加密口令", password) { password = it }
    if (create) field("再次输入口令", repeated) { repeated = it }
    val match = !create || password == repeated
    val tooLong = remember(password) { password.length > 1024 || password.utf8Size() > 1024 }
    if (tooLong) Reading("口令不能超过 1024 字节。")
    else if (!match && repeated.isNotEmpty()) Reading("两次口令不一致。")
    Action(if (create) "加密并选择保存位置" else "解密并审阅", Modifier.fillMaxWidth(),
        enabled = !busy && password.isNotEmpty() && !tooLong && match, primary = true) {
        submit(password)
        password = ""
        repeated = ""
    }
}

// The semantic diff cannot show changes to every rule, comment or extension. Let the user
// inspect the authenticated bytes without putting a large YAML into a text field or clipboard.
@Composable private fun ReviewYaml(bytes: ByteArray, title: String) {
    var page by remember(bytes) { mutableIntStateOf(-1) }
    if (page < 0) {
        Action("查看$title", Modifier.fillMaxWidth()) { page = 0 }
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
    Reading("$title / ${page + 1} / ${last + 1}")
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
    @Volatile var version = 0L
        private set

    operator fun get(name: String) = values[name].orEmpty()
    val passwordTooLong: Boolean get() = this["password"].utf8Size() > 1024
    val ready: Boolean get() = this["endpoint"].isNotBlank() && this["username"].isNotBlank() &&
        this["secret"].isNotBlank() && this["password"].isNotEmpty() && !passwordTooLong &&
        (!s3 || (this["region"].isNotBlank() && this["bucket"].isNotBlank() && this["key"].isNotBlank()))

    private fun edited() {
        version++
        val document = session.document as? PreferenceDocument
        if (document?.preview != null) {
            document.preview = null
            document.review = null
            clearAuth()
        }
        session.conflict = null
        session.retry = null
        session.message = ""
    }

    private fun clearAuth() {
        values.remove("username")
        values.remove("secret")
        values.remove("password")
    }

    fun clear() {
        version++
        values.clear()
    }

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
        if (this[name] == value) return
        edited()
        if (name != "secret" && name != "password") clearAuth()
        if (value.length > 4096) {
            values.remove(name)
            session.message = "输入过长，已清除此栏。请核对后重新填写。"
        } else values[name] = value
    }

    fun request() = JSONObject(values).put("provider", if (s3) "s3" else "webdav")
        .put("path_style", s3 && pathStyle)
}

@Composable private fun StorageFields(form: SyncFields, idle: Boolean) {
    val s3 = form.s3
    @Composable fun field(name: String, label: String, sensitive: Boolean = false) {
        OutlinedTextField(form[name], { form.edit(name, it) }, Modifier.fillMaxWidth(), enabled = idle,
            label = { Text(label) }, singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = if (sensitive) KeyboardType.Password else KeyboardType.Uri),
            visualTransformation = if (sensitive) PasswordVisualTransformation() else VisualTransformation.None)
    }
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
        if (form.passwordTooLong) Reading("口令不能超过 1024 个 UTF-8 字节。")
    }
}

@Composable private fun SyncForm(inspector: ProfileInspector, session: SyncSession, form: SyncFields) {
    val keyboard = LocalSoftwareKeyboardController.current
    val idle = !inspector.busy
    val ready = idle && form.ready
    fun submit(op: SyncOperation) {
        keyboard?.hide()
        inspector.syncProfile(session, op, form.request())
    }
    Reading(if (session.original == null) "本机未选择配置。拉取后请先核对来源和内容，再决定是否采用。"
        else "只同步所选 Clash YAML，包含注释。请勿在文件或地址中放入凭据。不会上传本机设置或授权。")
    StorageFields(form, idle)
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
