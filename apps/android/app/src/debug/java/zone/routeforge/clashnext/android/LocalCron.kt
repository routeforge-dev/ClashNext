package zone.routeforge.clashnext.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.time.OffsetDateTime

internal object CronBridge {
    init { System.loadLibrary("cn_profile_jni") }
    external fun tick(source: ByteArray, request: ByteArray, allowedGet: ByteArray?): ByteArray?
    val worker = Mutex()
}

internal class CronGrants {
    var network by mutableStateOf(false)
        private set
    var endpoint by mutableStateOf("")
        private set
    var notices by mutableStateOf(false)
        private set

    fun allowNetwork(enabled: Boolean) {
        network = enabled
        if (!enabled) endpoint = ""
    }

    fun editEndpoint(text: String) {
        if (network && text.encodeToByteArray().size <= 8192) endpoint = text
    }

    fun allowNotices(enabled: Boolean, systemAllowed: Boolean) { notices = enabled && systemAllowed }

    fun clear() {
        allowNetwork(false)
        notices = false
    }
}

internal class CronSession(val source: String, private val schedule: String, private val allowedGet: String? = null) {
    fun execute(request: ByteArray): JSONObject {
        check(!stopped)
        val raw = checkNotNull(CronBridge.tick(source.encodeToByteArray(), request, allowedGet?.encodeToByteArray()))
        return JSONObject(raw.decodeToString(throwOnInvalidSequence = true))
    }

    private var checked: Long? = null
    private var attempted: Long? = null
    private var store = JSONObject()
    @Volatile private var stopped = false
    var status by mutableStateOf("等待执行")
        private set

    fun stop() { stopped = true; store = JSONObject() }

    fun prepare(now: OffsetDateTime): ByteArray? {
        val minute = Math.floorDiv(now.toEpochSecond(), 60L)
        if (stopped || checked?.let { minute <= it } == true) return null
        checked = minute
        return JSONObject().put("schedule", schedule)
            .put("now", now.format(java.time.format.DateTimeFormatter.ISO_OFFSET_DATE_TIME))
            .put("last_attempt", attempted ?: JSONObject.NULL)
            .put("input", JSONObject().put("store", store)).toString().encodeToByteArray()
    }

    fun commit(reply: JSONObject, allowed: Boolean): List<JSONObject> {
        if (stopped) return emptyList()
        val state = reply.getString("status")
        when (state) {
            "not_due", "already_attempted" -> return emptyList()
            "invalid_request" -> error("invalid schedule")
            "completed", "script_error" -> Unit
            else -> error("invalid response")
        }
        val minute = reply.getLong("attempted_minute")
        if (minute != checked || attempted == minute) return emptyList()
        attempted = minute
        if (state == "script_error") {
            status = when (reply.optString("reason")) {
                "timeout" -> "脚本执行超时，本次写入和通知已丢弃"
                "size" -> "脚本数据超出大小限制，本次写入和通知已丢弃"
                "invalid_input", "invalid_output" -> "脚本输入或结果格式无效，本次未提交"
                "storage" -> "脚本存储不可用，本次未提交"
                else -> "脚本执行失败"
            }
            return emptyList()
        }
        val effects = reply.getJSONObject("effects")
        val merged = JSONObject(store.toString())
        val writes = effects.getJSONObject("writes")
        writes.keys().forEach { key -> merged.put(key, writes.getString(key)) }
        require(merged.length() <= 1024 && merged.toString().encodeToByteArray().size <= 65536)
        store = merged
        status = "本次执行完成"
        if (!allowed) return emptyList()
        val notices = effects.getJSONArray("notifications")
        return List(minOf(notices.length(), 3)) { notices.getJSONObject(it) }
    }
}

private fun Context.canNotify(): Boolean =
    (Build.VERSION.SDK_INT < 33 || checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) &&
        getSystemService(NotificationManager::class.java)?.areNotificationsEnabled() == true

private fun Context.deliverCron(id: Int, notice: JSONObject) {
    if (!canNotify()) return
    val manager = getSystemService(NotificationManager::class.java) ?: return
    val channel = "local-cron"
    manager.createNotificationChannel(NotificationChannel(channel, "本地定时脚本", NotificationManager.IMPORTANCE_DEFAULT))
    val message = Notification.Builder(this, channel)
        .setSmallIcon(R.drawable.ic_connection_tile)
        .setContentTitle(notice.optString("title").take(128))
        .setSubText(notice.optString("subtitle").take(128))
        .setContentText(notice.optString("body").take(512))
        .setVisibility(Notification.VISIBILITY_PRIVATE)
        .setPublicVersion(Notification.Builder(this, channel).setSmallIcon(R.drawable.ic_connection_tile)
            .setContentTitle("ClashNext").setContentText("本地定时脚本通知").build())
        .build()
    manager.notify(channel, id, message)
}

@Composable
internal fun LocalCronPanel() {
    val activity = LocalContext.current as? ComponentActivity ?: return
    var source by remember { mutableStateOf("") }
    var schedule by remember { mutableStateOf("") }
    var current by remember { mutableStateOf<CronSession?>(null) }
    var feedback by remember { mutableStateOf("未启动") }
    val grants = remember { CronGrants() }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        // A system result may arrive after pause, rotation or an edit. It cannot authorize a script.
        feedback = if (it && activity.canNotify()) "系统已允许通知，请为本次脚本重新开启。" else "未获通知权限"
    }
    fun stop() {
        grants.clear()
        current?.stop()
        current = null
        feedback = "已停止"
    }
    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE) stop()
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer); stop() }
    }
    LaunchedEffect(current) {
        val session = current ?: return@LaunchedEffect
        while (current === session && activity.lifecycle.currentState == Lifecycle.State.RESUMED) {
            try {
                val request = session.prepare(OffsetDateTime.now())
                if (request != null) {
                    val reply = withContext(Dispatchers.Default) {
                        CronBridge.worker.withLock {
                            session.execute(request)
                        }
                    }
                    if (current !== session || activity.lifecycle.currentState != Lifecycle.State.RESUMED) break
                    if (reply.optString("status") == "invalid_policy") {
                        stop()
                        feedback = "地址无效，请填写完整的公网 IPv4 HTTPS 地址。"
                        break
                    }
                    session.commit(reply, grants.notices && activity.canNotify()).forEachIndexed { i, note ->
                        activity.deliverCron(i, note)
                    }
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                stop()
                feedback = "执行已停止，请检查计划、脚本和存储大小。"
                break
            }
            delay(1000)
        }
    }
    Panel("本地定时脚本", "LOCAL SCRIPTS", TitleInk.Rules) {
        Reading("默认离线 / 仅前台 / 离页停止")
        OutlinedTextField(schedule, { if (it.length <= 1024) schedule = it }, Modifier.fillMaxWidth(),
            label = { Text("五字段 cron") }, singleLine = true, enabled = current == null)
        OutlinedTextField(source, {
            if (it != source && it.encodeToByteArray().size <= 262144) {
                grants.clear()
                source = it
                feedback = "未启动"
            }
        },
            Modifier.fillMaxWidth().heightIn(min = 112.dp, max = 220.dp), label = { Text("本地脚本") },
            enabled = current == null)
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text("允许本次脚本访问指定地址", Modifier.weight(1f))
            Switch(grants.network, grants::allowNetwork, enabled = current == null,
                modifier = Modifier.semantics { contentDescription = "本次网络授权" })
        }
        if (grants.network) {
            Reading("仅允许 GET 到下方公网 IPv4 地址（HTTPS / 443），不跟随重定向。请勿填写凭据。")
            OutlinedTextField(grants.endpoint, grants::editEndpoint,
                Modifier.fillMaxWidth(), label = { Text("完整 HTTPS 地址（含路径）") },
                singleLine = true, enabled = current == null)
        }
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text("允许本地通知", Modifier.weight(1f))
            Switch(grants.notices, { enabled ->
                if (enabled && Build.VERSION.SDK_INT >= 33 && !activity.canNotify()) {
                    permission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    grants.allowNotices(enabled, activity.canNotify())
                    feedback = if (enabled && !grants.notices) "系统通知已关闭" else "未启动"
                }
            }, enabled = current == null, modifier = Modifier.semantics { contentDescription = "本次通知授权" })
        }
        Reading(current?.status ?: feedback)
        if (current == null) {
            Action("启动脚本", enabled = source.isNotBlank() && schedule.isNotBlank() &&
                (!grants.network || grants.endpoint.isNotBlank()), primary = true) {
                if (activity.lifecycle.currentState == Lifecycle.State.RESUMED) {
                    current = CronSession(source, schedule, grants.endpoint.takeIf { grants.network })
                }
            }
        } else Action("停止脚本") { stop() }
    }
}
