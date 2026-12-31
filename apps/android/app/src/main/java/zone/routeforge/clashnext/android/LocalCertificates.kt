package zone.routeforge.clashnext.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject

private const val TRUST_NOTICE = "撤销只影响本应用，不会移除系统信任。"
private val sha256 = Regex("[0-9a-f]{64}")
private val statusRequest = """{"op":"status"}""".encodeToByteArray()

internal sealed class CertificateStatus(val summary: String, val fingerprint: String? = null, val action: String? = null) {
    object Empty : CertificateStatus("尚未创建本机证书。", action = "创建本机证书")
    data class Ready(val digest: String, val protectedKey: Boolean, val validIdentity: Boolean,
                     val creationUnconfirmed: Boolean = false) : CertificateStatus(
        "私钥保护 / ${if (protectedKey) "已保护" else "未保护"}\n身份校验 / ${if (validIdentity) "通过" else "未通过"}" +
            when {
                creationUnconfirmed -> "\n创建未确认。请勿信任此证书，请核对当前指纹后撤销。"
                !protectedKey || !validIdentity -> "\n请勿信任此证书。"
                else -> ""
            },
        digest, "撤销本机证书"
    )
    data class Revoked(val previous: String?) : CertificateStatus(
        if (previous == null) "证书已撤销，缺少旧指纹，无法重新创建。" else "证书已撤销。",
        previous, if (previous == null) null else "重新创建本机证书"
    )
    object Conflict : CertificateStatus("证书状态已变化，请刷新后重新核对指纹。")
    object Expired : CertificateStatus("确认已过期。请刷新状态并重新核对。")
    object Busy : CertificateStatus("其他操作正在使用证书，请稍后刷新。")
    object Failed : CertificateStatus("无法确认本机证书状态，请重新刷新。")

    companion object {
        fun parse(bytes: ByteArray?): CertificateStatus {
            if (bytes == null) return Failed
            val json = try { JSONObject(bytes.decodeToString()) } catch (_: JSONException) { return Failed }
            fun digest(key: String) = (json.opt(key) as? String)?.takeIf(sha256::matches)
            return when (json.opt("status")) {
                "uninitialized" -> Empty
                "ready" -> Ready(digest("fingerprint_sha256") ?: return Failed,
                    json.opt("key_protected") as? Boolean ?: return Failed,
                    json.opt("identity_valid") as? Boolean ?: return Failed)
                "revoked" -> if (json.opt("revoked_sha256") === JSONObject.NULL) Revoked(null)
                    else Revoked(digest("revoked_sha256") ?: return Failed)
                "conflict" -> Conflict
                "busy" -> Busy
                else -> Failed
            }
        }
    }
}

// A confirmation belongs to one review, not just to a fingerprint that could be shown again.
internal class CertificateReview(val before: CertificateStatus, private val openedAt: Long = android.os.SystemClock.elapsedRealtime()) {
    fun validAt(now: Long) = now - openedAt in 0L until 60_000L
    fun request(): ByteArray = when (before) {
        is CertificateStatus.Ready -> """{"op":"revoke","fingerprint_sha256":"${before.digest}"}"""
        is CertificateStatus.Revoked -> """{"op":"init","revoked_sha256":"${checkNotNull(before.previous)}"}"""
        CertificateStatus.Empty -> """{"op":"init"}"""
        else -> error("Certificate review unavailable")
    }.encodeToByteArray()

    fun readback(result: CertificateStatus, current: CertificateStatus): CertificateStatus {
        if (result == CertificateStatus.Conflict || result == CertificateStatus.Busy) return result
        val accepted = when (before) {
            is CertificateStatus.Ready -> result is CertificateStatus.Revoked && result.previous == before.digest
            else -> result is CertificateStatus.Ready && result.digest != before.fingerprint
        }
        if (!accepted || current == CertificateStatus.Failed) return CertificateStatus.Failed
        if (current == CertificateStatus.Busy) return current
        if (result is CertificateStatus.Ready && current is CertificateStatus.Ready && result.digest == current.digest) {
            // A matching fingerprint cannot attest to permissions or key validity.
            if (!result.protectedKey || !result.validIdentity || !current.protectedKey || !current.validIdentity) {
                return current.copy(creationUnconfirmed = true)
            }
        }
        return if (result == current) current else CertificateStatus.Conflict
    }
}

internal class LocalCertificates(private val now: () -> Long = android.os.SystemClock::elapsedRealtime,
                                 private val parent: () -> File?) {
    var status by mutableStateOf<CertificateStatus?>(null)
        private set
    var review by mutableStateOf<CertificateReview?>(null)
        private set
    var busy by mutableStateOf(false)
        private set
    @Volatile private var closed = false

    fun startReview() {
        val current = status ?: return
        if (!closed && !busy && review == null && current.action != null) review = CertificateReview(current, now())
    }

    fun cancel() { review = null }

    fun close() {
        closed = true
        review = null
        status = null
    }

    suspend fun refresh() = perform(null)
    suspend fun confirm(expected: CertificateReview) = perform(expected)

    private suspend fun perform(expected: CertificateReview?) {
        if (closed || busy || review !== expected) return
        busy = true
        review = null
        status = null
        try {
            val updated = withContext(Dispatchers.IO) {
                try {
                    val root = parent()?.takeIf { it.isAbsolute && it.isDirectory } ?: return@withContext CertificateStatus.Failed
                    val dir = File(root, "local-ca").absolutePath.encodeToByteArray()
                    fun send(request: ByteArray) = CertificateStatus.parse(NativeProfile.manageCa(dir, request))
                    if (expected == null) return@withContext send(statusRequest)
                    // Leaving the page can revoke approval while queued or opening the directory.
                    // Once native mutation starts, always read back the committed identity.
                    val request = expected.request()
                    ensureActive()
                    if (!expected.validAt(now()) || closed) return@withContext CertificateStatus.Expired
                    val result = send(request)
                    expected.readback(result, send(statusRequest))
                } catch (_: SecurityException) { CertificateStatus.Failed }
            }
            if (!closed) status = updated
        } finally {
            busy = false
        }
    }
}

@Composable internal fun LocalCertificateSettings() {
    val activity = LocalContext.current as? ComponentActivity ?: return
    var open by remember { mutableStateOf(false) }
    Action("本机证书", Modifier.fillMaxWidth()) { open = true }
    if (!open) return
    val certificates = remember(activity) { LocalCertificates { activity.application.noBackupFilesDir } }
    val scope = rememberCoroutineScope()
    fun close() {
        certificates.close()
        open = false
    }
    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_PAUSE) close() }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer); certificates.close() }
    }
    val review = certificates.review
    Dialog(onDismissRequest = { if (review != null) certificates.cancel() else close() },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        key(review) {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Panel(review?.before?.action ?: "本机证书", "LOCAL CERTIFICATE", TitleInk.Dns) {
                    val state = review?.before ?: certificates.status
                    Text(when {
                        certificates.busy -> "正在核对本机证书…关闭不会撤回已确认的操作。"
                        state == null -> "刷新以查看本机证书状态。"
                        else -> state.summary
                    }, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    state?.fingerprint?.let { fingerprint ->
                        Reading(if (state is CertificateStatus.Revoked) "上次撤销指纹 / SHA-256" else "证书指纹 / SHA-256")
                        Text(fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
                    }
                    if (state is CertificateStatus.Ready || state is CertificateStatus.Revoked) Reading(TRUST_NOTICE)
                    if (review != null) {
                        val revoke = review.before is CertificateStatus.Ready
                        Text(if (revoke) "请核对完整指纹。撤销后无法恢复此证书。"
                            else "仅在本机应用私有目录创建新证书，不备份、不安装、不启用。")
                        Reading("本次确认 60 秒内有效。离开应用后需重新核对。")
                        Action("取消", Modifier.fillMaxWidth(), onClick = certificates::cancel)
                        Action(if (revoke) "确认撤销" else "确认创建", Modifier.fillMaxWidth(), primary = true) {
                            scope.launch { certificates.confirm(review) }
                        }
                    } else {
                        Action("刷新证书状态", Modifier.fillMaxWidth(), !certificates.busy, primary = state?.action == null) {
                            scope.launch { certificates.refresh() }
                        }
                        state?.action?.let { Action(it, Modifier.fillMaxWidth(), onClick = certificates::startReview) }
                        Action("关闭", Modifier.fillMaxWidth(), onClick = ::close)
                    }
                }
            }
        }
    }
}
