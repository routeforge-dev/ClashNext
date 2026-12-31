package zone.routeforge.clashnext.android

import android.net.Uri
import android.system.Os
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal enum class SyncOperation(val wire: String, val title: String) {
    Status("status", "检查状态"), Pull("pull", "拉取"), Push("push", "推送"), Compare("pull", "对照远端")
}

// One dialog = one authorization. The credentials live only in the non-saveable form.
internal class SyncSession(val original: Profile?, val local: Boolean, val generation: Long,
                           val recovery: SyncRecovery? = null, val document: BackupTarget? = null) {
    var message by mutableStateOf("")
    var retry by mutableStateOf<SyncOperation?>(null)
    var conflict by mutableStateOf<SyncBaseline?>(null)
    var review by mutableStateOf<SyncReview?>(null)
    val preferenceFields = if ((document as? PreferenceDocument)?.remote != null) SyncFields(this) else null
}

internal class SyncAccessDenied : Exception()
internal class SyncRecovery(val previous: Profile, val baseline: SyncBaseline?)
internal class SyncReview(val candidate: Profile, val revision: String, val originalRevision: String?,
                          val source: String, val diff: JSONObject?, val baseline: SyncBaseline?,
                          val settings: SettingsSnapshot?, val choices: SelectionSnapshot?, val mode: String?,
                          val documentRevision: String? = null) {
    val readOnly get() = mode == null
}

internal fun syncRevision(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it) }

private const val SIDECAR = "profile.yaml.sync.json"
private const val STATE_LIMIT = 65536

internal suspend fun commitSync(checkSession: () -> Unit, accept: () -> Unit) {
    withContext(Dispatchers.Main.immediate) {
        synchronized(Tunnel) {
            ensureActive()
            checkSession()
            accept()
        }
    }
}

/** The sidecar is the core's opaque local checkpoint. Never send it to another installation
 * or replace it with an older checkpoint on undo. A null prior version means create-only. */
internal class SyncBaseline(private val file: File, private val before: ByteArray?, private val after: ByteArray? = null) {
    fun sameTarget(other: SyncBaseline) = file == other.file && before.contentEquals(other.before)
    fun matchesReview(other: SyncBaseline) = sameTarget(other) && after != null && after.contentEquals(other.after)

    fun checkCurrent() {
        val dir = checkNotNull(file.parentFile)
        if (!dir.isDirectory || dir.canonicalFile != dir || !before.contentEquals(file.bounded(STATE_LIMIT)))
            throw SettingsConflict()
    }

    fun advancing(data: ByteArray) = SyncBaseline(file, before, data)
    fun accepted() = SyncBaseline(file, checkNotNull(after))

    // Prepare and fsync off the UI thread. Only the final CAS/rename and non-suspending
    // model update share the main thread and Tunnel.begin's monitor. No cancellation gap
    // between publishing a revision and selecting exactly the reviewed profile.
    suspend fun publish(checkFiles: () -> Unit, checkSession: () -> Unit, accept: () -> Unit) {
        val pending = after?.takeUnless { it.contentEquals(before) }?.let {
            checkCurrent()
            File(file.parentFile, "pending-${UUID.randomUUID()}").apply { replacePrivate(it) }
        }
        try {
            checkFiles()
            commitSync(checkSession) {
                checkCurrent()
                if (pending != null) Os.rename(pending.path, file.path)
                accept()
            }
        } finally { pending?.delete() }
    }
}

internal class SyncResult(val status: String, val baseline: SyncBaseline, val originalRevision: String?,
                          val candidate: Profile? = null, val revision: String? = null, val source: String = "")

// Immutable inputs to both reads. Only the secure dialog holds the service credentials.
internal class PreferenceTransfer(session: SyncSession, document: PreferenceDocument,
                                  val selection: Set<PortablePreference>, val authorization: Long) {
    val operation = checkNotNull(document.remote)
    val snapshot = checkNotNull(document.before)
    val local = snapshot.value.portableValues(selection)
    private val context = sourceDigest("preferences-v1", JSONArray(listOf(
        UUID.randomUUID().toString(), session.generation, session.local, session.original?.sourceId,
        session.original?.format, session.original?.sampleOnly, session.original?.managedSourceId,
        session.original?.managedRevision, document.revision, snapshot.present, syncRevision(snapshot.data)
    )).toString())

    fun request(storage: JSONObject, revision: String?): ByteArray {
        require(selection.isNotEmpty() && (operation != SyncOperation.Push || local.length() == selection.size))
        return JSONObject().put("storage", storage.put("action", operation.wire))
            .put("selection", JSONArray(selection.map { it.key })).put("local", local.toString())
            .put("context", context).put("expect_revision", revision)
            .toString().encodeToByteArray(throwOnInvalidSequence = true)
    }
}

internal class PreferencePreview(val transfer: PreferenceTransfer, val revision: String, val target: String,
                                 val before: Map<PortablePreference, Any>, val selected: Map<PortablePreference, Any>) {
    val changed get() = before != selected
}

/** Profile requests use isolated directories. Preference requests never see a path or checkpoint. */
internal class ProfileSync(private val root: File,
                           private val preferenceExchange: (ByteArray) -> ByteArray? = { NativeProfile.syncPreferences(it) },
                           private val exchange: (ByteArray, ByteArray) -> ByteArray? = { dir, data -> NativeProfile.syncProfile(dir, data) }) {
    private fun preferences(transfer: PreferenceTransfer, storage: JSONObject, revision: String?): JSONObject {
        val input = transfer.request(storage, revision)
        val output = try {
            require(input.size <= 65536)
            preferenceExchange(input)
        } finally { input.fill(0) }
        val reply = JSONObject(checkNotNull(output).decodeToString(throwOnInvalidSequence = true))
        if (reply.opt("code") == "access_denied") throw SyncAccessDenied()
        require(!reply.has("error") && !reply.has("code"))
        if (reply.opt("status") == "conflict") throw SettingsConflict()
        require(reply.get("applied") == false)
        return reply
    }

    fun previewPreferences(transfer: PreferenceTransfer, storage: JSONObject): PreferencePreview {
        val reply = preferences(transfer, storage, null)
        require(reply.get("status") == "preview")
        val revision = reply.get("revision") as String
        require(revision.length == 64 && revision.all { it in '0'..'9' || it in 'a'..'f' })
        val keys = transfer.selection
        val selected = reply.getJSONObject("selected").portableValues(keys)
        val prior = reply.getJSONObject("before")
        val push = transfer.operation == SyncOperation.Push
        val before = when {
            !push -> prior.portableValues(keys.filterTo(mutableSetOf()) { transfer.local.has(it.key) })
            prior.length() == 0 -> emptyMap()
            else -> prior.portableValues(keys)
        }
        val local = if (push) selected else before
        require(local.size == transfer.local.length() && local.all { (field, value) -> transfer.local.get(field.key) == value })
        require(reply.get("changed") == (before != selected))
        val service = if (storage.getString("provider") == "s3") "S3" else "WebDAV"
        val host = checkNotNull(Uri.parse(storage.getString("endpoint")).host)
        val masked = if (host.length >= 4 && host.first().isLetterOrDigit() && host.last().isLetterOrDigit())
            "${host.first()}•••${host.last()}" else "•••"
        return PreferencePreview(transfer, revision, "$service / $masked", before, selected)
    }

    fun confirmPreferences(review: PreferencePreview, storage: JSONObject): String {
        require(review.changed)
        val reply = preferences(review.transfer, storage, review.revision)
        val status = reply.get("status") as String
        require(if (review.transfer.operation == SyncOperation.Push) status == "pushed" || status == "unchanged"
                else status == "pulled")
        if (reply.getJSONObject("selected").portableValues(review.transfer.selection) != review.selected) throw SettingsConflict()
        return status
    }

    fun run(session: SyncSession, op: SyncOperation, request: JSONObject): SyncResult =
        transfer(session, op, request, null)

    fun recheck(session: SyncSession, review: SyncReview, request: JSONObject) {
        val baseline = checkNotNull(review.baseline)
        baseline.checkCurrent()
        val fresh = transfer(session, SyncOperation.Pull, request, review)
        // The opaque Rust checkpoint binds the strong ETag, destination and
        // authenticated YAML digest. Also compare the exact bytes the user saw.
        if (fresh.status != "pulled" || !baseline.matchesReview(fresh.baseline)) throw SettingsConflict()
    }

    private fun transfer(session: SyncSession, op: SyncOperation, request: JSONObject, review: SyncReview?): SyncResult {
        val old = session.original
        require(session.recovery == null && (old != null || op == SyncOperation.Pull))
        require(old == null || (old.format == 0 && !old.sampleOnly && old.moduleBase == null))
        // Keep the existing per-destination directory, without persisting account names.
        val identity = JSONArray(listOf("provider", "endpoint", "username", "region", "bucket", "key", "path_style")
            .map { request.optString(it) }).toString()
        val id = sourceDigest("", identity)
        if (review != null && id != review.candidate.sourceId) throw SettingsConflict()
        val dir = File(root.canonicalFile, "sync-$id")
        if (!dir.exists()) check(dir.mkdir())
        require(dir.isDirectory && dir.canonicalFile == dir)
        val file = File(dir, SIDECAR)
        val previous = file.bounded(STATE_LIMIT)
        val baseline = SyncBaseline(file, previous)
        val compare = op == SyncOperation.Compare
        if (compare && session.conflict?.sameTarget(baseline) != true) throw SettingsConflict()
        val originalRevision = old?.let { syncRevision(it.bytes) }
        if (review != null && (review.baseline?.sameTarget(baseline) != true || originalRevision != review.originalRevision))
            throw SettingsConflict()
        val stage = File(dir, UUID.randomUUID().toString())
        check(stage.mkdir())
        try {
            val yaml = File(stage, "profile.yaml")
            val state = File(stage, SIDECAR)
            // Divergent first-use files must reach the core as two files, not an empty
            // destination. Only an explicit read-only conflict comparison omits both.
            if (!compare) {
                if (previous != null) state.writeBytes(previous)
                if (old != null) yaml.writeBytes(old.bytes)
            }
            val input = request.put("action", op.wire).toString().encodeToByteArray(throwOnInvalidSequence = true)
            val output = try { exchange(stage.path.encodeToByteArray(), input) } finally { input.fill(0) }
            val reply = JSONObject(checkNotNull(output).decodeToString(throwOnInvalidSequence = true))
            if (reply.optString("code") == "access_denied") throw SyncAccessDenied()
            require(!reply.has("error"))
            val status = reply.getString("status")
            baseline.checkCurrent()
            if (status == "conflict" || op == SyncOperation.Status) {
                require(status in setOf("conflict", "unchanged", "local_changed", "remote_changed"))
                return SyncResult(status, baseline, originalRevision)
            }
            val push = op == SyncOperation.Push
            require(if (push) status == "pushed" || status == "unchanged" else status == "pulled")
            val next = checkNotNull(state.bounded(STATE_LIMIT))
            val bytes = if (push) checkNotNull(old).bytes else checkNotNull(yaml.bounded(LIMIT))
            if (review != null) {
                if (!bytes.contentEquals(review.candidate.bytes)) throw SettingsConflict()
                return SyncResult(status, baseline.advancing(next), originalRevision)
            }
            val info = if (push) null else NativeProfile.inspect(0, bytes).contract(1, "offline_profile")
            val revision = info?.getString("profile_id") ?: checkNotNull(originalRevision)
            val record = JSONObject(next.decodeToString(throwOnInvalidSequence = true))
            val settings = record.getJSONObject("settings")
            val provider = request.getString("provider")
            val endpoint = request.getString("endpoint")
            val target = if (provider == "s3")
                "${endpoint.trimEnd('/')}/${request.getString("bucket")}/${request.getString("key")}" else endpoint
            require(settings.getString("provider") == provider && settings.getString("path") == target &&
                settings.getBoolean("enabled") && settings.getString("credential_ref") == "native:session" &&
                record.getString("local_sha256") == revision && record.getString("etag_hex").isNotEmpty())
            val change = if (compare) baseline else baseline.advancing(next)
            if (push) return SyncResult(status, change, originalRevision)
            val candidate = Profile(0, bytes, checkNotNull(info).getJSONObject("counts"), managedRevision = old?.managedRevision,
                sourceId = id, managedSourceId = old?.managedSourceId)
            val label = if (provider == "s3") "S3" else "WebDAV"
            val url = Uri.parse(endpoint)
            val port = if (url.port in 1..65535 && url.port != 443) ":${url.port}" else ""
            val source = "$label / ${checkNotNull(url.host)}$port / 目标 ${id.take(12)}"
            return SyncResult(status, change, originalRevision, candidate, revision, source)
        } finally {
            // Includes the core's plaintext .bak and conflict copies. Never retain them for retry.
            check(stage.deleteRecursively())
        }
    }
}
