package zone.routeforge.clashnext.android

import android.app.Application
import android.app.Instrumentation
import android.content.ContentValues
import android.net.Uri
import android.provider.MediaStore
import android.util.Log
import java.io.File
import java.util.UUID
import org.json.JSONObject

private const val CHECKPOINT = "profile.yaml.sync.json"
private const val MARKER = "sync-private-sentinel"

private fun syncRequest(s3: Boolean) = JSONObject().apply {
    put("provider", if (s3) "s3" else "webdav")
    put("endpoint", if (s3) "https://storage.example:8443" else "https://storage.example/profile.cns")
    put("username", "account-$MARKER")
    put("secret", "secret-$MARKER")
    put("password", "password-$MARKER")
    put("path_style", s3)
    if (s3) {
        put("region", "us-east-1")
        put("bucket", "backups")
        put("key", "profile.cns")
    }
}

private fun checkpoint(s3: Boolean, tag: Int, bytes: ByteArray): ByteArray {
    val target = if (s3) "https://storage.example:8443/backups/profile.cns" else "https://storage.example/profile.cns"
    val settings = JSONObject().put("provider", if (s3) "s3" else "webdav").put("path", target)
        .put("enabled", true).put("credential_ref", "native:session")
    return JSONObject().put("settings", settings).put("etag_hex", "223${tag}22")
        .put("local_sha256", syncRevision(bytes)).toString().encodeToByteArray()
}

// Supply deterministic JNI file/results at the network boundary only. Each Android client
// uses its own real private storage, inspector, native diff, runtime preflight and UI actions.
private class SyncPeer(val owner: Instrumentation, val root: File, val s3: Boolean, original: ByteArray?,
                       preferences: (ByteArray) -> ByteArray? = { NativeProfile.syncPreferences(it) }) {
    val managed = File(root, "managed/profile.yaml")
    lateinit var model: ProfileInspector
    private lateinit var reply: (File, JSONObject) -> ByteArray
    var calls = 0
        private set
    val checkpoint get() = File(checkNotNull(root.listFiles()).single { it.name.startsWith("sync-") }, CHECKPOINT)

    init {
        check(root.mkdir())
        if (original != null) {
            check(checkNotNull(managed.parentFile).mkdir())
            managed.writeBytes(original)
            RuntimePreferences(root).saveTakeover(true)
        }
        val store = ProfileSync(root, preferences) { path, input ->
            calls++
            reply(File(path.decodeToString()), JSONObject(input.decodeToString()))
        }
        act {
            model = ProfileInspector(owner.targetContext.applicationContext as Application, checkNotNull(managed.parentFile), root, store)
            if (original != null) model.openManaged()
        }
    }

    fun act(block: () -> Unit) {
        owner.runOnMainSync { block() }
        repeat(500) {
            var done = false
            owner.runOnMainSync { done = !model.busy }
            if (done) return
            Thread.sleep(10)
        }
        error("Sync action timed out")
    }

    fun exchange(op: SyncOperation, local: ByteArray?, before: ByteArray?, status: String,
                 remote: ByteArray? = null, next: ByteArray? = null, during: () -> Unit = {}): SyncSession {
        if (model.syncSession == null) act { model.openSync() }
        val session = checkNotNull(model.syncSession)
        var responded = false
        reply = { stage, request ->
            check(stage.parentFile?.parentFile == root.canonicalFile && request.getString("action") == op.wire)
            check(request.getString("provider") == (if (s3) "s3" else "webdav"))
            check(request.getString("secret") == "secret-$MARKER" && request.getString("password") == "password-$MARKER")
            val file = File(stage, "profile.yaml")
            val state = File(stage, CHECKPOINT)
            check(local.contentEquals(file.bounded(LIMIT)) && before.contentEquals(state.bounded(65536)))
            check(checkNotNull(stage.list()).all { it == file.name || it == state.name })
            if (remote != null) {
                if (status == "conflict") File(stage, "profile.remote-test.yaml").writeBytes(remote)
                else {
                    if (local != null) File(stage, "profile.yaml.bak").writeBytes(local)
                    file.writeBytes(remote)
                }
            }
            if (next != null) state.writeBytes(next)
            during()
            responded = true
            val output = when (status) {
                "offline" -> JSONObject().put("error", MARKER)
                "denied" -> JSONObject().put("error", MARKER).put("code", "access_denied")
                else -> JSONObject().put("status", status)
            }
            output.toString().encodeToByteArray()
        }
        act { model.syncProfile(session, op, syncRequest(s3)) }
        check(responded && MARKER !in session.message && MARKER !in model.feedback)
        check(checkNotNull(checkpoint.parentFile?.list()).all { it == CHECKPOINT })
        return session
    }

    fun cancel(session: SyncSession) = act { model.cancelSync(session) }
    fun adopt(session: SyncSession, review: SyncReview = checkNotNull(session.review),
              request: JSONObject? = if (session.recovery == null) syncRequest(s3) else null) = act {
        model.confirmSync(session, review, request)
    }

    fun answerConfirmation(bytes: ByteArray?, next: ByteArray?, denied: Boolean = false, during: () -> Unit = {}) {
        reply = { stage, request ->
            check(request.getString("action") == "pull")
            if (bytes != null) File(stage, "profile.yaml").writeBytes(bytes)
            if (next != null) File(stage, CHECKPOINT).writeBytes(next)
            during()
            val result = if (bytes != null) JSONObject().put("status", "pulled") else JSONObject().put("error", MARKER)
            if (denied) result.put("code", "access_denied")
            result.toString().encodeToByteArray()
        }
    }
    fun retained(profile: Profile?, state: ByteArray?) {
        check(model.profile === profile && state.contentEquals(checkpoint.bounded(65536)))
    }
}

private fun exerciseSyncForm(s3: Boolean, root: File) {
    val session = SyncSession(null, true, 0L)
    val form = SyncFields(session)
    form.provider(s3)
    val initial = syncRequest(s3)
    val targets = if (s3) listOf("endpoint", "region", "bucket", "key") else listOf("endpoint")
    for (key in targets) form.edit(key, initial.getString(key))
    fun authorize() {
        for (key in listOf("username", "secret", "password")) form.edit(key, initial.getString(key))
        check(form.ready)
        session.retry = SyncOperation.Pull
        session.conflict = SyncBaseline(root, null)
        session.message = "conflict"
    }
    fun revoked() {
        val request = form.request()
        check(!form.ready && !request.has("secret") && !request.has("password"))
        check(session.retry == null && session.conflict == null && session.message.isEmpty())
    }
    for (key in targets) {
        authorize()
        form.provider(s3)
        form.edit(key, initial.getString(key))
        check(form.ready && session.retry == SyncOperation.Pull)
        form.edit(key, initial.getString(key) + "2")
        revoked()
        check(!form.request().has("username"))
        form.edit(key, initial.getString(key))
        revoked()
    }
    authorize()
    val limit = "界".repeat(341) + "a"
    form.edit("password", limit)
    check(form.ready)
    form.edit("password", limit + "b")
    check(form.passwordTooLong && !form.ready)
    form.edit("password", limit)
    check(form.ready)
    form.edit("endpoint", "a".repeat(4097))
    check(!form.ready && !form.request().has("endpoint") && !form.request().has("secret"))
    form.edit("endpoint", initial.getString("endpoint"))
    authorize()
    form.edit("username", "other")
    revoked()
    check(form.request().getString("username") == "other")
    if (s3) {
        authorize()
        form.addressing(true)
        revoked()
        check(form.request().getBoolean("path_style"))
    }
    authorize()
    form.provider(!s3)
    revoked()
    check(!form.request().has("endpoint") && !form.request().has("key") && !form.pathStyle)
}

private fun exerciseRuleReadings() {
    fun profile(first: String, second: String, last: String) =
        "rules: ['DOMAIN,$first,REJECT','DOMAIN,$second,DIRECT','MATCH,$last']\n".encodeToByteArray()
    val original = profile("a.test", "b.test", "REJECT")
    fun checkChange(updated: ByteArray, change: String) {
        val diff = NativeProfile.diff(0, original, 0, updated).contract(2, "offline_profile")
        check(ruleChangeReading(diff.getJSONObject("rules")) == "规则 3 → 3 · $change")
    }
    checkChange(original, "未变")
    checkChange(profile("a.test", "c.test", "REJECT"), "内容改变")
    val reordered = "rules: ['DOMAIN,b.test,DIRECT','DOMAIN,a.test,REJECT','MATCH,REJECT']\n"
    checkChange(reordered.encodeToByteArray(), "顺序改变")
    checkChange(reordered.replace("MATCH,REJECT", "MATCH,DIRECT").encodeToByteArray(), "内容和顺序改变")
}

private fun Instrumentation.exerciseDesktopBackups(root: File, first: ByteArray) {
    val exports = context.assets.open("desktop.json").bufferedReader(Charsets.UTF_8).use { JSONObject(it.readText()) }
    val resolver = targetContext.contentResolver
    for (host in listOf("Windows", "Linux")) {
        val sample = exports.getJSONObject("samples").getJSONObject(host)
        val bytes = sample.getJSONArray("vault")
        val encrypted = ByteArray(bytes.length()) { bytes.getInt(it).toByte() }
        val expected = sample.getString("profile_utf8").encodeToByteArray()
        val peer = SyncPeer(this, File(root, "desktop-$host"), false, first)
        val model = peer.model
        val old = checkNotNull(model.profile)
        val state = checkpoint(false, 1, first)
        peer.cancel(peer.exchange(SyncOperation.Push, first, null, "pushed", next = state))
        val calls = peer.calls
        val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, backupValues()))
        try {
            checkNotNull(resolver.openOutputStream(uri, "w")).use { it.write(encrypted) }
            peer.act { model.openBackup(checkNotNull(model.backupTicket()), BackupTarget.Restore(uri)) }
            val session = checkNotNull(model.syncSession)
            peer.act { model.readBackup(session, "wrong") }
            check(session.review == null && !model.canRecoverSync)
            peer.retained(old, state)
            peer.act { model.readBackup(session, exports.getString("test_password")) }
            val review = checkNotNull(session.review)
            check(review.candidate.bytes.contentEquals(expected) && !review.readOnly && review.baseline == null)
            check(review.revision == sample.getString("profile_sha256") && review.documentRevision == sample.getString("vault_sha256"))
            peer.retained(old, state)
            peer.adopt(session, request = null)
            check(model.profile?.bytes.contentEquals(expected) && model.canRecoverSync && Tunnel.session == null)
            check(BackupDocuments.read(resolver, uri).contentEquals(encrypted))
        } finally { check(resolver.delete(uri, null, null) == 1) }
        peer.act { model.openSync(undo = true) }
        peer.adopt(checkNotNull(model.syncSession), request = null)
        val reverted = checkNotNull(model.profile)
        check(reverted.bytes.contentEquals(first) && reverted.sourceId == old.sourceId && !model.canRecoverSync)
        check(peer.managed.readBytes().contentEquals(first) && peer.calls == calls)
        peer.retained(reverted, state)
        Log.i("ClashNextVPN", "desktop backup $host: JNI, byte-exact review, checkpoint isolation and offline undo passed")
    }
}

private fun backupValues() = ContentValues().apply {
    put(MediaStore.MediaColumns.DISPLAY_NAME, "${UUID.randomUUID()}.cns")
    put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/")
    put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream")
    put(MediaStore.MediaColumns.IS_PENDING, 1)
}

private fun Instrumentation.exerciseDocuments(root: File, first: ByteArray, second: ByteArray) {
    val client = SyncPeer(this, File(root, "document"), false, first)
    val writer = SyncPeer(this, File(root, "export"), false, second)
    val model = client.model
    val original = checkNotNull(model.profile)
    val state = checkpoint(false, 1, first)
    client.cancel(client.exchange(SyncOperation.Push, first, null, "pushed", next = state))
    val calls = client.calls
    val password = "test-$MARKER"
    val resolver = targetContext.contentResolver
    val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, backupValues()))
    fun open(): SyncSession {
        client.act { model.openBackup(checkNotNull(model.backupTicket()), BackupTarget.Restore(uri)) }
        return checkNotNull(model.syncSession)
    }
    fun write(data: ByteArray) = checkNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(data) }
    fun review(): SyncSession {
        val session = open()
        client.act { model.readBackup(session, password) }
        val review = checkNotNull(session.review)
        check(review.candidate.bytes.contentEquals(second) && !review.readOnly && review.baseline == null)
        check(review.documentRevision != null && MARKER !in review.source && uri.toString() !in review.source)
        check(review.diff?.getString("new_mode") == "global" && model.connectableProfile == null)
        check(model.syncSession === session && review.candidate.managedRevision == original.managedRevision)
        return session
    }
    var removedFromProvider = false
    try {
        var pending: BackupExport? = null
        val from = writer.model
        writer.act { from.openBackup(checkNotNull(from.backupTicket()), BackupTarget.Export) }
        writer.act { from.prepareBackup(checkNotNull(from.syncSession), password) { pending = it } }
        val export = checkNotNull(pending)
        check(from.syncSession == null && from.canOpenSync)
        fun rejectedExport() {
            writer.act { from.saveBackup(export, uri) }
            check("未写入备份" in from.feedback && from.canOpenSync && !from.canRecoverSync)
            check(checkNotNull(resolver.openFileDescriptor(uri, "r")).use { it.statSize } == 0L)
        }
        writer.managed.writeBytes(first)
        rejectedExport()
        check(writer.managed.readBytes().contentEquals(first))
        writer.managed.writeBytes(second)
        val preferences = RuntimePreferences(writer.root)
        preferences.saveTakeover(false)
        rejectedExport()
        check(!preferences.localOnly())
        preferences.saveTakeover(true)
        writer.act { from.saveBackup(export, uri) }
        check("已新建并回读" in from.feedback)
        val vault = BackupDocuments.read(resolver, uri)
        check(vault.contentEquals(export.vault) && vault.copyOfRange(0, 4).decodeToString() == "CNS1")
        check(!vault.contentEquals(second) && !writer.model.canRecoverSync)
        val different = checkNotNull(BackupDocuments.transform(second, password, restore = false))
        check(!different.contentEquals(vault))
        write(different)
        writer.act { from.saveBackup(export, uri) }
        check("无法确认保存" in from.feedback && BackupDocuments.read(resolver, uri).contentEquals(different))
        write(vault)
        val bad = open()
        client.act { model.readBackup(bad, "wrong") }
        check(bad.review == null && "无法验证备份" in bad.message)
        val corrupt = vault.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        write(corrupt)
        client.act { model.readBackup(bad, password) }
        check(bad.review == null && MARKER !in bad.message)
        client.cancel(bad)
        write(vault)
        val cancelled = review()
        client.cancel(cancelled)
        client.retained(original, state)
        val changed = review()
        write(different)
        client.adopt(changed, request = null)
        client.retained(original, state)
        check(model.syncSession == null && !model.canRecoverSync)
        val edited = review()
        client.managed.writeBytes(second)
        client.adopt(edited, request = null)
        client.retained(original, state)
        client.managed.writeBytes(first)
        val accepted = review()
        client.adopt(accepted, request = null)
        val current = checkNotNull(model.profile)
        check(current.bytes.contentEquals(second) && model.canRecoverSync && model.syncSession == null)
        client.retained(current, state)
        val removed = review()
        check(resolver.delete(uri, null, null) == 1)
        removedFromProvider = true
        client.adopt(removed, request = null)
        check(removed.review == null && model.canRecoverSync)
        client.retained(current, state)
        client.cancel(removed)
        client.act { model.openSync(undo = true) }
        client.adopt(checkNotNull(model.syncSession), request = null)
        val restored = checkNotNull(model.profile)
        check(restored.bytes.contentEquals(first) && restored.sourceId == original.sourceId)
        check(!model.canRecoverSync && client.calls == calls && writer.calls == 0)
        check(client.managed.readBytes().contentEquals(first) && Tunnel.session == null)
        client.retained(restored, state)
        check(BackupDocuments.transform("secret: test-only".encodeToByteArray(), password, false) == null)
        check(BackupDocuments.transform(first, "a".repeat(1025), false) == null)
        check(BackupDocuments.transform(ByteArray(LIMIT + 62), password, true) == null)
        Log.i("ClashNextVPN", "profile documents: JNI, MediaStore create, readback, no overwrite, authentication, re-encryption refusal, removed file, managed source and offline undo verified")
        Log.i("ClashNextVPN", "profile export: changed source and takeover left the destination empty; restored inputs saved and read back")
    } finally { if (!removedFromProvider) resolver.delete(uri, null, null) }
}

private val SyncSession.preferences get() = document as PreferenceDocument

// Copy the entire isolated client, including any in-flight staging file. Only the
// directory identity changes; returning the original must preserve offline undo.
private fun withFolderCopy(root: File, test: (swap: () -> Unit) -> Unit) {
    val original = File(root.parentFile, UUID.randomUUID().toString())
    try {
        test {
            check(root.renameTo(original))
            check(original.copyRecursively(root))
        }
        check(original.isDirectory)
    } finally {
        if (original.isDirectory) {
            check(root.deleteRecursively())
            check(original.renameTo(root))
        }
    }
}

internal fun Instrumentation.exercisePreferenceDocuments() {
    check(NativeProfile.syncPreferences(ByteArray(0)) == null && NativeProfile.syncPreferences(ByteArray(65537)) == null)
    for (s3 in listOf(false, true)) exercisePreferenceCloud(s3)
    val root = File(targetContext.cacheDir, UUID.randomUUID().toString())
    val yaml = "mode: rule\nrules: ['MATCH,DIRECT']\n".encodeToByteArray()
    val client = SyncPeer(this, root, false, yaml)
    val model = client.model
    val original = checkNotNull(model.profile)
    val state = checkpoint(false, 1, yaml)
    client.cancel(client.exchange(SyncOperation.Push, yaml, null, "pushed", next = state))
    val calls = client.calls
    val settings = File(root, "runtime-settings.json")
    val choices = File(root, "selections-${original.sourceId}.json").apply { writeText("{}") }
    val mode = PortablePreference.Mode
    val dns = PortablePreference.DnsIPv6
    val resolver = targetContext.contentResolver
    val password = "fixtureonly"
    val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, backupValues()))
    var removed = false
    fun open(source: Uri? = null, undo: Boolean = false): SyncSession {
        client.act { model.openPreferences(checkNotNull(model.preferenceTicket()), source, undo) }
        val session = checkNotNull(model.syncSession)
        check(model.connectableProfile == null && session.preferences.before != null)
        if (!undo) check(session.preferences.selected.isEmpty() && session.preferences.review == null)
        return session
    }
    fun submit(session: SyncSession, key: String = password) = client.act {
        model.submitPreferences(session, key) { error("Unexpected export") }
    }
    fun select(session: SyncSession, vararg keys: PortablePreference) = client.act {
        for (key in keys) session.preferences.toggle(key, true)
    }
    fun review(vararg keys: PortablePreference): SyncSession {
        val session = open(uri)
        select(session, *keys)
        submit(session)
        check(checkNotNull(session.preferences.review).selected == keys.toSet())
        return session
    }
    fun adopt(session: SyncSession, review: PreferenceReview = checkNotNull(session.preferences.review)) =
        client.act { model.confirmPreferences(session, review) }
    fun replace(bytes: ByteArray) = checkNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(bytes) }
    fun isolated() {
        client.retained(original, state)
        check(client.managed.readBytes().contentEquals(yaml) && choices.readText() == "{}" && client.calls == calls)
        check(!model.canRecoverSync && model.localOnly && Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline)
    }
    try {
        val values = """{"mode":"global","dns.ipv6":false,"mixed-port":20123,"dns.listen":"127.0.0.1:1055"}"""
        settings.writeText(values)
        val from = open()
        submit(from)
        select(from, PortablePreference.NetworkIPv6)
        check(from.preferences.selected.isEmpty() && model.syncSession === from)
        select(from, mode, dns)
        var pending: PreferenceExport? = null
        client.act { model.submitPreferences(from, password) { pending = it } }
        val export = checkNotNull(pending)
        check(model.syncSession == null && model.canOpenSync)
        withFolderCopy(root) { swap ->
            swap()
            client.act { model.savePreferences(export, uri) }
            check("未写入" in model.feedback && settings.readText() == values)
            check(checkNotNull(resolver.openFileDescriptor(uri, "r")).use { it.statSize } == 0L)
        }
        client.act { model.savePreferences(export, uri) }
        check("已新建并回读" in model.feedback && settings.readText() == values)
        val vault = BackupDocuments.read(resolver, uri, BackupDocuments.MAX_PREFERENCES)
        check(vault.contentEquals(export.vault) && vault.decodeToString(0, 4) == "CNS1")
        val decoded = JSONObject(checkNotNull(BackupDocuments.preferences(vault, setOf(mode, dns), password, true)).decodeToString())
        check(decoded.length() == 2 && decoded.get("mode") == "global" && decoded.get("dns.ipv6") == false)
        check(BackupDocuments.transform(vault, password, true) == null)
        val profileVault = checkNotNull(BackupDocuments.transform(yaml, password, false))
        check(BackupDocuments.preferences(profileVault, setOf(mode), password, true) == null)
        val key = password.encodeToByteArray()
        val keys = """["mode"]""".encodeToByteArray()
        for (invalid in listOf("[]", """["mode","mode"]""", """["mixed-port"]""", " ".repeat(513))) {
            check(NativeProfile.preferencesBackup(false, values.encodeToByteArray(), invalid.encodeToByteArray(), key) == null)
        }
        check(NativeProfile.preferencesBackup(true, ByteArray(65621), keys, key) == null)
        check(NativeProfile.preferencesBackup(false, ByteArray(65537), keys, key) == null)
        check(BackupDocuments.encryptPreferences(export.before.value, setOf(mode), "界".repeat(342)) == null)
        val different = checkNotNull(BackupDocuments.encryptPreferences(export.before.value, setOf(mode, dns), password))
        check(!different.contentEquals(vault))
        replace(different)
        client.act { model.savePreferences(export, uri) }
        check("无法确认" in model.feedback && BackupDocuments.read(resolver, uri).contentEquals(different))
        replace(vault)
        val bad = open(uri)
        submit(bad)
        check(bad.preferences.review == null && bad.preferences.selected.isEmpty())
        select(bad, mode)
        submit(bad, "wrong")
        check(bad.preferences.review == null && "无法验证偏好" in bad.message)
        select(bad, PortablePreference.NetworkIPv6)
        submit(bad)
        check(bad.preferences.review == null && "无法验证偏好" in bad.message)
        client.cancel(bad)
        check(settings.delete())
        val first = review(dns)
        withFolderCopy(root) { swap ->
            swap()
            adopt(first)
            check(!settings.exists() && !model.canUndoPreferences && model.syncSession == null)
        }
        val absent = review(dns)
        check(checkNotNull(absent.preferences.review).edit.after.value.ipv6 == false)
        settings.writeText("{}")
        adopt(absent)
        check(settings.readText() == "{}" && !model.canUndoPreferences && model.syncSession == null)
        check(settings.delete())
        adopt(review(dns))
        check(JSONObject(settings.readText()).get("dns.ipv6") == false)
        val remove = open(undo = true)
        withFolderCopy(root) { swap ->
            swap()
            adopt(remove)
            check(model.canUndoPreferences && model.syncSession == null && JSONObject(settings.readText()).get("dns.ipv6") == false)
        }
        adopt(open(undo = true))
        check(!settings.exists() && !model.canUndoPreferences)

        val local = """{"mixed-port":21879,"ipv6":true,"dns.ipv6":true,"mode":"rule"}"""
        settings.writeText(local)
        val cancelled = review(mode)
        val stale = checkNotNull(cancelled.preferences.review)
        client.cancel(cancelled)
        val changed = review(mode)
        adopt(changed, stale)
        check(model.syncSession === changed && cancelled.preferences.review == null)
        replace(different)
        adopt(changed)
        check(settings.readText() == local && !model.canUndoPreferences && model.syncSession == null)
        val modified = review(mode)
        client.managed.writeText("# another writer\n" + yaml.decodeToString())
        adopt(modified)
        check(settings.readText() == local && !model.canUndoPreferences && model.syncSession == null)
        client.managed.writeBytes(yaml)
        val external = review(mode)
        val newer = local.replace("21879", "21880")
        settings.writeText(newer)
        adopt(external)
        check(settings.readText() == newer && !model.canUndoPreferences && model.syncSession == null)
        settings.writeText(local)
        val moved = review(mode)
        val previous = checkNotNull(moved.preferences.before)
        val preferences = RuntimePreferences(root)
        withFolderCopy(root) { swap ->
            swap()
            adopt(moved)
            check(settings.readText() == local && !model.canUndoPreferences && model.syncSession == null)
            val fresh = preferences.snapshot(previous)
            check(fresh !== previous && fresh.value == previous.value && preferences.snapshot(fresh) === fresh)
        }
        val accepted = review(mode)
        val edit = checkNotNull(accepted.preferences.review).edit
        check(edit.before.value.routingMode == "rule" && edit.after.value == edit.before.value.copy(routingMode = "global"))
        withFolderCopy(root) { swap ->
            val failure = runCatching {
                kotlinx.coroutines.runBlocking {
                    preferences.publishPortable(original, edit, false, swap, {}) { error("Published into a replacement") }
                }
            }.exceptionOrNull()
            check(failure is SettingsConflict && settings.readText() == local)
            val copy = checkNotNull(root.listFiles()).single { it.name.startsWith("runtime-") && it.extension == "tmp" }
            check(copy.readBytes().contentEquals(edit.after.data))
        }
        check(checkNotNull(root.list()).none { it.startsWith("runtime-") && it.endsWith(".tmp") })
        adopt(accepted)
        val applied = settings.readText()
        check(RuntimePreferences(root).snapshot().value == edit.after.value && model.runtimeSettings == edit.after.value)
        check(JSONObject(applied).length() == 4 && model.canUndoPreferences && model.syncSession == null)
        check(BackupDocuments.read(resolver, uri).contentEquals(different))
        check(resolver.delete(uri, null, null) == 1)
        removed = true
        isolated()
        val undo = open(undo = true)
        settings.writeText(newer)
        adopt(undo)
        check(settings.readText() == newer && model.canUndoPreferences && model.syncSession == null)
        settings.writeText(applied)
        val offline = open(undo = true)
        withFolderCopy(root) { swap ->
            swap()
            adopt(offline)
            check(settings.readText() == applied && model.canUndoPreferences && model.syncSession == null)
        }
        adopt(open(undo = true))
        check(!model.canUndoPreferences && RuntimePreferences(root).snapshot().value == edit.before.value)
        Log.i("ClashNextVPN", "preference folder files: export, first save, replacement, staged copy and both offline undo paths verified")
        isolated()
        check(root.walkTopDown().filter { it.isFile }.none { password in it.readText() })

        val desktop = context.assets.open("preferences.json").bufferedReader(Charsets.UTF_8).use { JSONObject(it.readText()) }
        val samples = desktop.getJSONObject("samples")
        fun exported(host: String): ByteArray {
            val sample = samples.getJSONObject(host)
            val raw = sample.getJSONArray("vault")
            return ByteArray(raw.length()) { raw.getInt(it).toByte() }.also {
                check(syncRevision(it).equals(sample.getString("vault_sha256"), ignoreCase = true))
            }
        }
        for ((host, peer) in listOf("Windows" to "Linux", "Linux" to "Windows")) {
            val selected = samples.getJSONObject(host).getJSONObject("selected")
            val aaaa = selected.getBoolean("dns.ipv6")
            check(selected.getBoolean("ipv6") != aaaa)
            settings.writeText("""{"mode":"direct","ipv6":$aaaa,"mixed-port":21879}""")
            val baseline = RuntimePreferences(root).snapshot().value
            val media = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, backupValues()))
            val ciphertext = exported(host)
            fun writeMedia(data: ByteArray) = checkNotNull(resolver.openOutputStream(media, "wt")).use { it.write(data) }
            fun preview(): SyncSession {
                val pending = open(media)
                select(pending, dns)
                submit(pending, desktop.getString("test_password"))
                val next = checkNotNull(pending.preferences.review).edit
                check(next.before.value == baseline && next.after.value == baseline.copy(ipv6 = aaaa))
                return pending
            }
            try {
                writeMedia(ciphertext)
                val old = preview()
                writeMedia(exported(peer))
                adopt(old)
                check(!model.canUndoPreferences && model.syncSession == null && RuntimePreferences(root).snapshot().value == baseline)
                writeMedia(ciphertext)
                adopt(preview())
                check(model.canUndoPreferences && model.runtimeSettings == baseline.copy(ipv6 = aaaa))
                check(RuntimePreferences(root).snapshot().value == model.runtimeSettings)
                check(BackupDocuments.read(resolver, media).contentEquals(ciphertext))
            } finally { check(resolver.delete(media, null, null) == 1) }
            // Do not return the source fixture. Re-export the adopted DNS value and
            // this device's distinct mode through the normal new-document path.
            val outbound = open()
            select(outbound, mode, dns)
            var response: PreferenceExport? = null
            client.act { model.submitPreferences(outbound, desktop.getString("test_password")) { response = it } }
            val output = checkNotNull(response)
            val destination = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, backupValues()))
            try {
                client.act { model.savePreferences(output, destination) }
                check("已新建并回读" in model.feedback && model.canUndoPreferences)
                val returned = BackupDocuments.read(resolver, destination, BackupDocuments.MAX_PREFERENCES)
                check(returned.contentEquals(output.vault) && !returned.contentEquals(ciphertext))
                val roundtrip = File(targetContext.filesDir, "return-$host.cns")
                check(roundtrip.createNewFile())
                roundtrip.writeBytes(returned)
                Log.i("ClashNextVPN", "preference return $host: ${syncRevision(returned)}")
            } finally { check(resolver.delete(destination, null, null) == 1) }
            adopt(open(undo = true))
            check(!model.canUndoPreferences && model.runtimeSettings == baseline && RuntimePreferences(root).snapshot().value == baseline)
            isolated()
            Log.i("ClashNextVPN", "desktop preferences $host: MediaStore, swapped object rejected, DNS only, offline undo verified")
        }

        // The inspector picks this synthetic file through DocumentsUI, not an injected URI.
        val fixture = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, backupValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "prefs.cns")
        }))
        try {
            checkNotNull(resolver.openOutputStream(fixture, "w")).use { it.write(vault) }
            check(resolver.update(fixture, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null) == 1)
        } catch (failure: Exception) {
            resolver.delete(fixture, null, null)
            throw failure
        }
        Log.i("ClashNextVPN", "preference documents: JNI, MediaStore, explicit false, mode-only import, preserved ports and IPv6, type isolation, stale files, offline undo verified")
    } finally {
        if (!removed) resolver.delete(uri, null, null)
        root.deleteRecursively()
    }
}

private fun Instrumentation.exercisePreferenceCloud(s3: Boolean) {
    val provider = if (s3) "S3" else "WebDAV"
    val target = syncRequest(s3).apply {
        if (s3) put("key", "private-preferences.cns") else put("endpoint", "https://storage.example/private-preferences.cns")
    }
    // This call is always the real JNI entry, even when the HTTPS service below is unavailable.
    val unsafe = JSONObject().put("storage", syncRequest(s3).put("action", "pull").put("endpoint",
        if (s3) "http://127.0.0.1:1" else "http://127.0.0.1:1/private-preferences.cns"))
        .put("selection", org.json.JSONArray(listOf("mode"))).put("local", "{}").put("context", "0".repeat(64))
    val rejected = checkNotNull(NativeProfile.syncPreferences(unsafe.toString().encodeToByteArray())).decodeToString()
    val error = JSONObject(rejected)
    check(error.get("error") == "invalid sync endpoint or option" && !error.has("status") && MARKER !in rejected)
    Log.i("ClashNextVPN", "preference JNI $provider: unsafe endpoint rejected before transport")

    val root = File(targetContext.cacheDir, UUID.randomUUID().toString())
    val yaml = "mode: rule\nrules: ['MATCH,DIRECT']\n".encodeToByteArray()
    val token = "a".repeat(64)
    var response = JSONObject()
    var during: () -> Unit = {}
    var requests = 0
    var sent: ByteArray? = null
    var reviewed = ""
    var local = JSONObject()
    var operation = SyncOperation.Pull
    // Exercise the real inspector, form, runtime composition, atomic readback and undo. Only the
    // HTTPS result is supplied at the transport boundary. Never put a credential in diagnostics.
    val client = SyncPeer(this, root, s3, yaml) { data ->
        sent = data
        val request = JSONObject(data.decodeToString())
        val storage = request.getJSONObject("storage")
        check(storage.remove("action") == operation.wire && storage.length() == target.length())
        check(target.keys().asSequence().all { target.get(it) == storage.get(it) })
        check(request.getString("context").matches(Regex("[0-9a-f]{64}")))
        val selection = request.getJSONArray("selection")
        check(selection.length() == 2 && selection.get(0) == "mode" && selection.get(1) == "dns.ipv6")
        val explicit = JSONObject(request.get("local") as String)
        check(explicit.length() == local.length() && local.keys().asSequence().all { explicit.get(it) == local.get(it) })
        val expected = request.remove("expect_revision")
        check(request.length() == 4)
        val digest = syncRevision(request.toString().encodeToByteArray())
        if (expected == null) reviewed = digest else check(expected == token && reviewed == digest)
        during()
        requests++
        response.toString().encodeToByteArray()
    }
    val model = client.model
    val original = checkNotNull(model.profile)
    val checkpoint = checkpoint(s3, 1, yaml)
    val settings = File(root, "runtime-settings.json")
    val choices = File(root, "selections-${original.sourceId}.json")
    val fields = listOf(PortablePreference.Mode, PortablePreference.DnsIPv6)
    val remote = JSONObject("""{"mode":"global","dns.ipv6":false}""")
    fun open(op: SyncOperation = SyncOperation.Pull): SyncSession {
        operation = op
        client.act { model.openPreferences(checkNotNull(model.preferenceTicket()), remote = op) }
        val session = checkNotNull(model.syncSession)
        val form = checkNotNull(session.preferenceFields)
        check(!form.ready && form["endpoint"].isEmpty() && form["key"].isEmpty())
        client.act {
            for (field in fields) session.preferences.toggle(field, true)
            form.provider(s3)
            form.addressing(s3)
            for (name in listOf("endpoint", "region", "bucket", "key", "username", "secret", "password")) {
                if (target.has(name)) form.edit(name, target.getString(name))
            }
        }
        check(form.ready && model.connectableProfile == null)
        return session
    }
    fun read(op: SyncOperation = SyncOperation.Pull, prior: JSONObject = JSONObject()): SyncSession {
        val session = open(op)
        val before = if (op == SyncOperation.Push) prior else local
        val selected = if (op == SyncOperation.Push) local else remote
        response = JSONObject().put("status", "preview").put("applied", false).put("revision", token)
            .put("before", before).put("selected", selected).put("changed", before !== selected)
        val count = requests
        client.act { model.syncPreferences(session) }
        val preview = checkNotNull(session.preferences.preview)
        check(requests == count + 1 && checkNotNull(sent).all { it == 0.toByte() })
        check(preview.target.startsWith(provider) && "storage.example" !in preview.target &&
            "private-preferences" !in preview.target && MARKER !in preview.target)
        return session
    }
    fun confirm(session: SyncSession, status: String = "pulled", expectedCalls: Int = 1,
                selected: JSONObject = remote, change: JSONObject.() -> Unit = {}) {
        val preview = checkNotNull(session.preferences.preview)
        val count = requests
        response = JSONObject().put("status", status).put("selected", selected).put("applied", false).apply(change)
        client.act { model.syncPreferences(session, preview) }
        during = {}
        check(requests == count + expectedCalls && checkNotNull(sent).all { it == 0.toByte() })
        check(model.syncSession == null && session.preferences.preview == null && session.preferences.review == null)
        check(session.retry == null && session.conflict == null && checkNotNull(session.preferenceFields).request().let {
            !it.has("username") && !it.has("password") && !it.has("secret")
        })
        check(MARKER !in model.feedback && MARKER !in session.message)
        client.act { model.syncPreferences(session, preview) }
        check(requests == count + expectedCalls)
    }
    fun undo() {
        val count = requests
        client.act { model.openPreferences(checkNotNull(model.preferenceTicket()), undo = true) }
        val session = checkNotNull(model.syncSession)
        client.act { model.confirmPreferences(session, checkNotNull(session.preferences.review)) }
        check(!model.canUndoPreferences && requests == count && model.syncSession == null)
    }
    try {
        client.cancel(client.exchange(SyncOperation.Push, yaml, null, "pushed", next = checkpoint))
        choices.writeText("{}")
        val missing = read()
        settings.writeText("{}")
        confirm(missing, expectedCalls = 0)
        check(settings.readText() == "{}" && !model.canUndoPreferences && settings.delete())
        confirm(read())
        check(model.runtimeSettings?.ipv6 == false && model.runtimeSettings?.routingMode == "global")
        undo()
        check(!settings.exists())

        val originalSettings = """{"mixed-port":20123,"ipv6":true,"dns.ipv6":true}"""
        settings.writeText(originalSettings)
        local = JSONObject().put("dns.ipv6", true)
        for (name in listOf(if (s3) "key" else "endpoint", "username")) {
            val session = read()
            val approved = checkNotNull(session.preferences.preview)
            val form = checkNotNull(session.preferenceFields)
            val count = requests
            client.act {
                form.edit(name, "changed")
                check(!form.ready && form["secret"].isEmpty() && form["password"].isEmpty())
                for (key in listOf(name, "username", "secret", "password")) form.edit(key, target.getString(key))
                model.syncPreferences(session, approved)
            }
            check(form.ready && requests == count && session.preferences.preview == null && session.preferences.review == null)
            client.cancel(session)
            check(!form.ready)
        }
        val moved = read()
        withFolderCopy(root) { swap ->
            swap()
            confirm(moved, expectedCalls = 0)
            check(settings.readText() == originalSettings && !model.canUndoPreferences)
        }
        val inFlight = read()
        withFolderCopy(root) { swap ->
            during = swap
            confirm(inFlight)
            check(settings.readText() == originalSettings && !model.canUndoPreferences)
        }
        val stale = read()
        client.managed.writeBytes(yaml + "# changed\n".encodeToByteArray())
        confirm(stale, expectedCalls = 0)
        client.managed.writeBytes(yaml)
        val switched = read()
        client.act { Tunnel.finish(checkNotNull(Tunnel.begin(original, local = true)), "") }
        confirm(switched, expectedCalls = 0)
        during = { runOnMainSync { model.cancelSync(checkNotNull(model.syncSession)) } }
        val cancelled = open()
        response = JSONObject().put("status", "preview").put("revision", token).put("applied", false)
            .put("before", local).put("selected", remote).put("changed", true)
        val count = requests
        client.act { model.syncPreferences(cancelled) }
        during = {}
        check(requests == count + 1 && model.syncSession == null && cancelled.preferences.preview == null)
        check(!checkNotNull(cancelled.preferenceFields).ready && cancelled.preferences.review == null)
        for (invalid in listOf("before", "selection", "unknown", "null", "mode", "changed", "token")) {
            val session = open()
            response = JSONObject().put("status", "preview").put("revision", token).put("applied", false)
                .put("before", local).put("selected", JSONObject(remote.toString())).put("changed", true)
            val values = response.getJSONObject("selected")
            when (invalid) {
                "before" -> response.put("before", JSONObject().put("dns.ipv6", false))
                "selection" -> values.put("ipv6", false)
                "unknown" -> values.put("other", MARKER)
                "null" -> values.put("dns.ipv6", JSONObject.NULL)
                "mode" -> values.put("mode", "automatic")
                "changed" -> response.put("changed", false)
                "token" -> response.put("revision", "G".repeat(64))
            }
            val start = requests
            client.act { model.syncPreferences(session) }
            check(requests == start + 1 && model.syncSession == null && session.preferences.preview == null)
            check(session.preferences.review == null && !checkNotNull(session.preferenceFields).ready)
            check(!model.canUndoPreferences && settings.readText() == originalSettings && MARKER !in model.feedback)
        }
        Log.i("ClashNextVPN", "preference projection $provider: invalid preimage, keys, null, mode, changed and revision rejected")
        val concurrent = read()
        during = { settings.writeText("{}") }
        confirm(concurrent)
        check(settings.readText() == "{}" && !model.canUndoPreferences)
        settings.writeText(originalSettings)
        confirm(read(), selected = JSONObject().put("mode", "direct").put("dns.ipv6", false))
        confirm(read(), selected = JSONObject(remote.toString()).put("unexpected", true))
        confirm(read()) { put("applied", true) }
        confirm(read()) { put("error", MARKER) }
        confirm(read(), "conflict")
        check(settings.readText() == originalSettings && !model.canUndoPreferences)
        val accepted = read()
        check(settings.readText() == originalSettings && !model.canUndoPreferences)
        confirm(accepted)
        val applied = settings.readText()
        val after = RuntimePreferences(root).snapshot().value
        check(after == model.runtimeSettings && after.routingMode == "global" && after.ipv6 == false &&
            after.networkIPv6 == true && after.overrides[RuntimeField.Port] == "20123" && model.canUndoPreferences)
        local = remote
        val denied = open()
        response = JSONObject().put("error", MARKER).put("code", "access_denied")
        val priorReads = requests
        client.act { model.syncPreferences(denied) }
        check(requests == priorReads + 1 && model.syncSession == null && denied.preferences.preview == null &&
            !checkNotNull(denied.preferenceFields).ready && denied.retry == null && "拒绝访问" in model.feedback &&
            settings.readText() == applied && model.canUndoPreferences)
        val same = read(SyncOperation.Push, local)
        val noChange = checkNotNull(same.preferences.preview)
        val reads = requests
        client.act { model.syncPreferences(same, noChange) }
        check(!noChange.changed && requests == reads && !checkNotNull(same.preferenceFields).ready)
        client.cancel(same)
        val oldPush = read(SyncOperation.Push)
        withFolderCopy(root) { swap ->
            swap()
            confirm(oldPush, "pushed", expectedCalls = 0)
            check("重新打开" in model.feedback && settings.readText() == applied)
        }
        val sending = read(SyncOperation.Push)
        withFolderCopy(root) { swap ->
            during = swap
            confirm(sending, "pushed")
            check("可能已写入" in model.feedback && settings.readText() == applied && model.canUndoPreferences)
        }
        Log.i("ClashNextVPN", "preference folder $provider: replaced before and during pull and push, uncertain receipt preserved")
        confirm(read(SyncOperation.Push), "pushed")
        check("已推送并回读" in model.feedback)
        confirm(read(SyncOperation.Push), "unchanged")
        check("未写入远端" in model.feedback)
        confirm(read(SyncOperation.Push), "pushed") { put("error", MARKER).put("code", "access_denied") }
        check("拒绝访问" in model.feedback && "重新" in model.feedback)
        confirm(read(SyncOperation.Push), "conflict")
        check("可能已写入" in model.feedback && "重新审阅" in model.feedback)
        check(settings.readText() == applied && model.canUndoPreferences)
        undo()
        check(JSONObject(settings.readText()).length() == 3 && model.runtimeSettings?.routingMode == null &&
            model.runtimeSettings?.ipv6 == true && model.runtimeSettings?.networkIPv6 == true)
        check(client.calls == 1 && client.managed.readBytes().contentEquals(yaml) && choices.readText() == "{}")
        client.retained(original, checkpoint)
        check(Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline && !model.canRecoverSync)
        check(root.walkTopDown().filter { it.isFile }.none { MARKER in it.readText() || MARKER in it.path })
        Log.i("ClashNextVPN", "preference cloud $provider: selective pull, push, stale target/account/session/source/settings, denial, readback, checkpoint isolation and offline undo verified")
    } finally { root.deleteRecursively() }
}

internal fun Instrumentation.exerciseProfileSync() {
    val root = File(targetContext.cacheDir, UUID.randomUUID().toString())
    check(root.mkdir())
    val yaml = """
        mode: rule
        dns: {enable: true, nameserver: ['127.0.0.1'], direct-nameserver: ['127.0.0.1']}
        proxy-groups: [{name: Choice, type: select, proxies: [REJECT, DIRECT]}]
        rules: ['MATCH,Choice']
    """.trimIndent()
    val first = yaml.encodeToByteArray()
    val second = yaml.replace("mode: rule", "mode: global").encodeToByteArray()
    val third = "# new remote\n$yaml".encodeToByteArray()
    try {
        // Exercise the real JNI entry. Even a regression can only reach loopback.
        val unsafe = File(root, "unsafe")
        check(unsafe.mkdir())
        val file = File(unsafe, "profile.yaml")
        val input = syncRequest(false).put("action", "push").put("endpoint", "https://127.0.0.1:1/profile.cns")
            .toString().encodeToByteArray()
        for (field in listOf(
            "password: $MARKER",
            "proxies: [{name: edge, type: http, server: edge.test, port: 80, interface-name: $MARKER}]",
            "proxies: [{name: edge, type: snell, server: edge.test, port: 443, psk: $MARKER}]"
        )) {
            val original = "$field\n$yaml"
            file.writeText(original)
            val rejection = checkNotNull(NativeProfile.syncProfile(unsafe.path.encodeToByteArray(), input)).decodeToString()
            check(JSONObject(rejection).getString("error").contains("invalid profile") && MARKER !in rejection)
            check(file.readText() == original && !File(unsafe, CHECKPOINT).exists())
        }
        check(unsafe.deleteRecursively())

        exerciseRuleReadings()
        exerciseDocuments(root, first, second)
        exerciseDesktopBackups(root, first)
        for (s3 in listOf(false, true)) {
            exerciseSyncForm(s3, root)
            val v1 = checkpoint(s3, 1, first)
            val v2 = checkpoint(s3, 2, second)
            val v3 = checkpoint(s3, 3, third)
            val a = SyncPeer(this, File(root, "a-$s3"), s3, first)
            val b = SyncPeer(this, File(root, "b-$s3"), s3, null)
            val model = b.model
            val push = a.exchange(SyncOperation.Push, first, null, "pushed", next = v1)
            a.cancel(push)
            check(a.checkpoint.readBytes().contentEquals(v1))

            val cancelled = b.exchange(SyncOperation.Pull, null, null, "pulled", first, v1)
            val oldReview = checkNotNull(cancelled.review)
            check(!oldReview.readOnly && oldReview.diff == null && MARKER !in oldReview.source)
            val destination = if (s3) "S3 / storage.example:8443" else "WebDAV / storage.example"
            check(oldReview.source.startsWith("$destination / 目标 ") && "profile.cns" !in oldReview.source)
            b.retained(null, null)
            b.cancel(cancelled)
            val failure = b.exchange(SyncOperation.Pull, null, null, "offline")
            check(failure.retry == SyncOperation.Pull && failure.review == null)
            b.retained(null, null)
            val initial = b.exchange(SyncOperation.Pull, null, null, "pulled", first, v1)
            check(initial === failure && initial.retry == null)
            b.adopt(cancelled, oldReview)
            b.adopt(initial, oldReview)
            b.retained(null, null)
            val firstRead = b.calls
            b.adopt(initial)
            check(b.calls == firstRead + 1)
            check(checkNotNull(model.profile).bytes.contentEquals(first) && !model.localOnly && a.model.localOnly)
            check(!model.canRecoverSync && a.checkpoint != b.checkpoint)
            b.act { model.saveManaged(checkNotNull(model.profile)) }
            val original = checkNotNull(model.profile)
            check(original.managedRevision != null && b.managed.readBytes().contentEquals(first))
            b.retained(original, v1)

            a.act { a.model.beginEdit() }
            a.act { a.model.updateDraft(second.decodeToString()); a.model.previewEdit() }
            a.act { a.model.resolve(checkNotNull(a.model.comparison), true) }
            a.cancel(a.exchange(SyncOperation.Push, second, v1, "pushed", next = v2))
            check(a.checkpoint.readBytes().contentEquals(v2) && a.managed.readBytes().contentEquals(first))
            b.retained(original, v1)
            fun pull() = b.exchange(SyncOperation.Pull, first, v1, "pulled", second, v2)
            val declined = pull()
            check(checkNotNull(declined.review?.diff).getString("new_mode") == "global")
            check("首处差异 / 第 1 行" in sourceRangeReading(checkNotNull(declined.review?.diff)))
            check(model.connectableProfile == null && !model.requestConsent())
            b.cancel(declined)
            b.retained(original, v1)

            val wrongTarget = pull()
            val callsBeforeSwitch = b.calls
            b.adopt(wrongTarget, request = syncRequest(s3).put("username", "different"))
            check(model.syncSession == null && b.calls == callsBeforeSwitch)
            b.retained(original, v1)
            for ((bytes, next) in listOf(second to checkpoint(s3, 3, second), third to v2)) {
                val changed = pull()
                b.answerConfirmation(bytes, next)
                b.adopt(changed)
                check(model.syncSession == null && "未采用" in model.feedback)
                b.retained(original, v1)
            }
            val unavailable = pull()
            b.answerConfirmation(null, null)
            b.adopt(unavailable)
            check(unavailable.retry == SyncOperation.Pull && unavailable.review == null && MARKER !in unavailable.message)
            b.retained(original, v1)
            val cancelledRead = pull()
            b.answerConfirmation(second, v2) { runOnMainSync { model.cancelSync(cancelledRead) } }
            b.adopt(cancelledRead)
            check(model.syncSession == null && cancelledRead.review == null)
            b.retained(original, v1)

            val staleFile = pull()
            b.managed.writeBytes(third)
            b.adopt(staleFile)
            b.retained(original, v1)
            check(b.managed.readBytes().contentEquals(third) && model.syncSession == null)
            b.managed.writeBytes(first)
            val staleState = pull()
            b.checkpoint.writeBytes(v3)
            b.adopt(staleState)
            b.retained(original, v3)
            b.checkpoint.writeBytes(v1)
            val staleSettings = pull()
            val settings = File(b.root, "runtime-settings.json")
            settings.writeText("{\"mode\":\"direct\"}")
            b.adopt(staleSettings)
            b.retained(original, v1)
            check(settings.delete())
            val altered = pull()
            checkNotNull(altered.review).candidate.bytes[0] = '#'.code.toByte()
            b.adopt(altered)
            b.retained(original, v1)
            val staleSession = pull()
            b.act {
                model.confirmSync(staleSession, checkNotNull(staleSession.review), syncRequest(s3))
                // Force a full session change before the post-I/O commit can run on main.
                val session = checkNotNull(Tunnel.begin(original, local = true))
                Tunnel.finish(session, "")
            }
            b.retained(original, v1)
            check(model.syncSession == null && model.connectableProfile === original)
            val cancelledInFlight = b.exchange(SyncOperation.Pull, first, v1, "pulled", second, v2) {
                runOnMainSync { model.cancelSync(checkNotNull(model.syncSession)) }
            }
            check(cancelledInFlight.review == null && model.syncSession == null)
            b.retained(original, v1)
            b.adopt(pull())
            val applied = checkNotNull(model.profile)
            check(applied.bytes.contentEquals(second) && model.canRecoverSync && b.managed.readBytes().contentEquals(first))
            b.retained(applied, v2)

            val refused = b.exchange(SyncOperation.Push, second, v2, "denied")
            check(model.syncSession == null && refused.retry == null && refused.review == null && model.canRecoverSync)
            check("拒绝访问" in model.feedback && MARKER !in model.feedback)
            b.retained(applied, v2)
            val expired = b.exchange(SyncOperation.Pull, second, v2, "pulled", third, v3)
            val expiredReview = checkNotNull(expired.review)
            b.answerConfirmation(null, null, denied = true)
            b.adopt(expired)
            check(model.syncSession == null && expired.review == null && expired.retry == null && model.canRecoverSync)
            check("拒绝访问" in model.feedback && MARKER !in model.feedback)
            val deniedCalls = b.calls
            b.adopt(expired, expiredReview)
            check(b.calls == deniedCalls && b.managed.readBytes().contentEquals(first))
            b.retained(applied, v2)
            Log.i("ClashNextVPN", "storage denial ${if (s3) "S3" else "WebDAV"}: push and confirmation revoked, previous copy preserved")
            val unsafeRuntime = "allow-lan: true\n$yaml".encodeToByteArray()
            val blocked = b.exchange(SyncOperation.Pull, second, v2, "pulled", unsafeRuntime, checkpoint(s3, 3, unsafeRuntime))
            check(blocked.review == null && blocked.message == LAN_WARNING && model.canRecoverSync)
            b.cancel(blocked)
            b.retained(applied, v2)
            val newer = b.exchange(SyncOperation.Pull, second, v2, "pulled", third, v3)
            b.answerConfirmation(first, v1)
            b.adopt(newer)
            b.retained(applied, v2)
            check(model.canRecoverSync && model.syncSession == null)
            val calls = b.calls
            b.act { model.openSync(undo = true) }
            b.cancel(checkNotNull(model.syncSession))
            b.retained(applied, v2)
            b.act { model.openSync(undo = true) }
            val undo = checkNotNull(model.syncSession)
            check(checkNotNull(undo.review?.diff).getString("new_mode") == "rule")
            check("原文有变更 / 4 → 4 行" in sourceRangeReading(checkNotNull(undo.review?.diff)))
            b.adopt(undo)
            val restored = checkNotNull(model.profile)
            check(b.calls == calls && restored.bytes.contentEquals(first) && restored.sourceId == original.sourceId)
            check(!model.canRecoverSync && Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline)
            b.retained(restored, v2)
            val localEdit = b.exchange(SyncOperation.Status, first, v2, "local_changed")
            check(localEdit.message.contains("本地版本有变更"))
            val conflict = b.exchange(SyncOperation.Pull, first, v2, "conflict", third)
            check(conflict.conflict != null && conflict.review == null)
            b.retained(restored, v2)
            val compare = b.exchange(SyncOperation.Compare, null, null, "pulled", third, v3)
            val readOnly = checkNotNull(compare.review)
            check(readOnly.readOnly && readOnly.candidate.bytes.contentEquals(third) && readOnly.diff != null)
            check("原范围 / 0 行（插入）" in sourceRangeReading(checkNotNull(readOnly.diff)))
            b.adopt(compare)
            b.retained(restored, v2)
            b.cancel(compare)
            check(a.checkpoint.readBytes().contentEquals(v2) && checkNotNull(a.model.profile).bytes.contentEquals(second))
            // A completed upload cannot publish its old snapshot over a concurrent local baseline.
            val selected = checkNotNull(a.model.profile)
            a.exchange(SyncOperation.Push, second, v2, "unchanged", next = v2) { a.checkpoint.writeBytes(v3) }
            a.retained(selected, v3)
            check(a.model.syncSession == null)
            check(root.walkTopDown().filter { it.isFile }.none { MARKER in it.readText() || MARKER in it.path })
        }
        Log.i("ClashNextVPN", "profile sync review: WebDAV/S3 isolated clients, destination, tag, bytes, failed and cancelled recheck, stale confirmation, offline undo, conflict comparison, retry, privacy, account edits, object edits and four rule outcomes verified")
    } finally { root.deleteRecursively() }
}
