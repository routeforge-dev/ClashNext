package zone.routeforge.clashnext.android

import android.content.ContentResolver
import android.net.Uri
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import android.system.Os
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext
import org.json.JSONArray
import org.json.JSONObject

// A document picker can pause the host. Never take credentials or a live sync
// authorization across it, and never apply its result to a replacement profile.
internal class BackupTicket(val original: Profile?, val local: Boolean, val generation: Long) {
    fun matches(inspector: ProfileInspector) = inspector.supportsProfileSync && matchesPreferences(inspector)
    fun matchesPreferences(inspector: ProfileInspector) = inspector.canOpenPreferences && inspector.profile === original &&
        inspector.localOnly == local && Tunnel.generation == generation
}

internal class BackupExport(val ticket: BackupTicket, val revision: String, val vault: ByteArray)

internal sealed interface BackupTarget {
    data object Export : BackupTarget
    class Restore(val uri: Uri) : BackupTarget
}

internal class PreferenceRecovery(val expected: SettingsSnapshot, val revision: String?, val missing: Boolean,
                                  val previous: Map<PortablePreference, Any?>)
internal class PreferenceReview(val edit: SettingsEdit, val selected: Set<PortablePreference>, val vault: ByteArray?)
internal class PreferenceExport(val ticket: BackupTicket, val revision: String?, val before: SettingsSnapshot,
                                val vault: ByteArray, val expires: Long)

internal class PreferenceDocument(val uri: Uri?, val recovery: PreferenceRecovery?, val remote: SyncOperation?) : BackupTarget {
    val export get() = if (remote != null) remote == SyncOperation.Push else uri == null && recovery == null
    var preview by mutableStateOf<PreferencePreview?>(null)
    @Volatile var pushing = false
    val expires = SystemClock.elapsedRealtime() + 120_000L
    var revision: String? = null
    var before by mutableStateOf<SettingsSnapshot?>(null)
    var selected by mutableStateOf(recovery?.previous?.keys ?: emptySet<PortablePreference>())
        private set
    var review by mutableStateOf<PreferenceReview?>(null)

    fun toggle(field: PortablePreference, checked: Boolean) {
        val settings = before?.value ?: return
        if (recovery != null || review != null || preview != null || (export && field.value(settings) == null)) return
        selected = if (checked) selected + field else selected - field
    }
}

internal object BackupDocuments {
    private const val MAX_DOCUMENT = LIMIT + 61 // CNS1 v1 header and authentication tag

    fun transform(bytes: ByteArray, password: String, restore: Boolean): ByteArray? {
        val key = password.encodeToByteArray(throwOnInvalidSequence = true)
        return try { NativeProfile.backup(restore, bytes, key) } finally { key.fill(0) }
    }

    const val MAX_PREFERENCES = 65620

    fun preferences(bytes: ByteArray, selected: Set<PortablePreference>, password: String, restore: Boolean): ByteArray? {
        if (selected.isEmpty() || password.length !in 1..1024) return null
        val keys = JSONArray(selected.map { it.key }).toString().encodeToByteArray()
        val key = password.encodeToByteArray(throwOnInvalidSequence = true)
        return try { NativeProfile.preferencesBackup(restore, bytes, keys, key) } finally { key.fill(0) }
    }

    fun encryptPreferences(before: RuntimeSettings, selected: Set<PortablePreference>, password: String): ByteArray? {
        val sparse = before.portableValues(selected)
        if (sparse.length() != selected.size) return null
        return preferences(sparse.toString().encodeToByteArray(), selected, password, restore = false)
    }

    fun read(resolver: ContentResolver, uri: Uri, limit: Int = MAX_DOCUMENT): ByteArray {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT)
        return checkNotNull(resolver.openAssetFileDescriptor(uri, "r")).use { fd ->
            val length = fd.length
            require(length == -1L || length in 1L..limit.toLong())
            DataInputStream(fd.createInputStream()).use { input ->
                if (length >= 0) {
                    ByteArray(length.toInt()).also { input.readFully(it); check(input.read() == -1) }
                } else {
                    // A provider may return a pipe with no advertised length.
                    val out = ByteArrayOutputStream()
                    val chunk = ByteArray(65536)
                    while (true) {
                        val count = input.read(chunk)
                        if (count == -1) break
                        require(count > 0 && out.size() + count <= limit)
                        out.write(chunk, 0, count)
                    }
                    require(out.size() > 0)
                    out.toByteArray()
                }
            }
        }
    }

    // ACTION_CREATE_DOCUMENT grants a new item. Do not open it with truncation:
    // reject a provider returning an existing nonempty or unverifiable object.
    suspend fun write(resolver: ContentResolver, uri: Uri, vault: ByteArray, validate: () -> Unit) {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT)
        checkNotNull(resolver.openFileDescriptor(uri, "rw")).use { document ->
            // Opening a remote document can block. Recheck the approval with the handle held.
            coroutineContext.ensureActive()
            validate()
            check(document.statSize == 0L)
            val fd = document.fileDescriptor
            var offset = 0
            while (offset < vault.size) {
                coroutineContext.ensureActive()
                val written = Os.write(fd, vault, offset, vault.size - offset)
                check(written > 0)
                offset += written
            }
            Os.fsync(fd)
        }
        check(read(resolver, uri, vault.size).contentEquals(vault))
    }
}
