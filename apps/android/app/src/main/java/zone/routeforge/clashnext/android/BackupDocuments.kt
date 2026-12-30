package zone.routeforge.clashnext.android

import android.content.ContentResolver
import android.net.Uri
import android.system.Os
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext

// A document picker can pause the host. Never take credentials or a live sync
// authorization across it, and never apply its result to a replacement profile.
internal class BackupTicket(val original: Profile?, val local: Boolean, val generation: Long) {
    fun matches(inspector: ProfileInspector) = inspector.canOpenSync && inspector.profile === original &&
        inspector.localOnly == local && Tunnel.generation == generation
}

internal class BackupExport(val ticket: BackupTicket, val revision: String, val vault: ByteArray)

internal sealed interface BackupTarget {
    data object Export : BackupTarget
    class Restore(val uri: Uri) : BackupTarget
}

internal object BackupDocuments {
    private const val MAX_DOCUMENT = LIMIT + 61 // CNS1 v1 header and authentication tag

    fun transform(bytes: ByteArray, password: String, restore: Boolean): ByteArray? {
        val key = password.encodeToByteArray(throwOnInvalidSequence = true)
        return try { NativeProfile.backup(restore, bytes, key) } finally { key.fill(0) }
    }

    fun read(resolver: ContentResolver, uri: Uri): ByteArray {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT)
        return checkNotNull(resolver.openAssetFileDescriptor(uri, "r")).use { fd ->
            val length = fd.length
            require(length == -1L || length in 1L..MAX_DOCUMENT.toLong())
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
                        require(count > 0 && out.size() + count <= MAX_DOCUMENT)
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
    suspend fun write(resolver: ContentResolver, uri: Uri, vault: ByteArray) {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT)
        checkNotNull(resolver.openFileDescriptor(uri, "rw")).use { document ->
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
        check(read(resolver, uri).contentEquals(vault))
    }
}
