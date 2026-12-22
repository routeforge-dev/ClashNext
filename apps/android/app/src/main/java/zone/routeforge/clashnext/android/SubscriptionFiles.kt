package zone.routeforge.clashnext.android

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.DataInputStream
import java.io.File
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

internal const val MAX_SUBSCRIPTIONS = 16
internal const val SUBSCRIPTION_INTERVAL = 6 * 60 * 60 * 1000L
internal val profileFormats = listOf("Clash YAML", "Surge conf", "sing-box JSON")

internal enum class SubscriptionProblem(val message: String) {
    Network("连接、证书或域名校验失败，请检查网络后重试。"),
    Timeout("下载超时，请稍后重试。"),
    Redirect("已拒绝重定向，请使用最终 HTTPS 地址。"),
    Response("服务未返回完整的未压缩配置，请检查订阅权限。"),
    Size("配置为空或超过 8 MiB。"),
    Invalid("配置格式或规则无效，请核对格式后重试。"),
    Address("无法读取地址，请重新添加相同的地址和格式。"),
    Storage("无法读写订阅副本，请检查存储空间并重新读取。"),
    Choices("已保存的策略组或成员不可用。可恢复旧版本，或先确认清除选择。"),
    Runtime("无法按本机设置加载，请检查配置、DNS 和接管方式。"),
}

internal class SubscriptionFailure(val problem: SubscriptionProblem) : IOException()

internal data class SubscriptionSource(
    val id: String, val number: Int, val format: Int, val sealedAddress: String?,
    val automatic: Boolean = false, val attempted: Long = 0, val succeeded: Long = 0,
    val problem: SubscriptionProblem? = null, val pending: String? = null, val confirmed: String? = null,
    val previous: String? = null, val usable: String? = null,
) {
    val title get() = "订阅 $number"
    val revisions get() = setOfNotNull(pending, confirmed, previous, usable)

    fun due(now: Long): Boolean = automatic && pending == null && problem != SubscriptionProblem.Address &&
        (attempted == 0L || now - attempted >= SUBSCRIPTION_INTERVAL)

    fun downloaded(revision: String, now: Long) = copy(attempted = now, succeeded = now, problem = null,
        pending = revision.takeUnless { it == confirmed })

    fun applying(revision: String): SubscriptionSource {
        require(revision in revisions)
        return copy(confirmed = revision, pending = pending?.takeUnless { it == revision },
            previous = if (revision == confirmed) previous else confirmed,
            problem = problem?.takeUnless { it == SubscriptionProblem.Choices || it == SubscriptionProblem.Runtime })
    }

    fun json(): JSONObject = JSONObject().put("id", id).put("number", number).put("format", format)
        .put("address", sealedAddress).put("automatic", automatic).put("attempted", attempted)
        .put("succeeded", succeeded).put("problem", problem?.name).put("pending", pending)
        .put("confirmed", confirmed).put("previous", previous).put("usable", usable)

    companion object {
        private val hash = Regex("[0-9a-f]{64}")
        fun decode(value: JSONObject): SubscriptionSource {
            fun digest(key: String) = if (value.isNull(key)) null else (value.get(key) as String).also { require(hash.matches(it)) }
            return SubscriptionSource(requireNotNull(digest("id")), value.getInt("number"), value.getInt("format"),
                value.opt("address") as String?, value.get("automatic") as Boolean, value.getLong("attempted"),
                value.getLong("succeeded"), (value.opt("problem") as String?)?.let { SubscriptionProblem.valueOf(it) },
                digest("pending"), digest("confirmed"), digest("previous"), digest("usable")).also {
                require(it.number > 0 && it.format in profileFormats.indices && it.attempted >= 0 && it.succeeded >= 0)
            }
        }
    }
}

internal fun subscriptionId(format: Int, address: String) = sourceDigest("subscription:$format", address)

// Only the encrypted URL enters the source index. The source digest binds its format and
// address, including the query. Re-entering the exact URL can restore a lost Keystore key.
internal object SubscriptionKeys {
    private const val alias = "clashnext.subscription.v1"
    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        check(create)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
            generateKey()
        }
    }

    fun seal(id: String, address: String): String? = try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(true))
        cipher.updateAAD(id.encodeToByteArray())
        val plain = address.encodeToByteArray()
        val encrypted = try { cipher.doFinal(plain) } finally { plain.fill(0) }
        require(cipher.iv.size == 12)
        Base64.encodeToString(cipher.iv + encrypted, Base64.NO_WRAP).also { check(open(id, it) == address) }
    } catch (_: Exception) { null } // Memory only; never fall back to unprotected storage.

    fun open(id: String, ciphertext: String): String {
        val data = Base64.decode(ciphertext, Base64.NO_WRAP)
        require(data.size in 29..8220)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, data, 0, 12))
        cipher.updateAAD(id.encodeToByteArray())
        val plain = cipher.doFinal(data, 12, data.size - 12)
        return try { plain.decodeToString(throwOnInvalidSequence = true) } finally { plain.fill(0) }
    }
}

internal class SubscriptionVersion(val profile: Profile, val revision: String)

internal fun subscriptionVersion(source: SubscriptionSource, bytes: ByteArray): SubscriptionVersion {
    if (bytes.size !in 1..LIMIT) throw SubscriptionFailure(SubscriptionProblem.Size)
    val info = try { NativeProfile.inspect(source.format, bytes).contract(1, "offline_profile") }
    catch (_: Exception) { throw SubscriptionFailure(SubscriptionProblem.Invalid) }
    val counts = info.getJSONObject("counts")
    // Reject an empty mapping, error document or node list masquerading as a routing profile.
    if (counts.getInt("nodes") == 0 && counts.getInt("groups") == 0 && counts.getInt("rules") == 0)
        throw SubscriptionFailure(SubscriptionProblem.Invalid)
    return SubscriptionVersion(Profile(source.format, bytes, counts, sourceId = source.id), info.getString("profile_id"))
}

/** Immutable, source-scoped profile files. Only the atomic, read-back index publishes a version. */
internal class SubscriptionFiles(root: File) {
    private val directory = File(root, "subscriptions")
    private val index = File(directory, "index.json")
    private companion object { val lock = Any() }

    private fun File.bounded(limit: Int): ByteArray? = privateInput()?.use { stream ->
        val size = stream.channel.size()
        require(size in 1L..limit.toLong())
        ByteArray(size.toInt()).also { DataInputStream(stream).readFully(it); check(stream.read() == -1) }
    }

    private fun rows(bytes: ByteArray?): List<SubscriptionSource> {
        if (bytes == null) return emptyList()
        val entries = JSONArray(bytes.decodeToString(throwOnInvalidSequence = true))
        require(entries.length() <= MAX_SUBSCRIPTIONS)
        return entries.objects().map { SubscriptionSource.decode(it) }.also {
            require(it.distinctBy(SubscriptionSource::id).size == it.size && it.distinctBy(SubscriptionSource::number).size == it.size)
        }
    }

    private fun indexBytes(): ByteArray? {
        if (!directory.exists()) check(directory.mkdir())
        require(directory.isDirectory && directory.canonicalFile == File(checkNotNull(directory.parentFile).canonicalFile, directory.name))
        return index.bounded(256 * 1024)
    }

    fun load(): List<SubscriptionSource> = synchronized(lock) { rows(indexBytes()) }
    private fun file(id: String, revision: String) = File(directory, "$id-$revision")

    fun version(source: SubscriptionSource, revision: String): Profile = synchronized(lock) {
        if (revision !in source.revisions || load().none { it == source }) throw SettingsConflict()
        val bytes = checkNotNull(file(source.id, revision).bounded(LIMIT))
        val read = subscriptionVersion(source, bytes)
        if (read.revision != revision) throw SettingsConflict()
        read.profile
    }

    fun save(before: List<SubscriptionSource>, after: List<SubscriptionSource>, download: SubscriptionVersion? = null) = synchronized(lock) {
        val original = indexBytes()
        if (rows(original) != before) throw SettingsConflict()
        val next = JSONArray(after.map { it.json() }).toString().encodeToByteArray()
        check(rows(next) == after)
        if (download != null) {
            val id = checkNotNull(download.profile.sourceId)
            require(after.any { it.id == id && download.revision in it.revisions })
            val target = file(id, download.revision)
            val data = download.profile.bytes
            if (!data.contentEquals(target.bounded(LIMIT))) {
                target.replacePrivate(data)
                if (!data.contentEquals(target.bounded(LIMIT))) throw SettingsReadbackFailure()
            }
        }
        index.replacePrivate(next) { if (!original.contentEquals(indexBytes())) throw SettingsConflict() }
        try {
            if (!next.contentEquals(indexBytes())) throw SettingsReadbackFailure()
        } catch (failure: Exception) {
            index.replacePrivate(original ?: "[]".encodeToByteArray())
            throw failure
        }
        for (old in before) {
            val retained = after.firstOrNull { it.id == old.id }?.revisions.orEmpty()
            for (revision in old.revisions) if (revision !in retained) file(old.id, revision).delete()
        }
    }
}
