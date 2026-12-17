package zone.routeforge.clashnext.android

import android.system.Os
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

internal class RuntimeProfile(val format: Int, val bytes: ByteArray)

internal data class DnsPreferences(
    val enabled: Boolean? = null,
    val ipv6: Boolean? = null,
    val mode: String? = null,
    val servers: List<String> = emptyList(),
) {
    override fun toString() = "DnsPreferences(redacted)"

    fun encode(): ByteArray = JSONObject().apply {
        enabled?.let { put("dns.enable", it) }
        ipv6?.let { put("dns.ipv6", it) }
        mode?.let { put("dns.enhanced-mode", it) }
        if (servers.isNotEmpty()) put("dns.nameserver", JSONArray(servers))
    }.toString().encodeToByteArray(throwOnInvalidSequence = true).also { require(it.size <= 65536) }

    fun compose(source: Profile?): RuntimeProfile {
        val format = source?.format ?: 0
        val bytes = source?.bytes ?: "mode: rule\nrules:\n  - MATCH,DIRECT\n".encodeToByteArray()
        if (enabled == null && ipv6 == null && mode == null && servers.isEmpty()) return RuntimeProfile(format, bytes)
        val result = checkNotNull(NativeProfile.runtimeProfile(format, bytes, encode()))
        val reply = JSONObject(result.decodeToString(throwOnInvalidSequence = true))
        check(reply.get("status") == "ok")
        val target = reply.get("format") as Int
        val runtime = (reply.get("profile") as String).encodeToByteArray(throwOnInvalidSequence = true)
        check(target in 0..2 && runtime.size in 1..(8 * 1024 * 1024))
        return RuntimeProfile(target, runtime)
    }
}

/** Only preferences are persisted. Neither source nor composed bytes enter this file. */
internal class RuntimePreferences(private val directory: File) {
    private val file = File(directory, "runtime-settings.json")
    private companion object { val lock = Any() }

    fun load(): DnsPreferences {
        if (!file.exists()) return DnsPreferences()
        require(file.isFile && file.length() in 1L..65536L)
        val json = JSONObject(file.readBytes().decodeToString(throwOnInvalidSequence = true))
        val list = json.opt("dns.nameserver") as JSONArray?
        return DnsPreferences(json.opt("dns.enable") as Boolean?, json.opt("dns.ipv6") as Boolean?,
            json.opt("dns.enhanced-mode") as String?, list?.let { array ->
                List(array.length()) { array.get(it) as String }
            }.orEmpty())
    }

    fun update(profile: Profile?, change: (DnsPreferences) -> DnsPreferences): DnsPreferences = synchronized(lock) {
        val next = change(load())
        next.compose(profile)
        val data = next.encode()
        val temp = File.createTempFile("runtime-", ".tmp", directory)
        try {
            temp.outputStream().use { out -> out.write(data); out.fd.sync() }
            Os.rename(temp.path, file.path)
        } finally { temp.delete() }
        next
    }
}
