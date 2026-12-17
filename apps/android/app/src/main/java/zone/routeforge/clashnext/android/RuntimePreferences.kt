package zone.routeforge.clashnext.android

import android.system.Os
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

internal class RuntimeProfile(val format: Int, val bytes: ByteArray)

/** Editable projection only. Rust receives the complete JSON snapshot. */
internal data class RuntimeSettings(
    val networkIPv6: Boolean? = null,
    val routingMode: String? = null,
    val enabled: Boolean? = null,
    val ipv6: Boolean? = null,
    val mode: String? = null,
    val servers: List<String> = emptyList(),
) {
    override fun toString() = "RuntimeSettings(redacted)"
}

/** Only preferences are persisted. Neither source nor composed bytes enter this file. */
internal class RuntimePreferences(private val directory: File) {
    private val file = File(directory, "runtime-settings.json")
    private companion object { val lock = Any() }

    private fun read(): ByteArray {
        if (!file.exists()) return "{}".encodeToByteArray()
        require(file.isFile && file.length() in 1L..65536L)
        return file.readBytes()
    }

    fun compose(source: Profile?): RuntimeProfile = compose(source, read())

    private fun compose(source: Profile?, settings: ByteArray): RuntimeProfile {
        require(settings.size in 1..65536)
        val format = source?.format ?: 0
        val bytes = source?.bytes ?: "mode: rule\nrules:\n  - MATCH,DIRECT\n".encodeToByteArray()
        if (settings.decodeToString(throwOnInvalidSequence = true).filterNot { it in " \t\r\n" } == "{}") {
            return RuntimeProfile(format, bytes)
        }
        val result = checkNotNull(NativeProfile.runtimeProfile(format, bytes, settings))
        val reply = JSONObject(result.decodeToString(throwOnInvalidSequence = true))
        check(reply.get("status") == "ok")
        val target = reply.get("format") as Int
        val runtime = (reply.get("profile") as String).encodeToByteArray(throwOnInvalidSequence = true)
        check(target in 0..2 && runtime.size in 1..(8 * 1024 * 1024))
        return RuntimeProfile(target, runtime)
    }

    private fun snapshot(): JSONObject {
        val data = read()
        // Validate before Android's lenient parser can normalize or drop invalid input.
        compose(null, data)
        return JSONObject(data.decodeToString(throwOnInvalidSequence = true))
    }

    private fun fields(json: JSONObject): RuntimeSettings {
        val list = json.opt("dns.nameserver") as JSONArray?
        return RuntimeSettings(
            networkIPv6 = json.opt("ipv6") as Boolean?,
            routingMode = json.opt("mode") as String?,
            enabled = json.opt("dns.enable") as Boolean?,
            ipv6 = json.opt("dns.ipv6") as Boolean?,
            mode = json.opt("dns.enhanced-mode") as String?,
            servers = list?.let { array -> List(array.length()) { array.get(it) as String } }.orEmpty(),
        )
    }

    fun load(): RuntimeSettings = fields(snapshot())

    fun update(profile: Profile?, change: (RuntimeSettings) -> RuntimeSettings): RuntimeSettings = synchronized(lock) {
        val json = snapshot()
        val old = fields(json)
        val next = change(old)
        // JSONObject.put(key, null) removes just that override (follow subscription).
        if (old.networkIPv6 != next.networkIPv6) json.put("ipv6", next.networkIPv6)
        if (old.routingMode != next.routingMode) json.put("mode", next.routingMode)
        if (old.enabled != next.enabled) json.put("dns.enable", next.enabled)
        if (old.ipv6 != next.ipv6) json.put("dns.ipv6", next.ipv6)
        if (old.mode != next.mode) json.put("dns.enhanced-mode", next.mode)
        if (old.servers != next.servers) {
            json.put("dns.nameserver", if (next.servers.isEmpty()) null else JSONArray(next.servers))
        }
        val data = json.toString().encodeToByteArray(throwOnInvalidSequence = true)
        compose(profile, data)
        val temp = File.createTempFile("runtime-", ".tmp", directory)
        try {
            temp.outputStream().use { out -> out.write(data); out.fd.sync() }
            Os.rename(temp.path, file.path)
        } finally { temp.delete() }
        next
    }
}
