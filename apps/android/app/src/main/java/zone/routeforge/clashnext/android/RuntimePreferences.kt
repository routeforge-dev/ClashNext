package zone.routeforge.clashnext.android

import android.system.Os
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

// Order matches CN_MODE_* in cn_profile.h. Never render arbitrary snapshot values as modes.
internal val routingModes = listOf("rule", "global", "direct")
internal fun routingMode(value: Any?): String? = (value as? String)?.takeIf { it in routingModes }
internal class RuntimeProfile(val format: Int, val bytes: ByteArray, val mode: String, val dnsEnabled: Boolean)
internal class SettingsSnapshot(val data: ByteArray, val value: RuntimeSettings)
internal class SettingsEdit(val before: SettingsSnapshot, val after: SettingsSnapshot,
                            val revision: String, val effectiveMode: String?)
internal class SettingsConflict : Exception()
internal class SettingsReadbackFailure : Exception()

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
    private companion object {
        val lock = Any()
        val validationProfile = "mode: rule\nrules:\n  - MATCH,DIRECT\n".encodeToByteArray()
    }

    private fun read(): ByteArray {
        if (!file.exists()) return "{}".encodeToByteArray()
        require(file.isFile && file.canonicalFile == File(directory.canonicalFile, file.name))
        return file.inputStream().use { input ->
            val size = input.channel.size()
            require(size in 1L..65536L)
            val data = ByteArray(size.toInt())
            java.io.DataInputStream(input).readFully(data)
            require(input.read() == -1)
            data
        }
    }

    private fun report(source: Profile?, settings: ByteArray, includeProfile: Boolean = false): JSONObject {
        require(settings.size in 1..65536)
        val result = checkNotNull(NativeProfile.runtimeProfile(source?.format ?: 0,
            source?.bytes ?: validationProfile, settings, includeProfile))
        return JSONObject(result.decodeToString(throwOnInvalidSequence = true)).also { check(it.get("status") == "ok") }
    }

    fun compose(source: Profile): RuntimeProfile {
        val data = read()
        if (data.decodeToString(throwOnInvalidSequence = true).all { it in " \t\r\n{}" }) {
            val settings = report(source, data).getJSONObject("settings")
            return RuntimeProfile(source.format, source.bytes,
                checkNotNull(routingMode(settings.getJSONObject("mode").get("value"))),
                settings.getJSONObject("dns.enable").getBoolean("value"))
        }
        val reply = report(source, data, includeProfile = true)
        val target = reply.get("format") as Int
        val runtime = (reply.get("profile") as String).encodeToByteArray(throwOnInvalidSequence = true)
        check(target in 0..2 && runtime.size in 1..(8 * 1024 * 1024))
        val effective = reply.getJSONObject("effective")
        return RuntimeProfile(target, runtime, checkNotNull(routingMode(effective.get("mode"))),
            effective.getBoolean("dns.enable"))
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

    fun snapshot(previous: SettingsSnapshot? = null): SettingsSnapshot {
        val data = read()
        if (previous != null && data.contentEquals(previous.data)) return previous
        // Validate before Android's lenient parser can normalize or drop invalid input.
        if (data.size != 2 || data[0] != '{'.code.toByte() || data[1] != '}'.code.toByte()) report(null, data)
        return SettingsSnapshot(data, fields(JSONObject(data.decodeToString(throwOnInvalidSequence = true))))
    }

    fun effectiveMode(profile: Profile, saved: SettingsSnapshot): String {
        val mode = report(profile, saved.data).getJSONObject("settings").getJSONObject("mode")
        return checkNotNull(routingMode(mode.get("value")))
    }

    fun preview(profile: Profile?, before: SettingsSnapshot,
                change: (RuntimeSettings) -> RuntimeSettings): SettingsEdit {
        val json = JSONObject(before.data.decodeToString(throwOnInvalidSequence = true))
        val old = before.value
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
        val candidate = report(profile, data)
        val mode = candidate.getJSONObject("settings").getJSONObject("mode")
        val effective = checkNotNull(routingMode(mode.get("value")))
        check(mode.get("source") == (if (next.routingMode == null) "inherited" else "local"))
        check(next.routingMode == null || effective == next.routingMode)
        return SettingsEdit(before, SettingsSnapshot(data, next), candidate.getString("revision"),
            if (profile != null) effective else next.routingMode)
    }

    fun commit(profile: Profile?, edit: SettingsEdit): SettingsSnapshot = synchronized(lock) {
        val data = edit.after.data
        // The shared revision binds the reviewed candidate to the exact subscription and format.
        if (report(profile, data).getString("revision") != edit.revision) throw SettingsConflict()
        val temp = File.createTempFile("runtime-", ".tmp", directory)
        try {
            temp.outputStream().use { out -> out.write(data); out.fd.sync() }
            if (!read().contentEquals(edit.before.data)) throw SettingsConflict()
            Os.rename(temp.path, file.path)
        } finally { temp.delete() }
        val saved = try { read() } catch (_: Exception) { throw SettingsReadbackFailure() }
        if (!saved.contentEquals(data)) throw SettingsReadbackFailure()
        edit.after
    }

    fun update(profile: Profile?, before: SettingsSnapshot,
               change: (RuntimeSettings) -> RuntimeSettings): SettingsSnapshot {
        val edit = preview(profile, before, change)
        return commit(profile, edit)
    }
}
