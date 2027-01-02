package zone.routeforge.clashnext.android

import android.util.JsonReader
import android.util.JsonToken
import java.io.IOException
import org.json.JSONObject

private fun dnsTitle(mode: Any?) = when (mode) {
    "fake-ip" -> "Fake-IP"
    "redir-host" -> "Redir-Host"
    else -> null
}

// The pool is a usage counter, not proof of which resolver is running.
internal class NetworkReadings(vpn: VpnState, saved: RuntimeSettings?, startup: RuntimeSettings?) {
    private val takeover = vpn.activeTakeover
    private val enabled = takeover?.opt("dns_enabled") as? Boolean
    private val mode = dnsTitle(takeover?.opt("dns_mode"))
    private val sniff = takeover?.opt("sniff_enabled") as? Boolean
    private val savedSniff = saved?.overrides?.get(RuntimeField.Sniff)
    val currentDns = when (enabled) {
        false -> "未启用"
        true -> mode ?: "未确认"
        null -> "未确认"
    }
    val currentSniff = when (sniff) { true -> "开启"; false -> "关闭"; null -> "未确认" }
    val nextDns = if (saved == null) "未确认" else {
        val flag = when (saved.enabled) { true -> "开启"; false -> "关闭"; null -> "跟随订阅" }
        "开关 $flag │ 模式 ${PortablePreference.DnsMode.describe(saved)}"
    }
    val nextSniff = if (saved == null) "未确认" else RuntimeField.Sniff.summary(savedSniff)
    val dnsPending = vpn.phase == Phase.Live && saved != null && (
        (startup != null && (startup.enabled != saved.enabled || startup.mode != saved.mode)) ||
        (enabled != null && saved.enabled != null && saved.enabled != enabled) ||
        (enabled == true && mode != null && saved.mode != null && dnsTitle(saved.mode) != mode))
    val sniffPending = vpn.phase == Phase.Live && saved != null && (
        (startup != null && startup.overrides[RuntimeField.Sniff] != savedSniff) ||
        (sniff != null && savedSniff != null && savedSniff != sniff.toString()))
}

// An immutable, connection-local confirmation ticket. Never serialize it into a snapshot,
// intent or saved UI state. Only the worker that owns the handle calls JNI.
internal class NetworkControls private constructor(
    private val revision: String, val guard: KernelGuard, val probes: Boolean,
    private val dns: Boolean, private val mode: String?, private val sniff: Boolean,
) {
    fun matches(takeover: JSONObject, healthProbes: Boolean?) =
        guard == kernelGuard(Phase.Live, takeover) && probes == healthProbes &&
            dns == takeover.opt("dns_enabled") && sniff == takeover.opt("sniff_enabled") &&
            (!dns || dnsTitle(mode) == dnsTitle(takeover.opt("dns_mode")))

    fun confirms(command: Command.Network): Boolean {
        val old = command.before
        if (revision == old.revision || dns != old.dns || mode != old.mode || sniff != old.sniff) return false
        return when (command) {
            is Command.Guard -> probes == old.probes && guard == if (old.guard == KernelGuard.Armed) KernelGuard.Off else KernelGuard.Armed
            is Command.Probes -> guard == old.guard && probes == command.enabled
        }
    }

    fun sameReading(other: NetworkControls?) = other != null && revision == other.revision &&
        guard == other.guard && probes == other.probes && dns == other.dns && mode == other.mode && sniff == other.sniff

    companion object {
        fun read(handle: Long, local: Boolean, command: Command.Network? = null): NetworkControls? {
            val request = JSONObject().put("op", command?.operation ?: "status")
            if (command != null) request.put("revision", command.before.revision)
            val input = request.toString().encodeToByteArray()
            val reply = try { NativeProfile.network(handle, local, input) }
                catch (_: LinkageError) { null } finally { input.fill(0) } ?: return null
            return try { parse(reply) } finally { reply.fill(0) }
        }

        // Do not let JSONObject coerce string booleans or collapse duplicate keys.
        private fun parse(bytes: ByteArray): NetworkControls? {
            if (bytes.size !in 1..512) return null
            return try {
                JsonReader(bytes.decodeToString(throwOnInvalidSequence = true).reader()).use { reader ->
                    val fields = JSONObject()
                    reader.beginObject()
                    while (reader.hasNext()) {
                        val key = reader.nextName()
                        if (fields.has(key)) return null
                        when (reader.peek()) {
                            JsonToken.BOOLEAN -> fields.put(key, reader.nextBoolean())
                            JsonToken.STRING -> fields.put(key, reader.nextString())
                            JsonToken.NULL -> { reader.nextNull(); fields.put(key, JSONObject.NULL) }
                            else -> return null
                        }
                    }
                    reader.endObject()
                    if (reader.peek() != JsonToken.END_DOCUMENT || fields.length() != 8 || fields.opt("status") != "ok") return null
                    val revision = fields.opt("revision") as? String ?: return null
                    if (!revisionPattern.matches(revision)) return null
                    val guard = kernelGuard(Phase.Live, fields)
                    val probes = fields.opt("health_probes") as? Boolean ?: return null
                    if (guard == KernelGuard.Unknown || (guard == KernelGuard.Blocked && probes)) return null
                    val dns = fields.opt("dns_enabled") as? Boolean ?: return null
                    val mode = fields.opt("dns_mode")
                    if (mode !== JSONObject.NULL && dnsTitle(mode) == null) return null
                    val sniff = fields.opt("sniff_enabled") as? Boolean ?: return null
                    NetworkControls(revision, guard, probes, dns, mode as? String, sniff)
                }
            } catch (_: IOException) { null }
              catch (_: IllegalStateException) { null }
        }
    }
}
