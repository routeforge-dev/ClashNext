package zone.routeforge.clashnext.android

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import android.util.JsonReader
import android.util.JsonToken
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

// Order matches CN_MODE_* in cn_profile.h. Never render arbitrary snapshot values as modes.
internal val routingModes = listOf("rule", "global", "direct")
internal fun routingMode(value: Any?): String? = (value as? String)?.takeIf { it in routingModes }

// Keep config slugs out of localized UI, including RemoteViews and accessibility descriptions.
internal fun modeTitle(mode: String?, missing: String = "未采样"): String = when (mode) {
    "rule" -> "规则"
    "global" -> "全局"
    "direct" -> "直连"
    null -> missing
    else -> "未采样"
}
internal val modeNames = routingModes.map { modeTitle(it) }

internal const val ENHANCED_TITLE = "增强模式"
internal const val LOCAL_PORT_TITLE = "仅本地端口"
internal fun takeoverTitle(local: Boolean) = if (local) LOCAL_PORT_TITLE else ENHANCED_TITLE

internal class RuntimeProfile(val format: Int, val bytes: ByteArray, val mode: String, val dnsEnabled: Boolean,
                              val networkSettings: RuntimeSettings, val selections: SelectionSnapshot) {
    // Android has always requested an ephemeral loopback port and a 1500-byte VPN interface.
    // Only an explicit local preference changes these host parameters.
    val localPort = networkSettings.overrides[RuntimeField.Port]?.toInt() ?: 0
    val vpnMtu = networkSettings.overrides[RuntimeField.Mtu]?.toInt() ?: 1500
}
private fun StructStat.sameFolder(other: StructStat) = st_dev == other.st_dev && st_ino == other.st_ino

internal class SettingsSnapshot(val data: ByteArray, val value: RuntimeSettings, val folder: StructStat,
                                val present: Boolean = true) {
    fun matches(bytes: ByteArray?) = if (present) data.contentEquals(bytes) else bytes == null
}
internal class SettingsEdit(val before: SettingsSnapshot, val after: SettingsSnapshot,
                            val revision: String, val effectiveMode: String?, val candidateSummary: String?,
                            val lanBlocked: Boolean, val vpnWarning: String?)
internal class LanAccessRequired : Exception()
internal const val LAN_WARNING = "订阅要求开放局域网访问，无法启动。请将“局域网访问”设为“仅本机”。"
internal class SettingsConflict : Exception()
internal class SettingsReadbackFailure : Exception()
internal class SelectionFailure : Exception()
// The shared layer refused to compose local overrides because the source cannot become Clash YAML losslessly.
internal class LossyConversion : Exception()
internal fun settingsFailureNote(failure: Exception) =
    if (failure is LossyConversion) "此配置格式无法无损套用本机设置，未保存。请改用 Clash YAML 配置，或直接编辑源文件。"
    else "无法校验或保存本机设置，原设置未更改。"
internal const val SELECTION_WARNING = "无法恢复已保存的策略组，成员可能已失效。请检查配置，或在策略页清除当前订阅的选择。"

internal fun sourceDigest(kind: String, identity: String): String {
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    if (kind.isNotEmpty()) digest.update("$kind:".encodeToByteArray())
    return digest.digest(identity.encodeToByteArray(throwOnInvalidSequence = true)).joinToString("") { "%02x".format(it) }
}

private val digestPattern = Regex("[0-9a-f]{64}")
private const val SELECTION_LIMIT = 65536

// Keep the exact reviewed bytes for compare-and-swap. Invalid records may only be cleared.
internal class SelectionSnapshot(val profile: Profile, val data: ByteArray?, val members: Map<String, String>?,
                                 val oversizedDigest: ByteArray? = null) {
    fun matches(other: SelectionSnapshot) = profile === other.profile && data.contentEquals(other.data) &&
        oversizedDigest.contentEquals(other.oversizedDigest)
}

private fun JSONObject.acceptsMember(member: String): Boolean {
    if (opt("kind") != "select" || member.isBlank()) return false
    val choices = optJSONArray("all") ?: return false
    return (0 until choices.length()).any { choices.opt(it) == member }
}

internal fun JSONObject.currentMember(group: String): String? {
    val entry = optJSONObject("groups")?.optJSONObject(group) ?: return null
    return (entry.opt("now") as? String)?.takeIf { entry.acceptsMember(it) }
}

private fun decodeMembers(data: ByteArray): Map<String, String> = buildMap {
    JsonReader(data.decodeToString(throwOnInvalidSequence = true).reader()).use { reader ->
        reader.beginObject()
        while (reader.hasNext()) {
            val group = reader.nextName()
            require(group.isNotBlank() && !containsKey(group) && reader.peek() == JsonToken.STRING)
            val member = reader.nextString()
            require(member.isNotBlank())
            put(group, member)
        }
        reader.endObject()
        require(reader.peek() == JsonToken.END_DOCUMENT)
    }
}

internal fun File.privateInput(): java.io.FileInputStream? {
    val fd = try { Os.open(path, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK, 0) }
    catch (error: ErrnoException) {
        if (error.errno == OsConstants.ENOENT) return null
        throw error
    }
    return ParcelFileDescriptor.AutoCloseInputStream(
        try { ParcelFileDescriptor.dup(fd) } finally { Os.close(fd) }
    ).also { input ->
        if (!OsConstants.S_ISREG(Os.fstat(input.fd).st_mode)) {
            input.close()
            throw SelectionFailure()
        }
    }
}

private inline fun File.withStagedBytes(data: ByteArray, publish: (File) -> Unit) {
    val temp = File.createTempFile("runtime-", ".tmp", parentFile)
    try {
        temp.outputStream().use { out ->
            Os.fchmod(out.fd, OsConstants.S_IRUSR or OsConstants.S_IWUSR)
            out.write(data)
            out.fd.sync()
        }
        publish(temp)
    } finally { temp.delete() }
}

internal fun File.replacePrivate(data: ByteArray, validate: () -> Unit = {}) = withStagedBytes(data) { temp ->
    validate()
    Os.rename(temp.path, path)
}

// Publish a complete file only if the destination does not exist, including a dangling symlink.
internal fun File.createPrivate(data: ByteArray, validate: () -> Unit) = withStagedBytes(data) { temp ->
    validate()
    Os.link(temp.path, path)
}

internal enum class DnsFormat { Scalar, Lines, Domains }

internal enum class DnsField(val key: String, val title: String, val hint: String, val format: DnsFormat,
                             val sensitive: Boolean = false) {
    Servers("dns.nameserver", "DNS 上游", "每行一个 IP 或加密 DNS 地址", DnsFormat.Lines, true),
    Direct("dns.direct-nameserver", "直连上游", "每行一个 IP 或加密 DNS 地址", DnsFormat.Lines, true),
    Bootstrap("dns.default-nameserver", "引导上游", "每行一个 IP 地址，可附端口", DnsFormat.Lines, true),
    Hosts("hosts", "静态主机", "每行一条：域名 = IP 或别名", DnsFormat.Domains),
    Policy("dns.nameserver-policy", "分域上游", "每行一条：域名 = 上游地址", DnsFormat.Domains, true),
    Range4("dns.fake-ip-range", "Fake-IP IPv4 地址段", "198.18.0.0/15", DnsFormat.Scalar),
    Range6("dns.fake-ip-range6", "Fake-IP IPv6 地址段", "fc00::/18", DnsFormat.Scalar),
    Filter("dns.fake-ip-filter", "Fake-IP 排除列表", "每行一个域名或匹配模式", DnsFormat.Lines),
    Listen("dns.listen", "DNS 监听地址", "仅限回环地址，如 127.0.0.1:1053", DnsFormat.Scalar);

    fun read(json: JSONObject): String = when (format) {
        DnsFormat.Scalar -> json.getString(key)
        DnsFormat.Lines -> json.getJSONArray(key).let { list ->
            (0 until list.length()).joinToString("\n") { list.getString(it) }
        }
        DnsFormat.Domains -> json.getJSONObject(key).let { map ->
            map.keys().asSequence().joinToString("\n") { "$it = ${map.getString(it)}" }
        }
    }

    fun encode(input: String): Any {
        if (format == DnsFormat.Scalar) return input.trim().also { require(it.isNotEmpty()) }
        val lines = input.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }
        if (format == DnsFormat.Lines) return JSONArray(lines.toList())
        val map = JSONObject()
        for (line in lines) {
            val split = line.indexOf('=')
            require(split > 0)
            val name = line.substring(0, split).trim()
            val target = line.substring(split + 1).trim()
            // Never let JSONObject silently discard an earlier domain. Rust checks normalized aliases too.
            require(name.isNotEmpty() && target.isNotEmpty() && !map.has(name))
            map.put(name, target)
        }
        return map
    }
}

internal enum class RuntimeField(val key: String, val title: String, val hint: String) {
    Port("mixed-port", "本地混合端口", "1 至 65535，仅监听 127.0.0.1。未覆盖时自动分配。"),
    Lan("allow-lan", "局域网访问", "仅本机可使用代理。跟随订阅时，若订阅要求对局域网开放，将无法启动。"),
    Log("log-level", "日志级别", "仅作为配置候选，不改变 Android 系统日志。"),
    Sniff("sniffer.enable", "流量嗅探", "保存后下次连接生效。可在网络增强中查看当前嗅探状态。"),
    Protocols("sniffer.protocols", "嗅探协议", "至少选择一种协议。"),
    Skip("sniffer.skip-domain", "跳过嗅探的域名", "每行一项，最多 128 项，每项不超过 255 字节。留空保存空列表。"),
    Mtu("tun.mtu", "TUN MTU", "1280 至 9000 字节。未覆盖时使用 1500。"),
    AutoRoute("tun.auto-route", "自动路由", "增强模式需要自动接管 IPv4 和 IPv6 默认路由。关闭后无法启动 VPN。"),
    Detect("tun.auto-detect-interface", "自动检测接口", "增强模式需要系统自动选择出口网络。关闭后无法启动 VPN。"),
    Strict("tun.strict-route", "严格路由", "增强模式需要严格路由。关闭后无法启动 VPN；开启不代表断线后阻断流量。");

    fun read(value: Any): String = when (this) {
        Port, Mtu -> (value as Int).toString()
        Lan -> {
            require(value == false)
            "false"
        }
        Log -> value as String
        Protocols, Skip -> (value as JSONArray).strings().joinToString("\n")
        else -> (value as Boolean).toString()
    }

    fun encode(text: String): Any = when (this) {
        Port, Mtu -> {
            require(text.all { it in '0'..'9' })
            text.toInt()
        }
        Lan -> {
            require(text == "false")
            false
        }
        Log -> text
        Protocols, Skip -> JSONArray(if (text.isEmpty()) emptyList<String>() else text.lines())
        else -> text.toBooleanStrict()
    }

    fun summary(text: String?): String = when {
        text == null -> "跟随订阅"
        this == Lan -> "仅本机"
        this == Log -> when (text) {
            "silent" -> "静默"
            "error" -> "错误"
            "warning" -> "警告"
            "info" -> "信息"
            "debug" -> "调试"
            else -> "其他级别"
        }
        this == Skip -> "已覆盖 ${if (text.isEmpty()) 0 else text.count { it == '\n' } + 1} 项"
        this == Protocols -> text.replace("\n", " + ").uppercase()
        text == "true" -> "开启"
        text == "false" -> "关闭"
        else -> text
    }
}

private val vpnRequirements = listOf(RuntimeField.AutoRoute, RuntimeField.Detect, RuntimeField.Strict)
private fun RuntimeField.vpnWarning() = "$key（$title）已关闭，无法启动 VPN。请在本机运行设置中开启“$title”，或改用本地端口。"
internal class VpnRouteRequired(val field: RuntimeField) : Exception() {
    val warning get() = field.vpnWarning()
}

private fun JSONObject.missingVpnRoute(): RuntimeField? = vpnRequirements.firstOrNull { field ->
    val entry = get(field.key)
    // Preview reports wrap values with provenance; composed profiles carry flat effective values.
    !((if (entry is JSONObject) entry.get("value") else entry) as Boolean)
}

internal fun dismissVpnWarning() {
    for (field in vpnRequirements) Tunnel.dismissFailure(field.vpnWarning())
}

/** Editable projection only. Rust receives the complete JSON snapshot. */
internal data class RuntimeSettings(
    val networkIPv6: Boolean? = null,
    val routingMode: String? = null,
    val enabled: Boolean? = null,
    val ipv6: Boolean? = null,
    val mode: String? = null,
    val excludeSimple: Boolean? = null,
    val dns: Map<DnsField, String> = emptyMap(),
    val overrides: Map<RuntimeField, String> = emptyMap(),
) {
    fun edit(field: RuntimeField, text: String?) = copy(overrides = if (text == null) overrides - field else overrides + (field to text))
    fun edit(field: DnsField, text: String?) = copy(dns = if (text == null) dns - field else dns + (field to text))
    fun networkOnly() = if (routingMode == null) this else copy(routingMode = null)
    override fun toString() = "RuntimeSettings(redacted)"
}

// Explicit local values only. A missing key is inheritance, never a false switch.
internal enum class PortablePreference(val key: String, val title: String) {
    Mode("mode", "路由模式"), NetworkIPv6("ipv6", "网络 IPv6"), DnsIPv6("dns.ipv6", "DNS IPv6"),
    DnsMode("dns.enhanced-mode", "DNS 解析模式"),
    ExcludeSimple("dns.x-clashnext-exclude-simple-hostnames", "Fake-IP 排除单标签主机名");

    fun value(settings: RuntimeSettings): Any? = when (this) {
        Mode -> settings.routingMode
        NetworkIPv6 -> settings.networkIPv6
        DnsIPv6 -> settings.ipv6
        DnsMode -> settings.mode
        ExcludeSimple -> settings.excludeSimple
    }

    fun describe(settings: RuntimeSettings): String = when (val v = value(settings)) {
        null -> "跟随订阅"
        true -> "开启"
        false -> "关闭"
        "fake-ip" -> "Fake-IP"
        "redir-host" -> "Redir-Host"
        else -> modeTitle(v as String)
    }
}

internal fun RuntimeSettings.portableValues(selected: Set<PortablePreference>) = JSONObject().apply {
    for (field in selected) field.value(this@portableValues)?.let { put(field.key, it) }
}

// Require the exact portable projection before rendering a diff or merging it into settings.
internal fun JSONObject.portableValues(selected: Set<PortablePreference>): Map<PortablePreference, Any> {
    require(length() == selected.size)
    return selected.associateWith { field ->
        get(field.key).also { value ->
            require(when (field) {
                PortablePreference.Mode -> routingMode(value) != null
                PortablePreference.DnsMode -> value == "fake-ip" || value == "redir-host"
                else -> value is Boolean
            })
        }
    }
}

internal fun RuntimeSettings.mergePortable(values: Map<PortablePreference, Any?>) = copy(
    routingMode = values.getOrDefault(PortablePreference.Mode, routingMode) as String?,
    networkIPv6 = values.getOrDefault(PortablePreference.NetworkIPv6, networkIPv6) as Boolean?,
    ipv6 = values.getOrDefault(PortablePreference.DnsIPv6, ipv6) as Boolean?,
    mode = values.getOrDefault(PortablePreference.DnsMode, mode) as String?,
    excludeSimple = values.getOrDefault(PortablePreference.ExcludeSimple, excludeSimple) as Boolean?,
)

/** Only preferences are persisted. Neither source nor composed bytes enter this file. */
internal class RuntimePreferences(private val directory: File) {
    private val file = File(directory, "runtime-settings.json")
    private companion object {
        val lock = Any()
        val validationProfile = "mode: rule\nrules:\n  - MATCH,DIRECT\n".encodeToByteArray()
    }

    // This is a UI preference, never a runtime override or an authorization token.
    private val takeover = File(directory, "takeover-choice")
    fun localOnly(): Boolean = takeover.privateInput()?.use {
        val choice = it.read()
        require(choice in 0..1 && it.read() == -1)
        choice == 1
    } ?: false

    fun saveTakeover(local: Boolean) = synchronized(lock) {
        takeover.replacePrivate(byteArrayOf(if (local) 1 else 0))
        if (localOnly() != local) throw SettingsReadbackFailure()
    }

    private fun read(): ByteArray = file.bounded(65536) ?: "{}".encodeToByteArray()

    private fun folderStat(): StructStat {
        val stat = try { Os.lstat(directory.path) } catch (_: ErrnoException) { throw SettingsConflict() }
        if (!OsConstants.S_ISDIR(stat.st_mode)) throw SettingsConflict()
        return stat
    }

    private fun readVersion(folder: StructStat): ByteArray? {
        val bytes = file.bounded(65536)
        if (!folder.sameFolder(folderStat())) throw SettingsConflict()
        return bytes
    }

    fun checkVersion(expected: SettingsSnapshot) {
        if (!expected.folder.sameFolder(folderStat()) || !expected.matches(readVersion(expected.folder))) throw SettingsConflict()
    }

    // Pin only while staging and publishing. A rename during confirmation must not
    // redirect the write, an undo deletion, or cleanup of our temporary file.
    private inline fun <T> withSettingsFile(before: SettingsSnapshot, action: (File) -> T): T {
        val fd = try { Os.open(directory.path, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK, 0) }
            catch (_: ErrnoException) { throw SettingsConflict() }
        val handle = try { ParcelFileDescriptor.dup(fd) } finally { Os.close(fd) }
        return handle.use {
            if (!before.folder.sameFolder(Os.fstat(it.fileDescriptor))) throw SettingsConflict()
            action(File("/proc/self/fd/${it.fd}", file.name))
        }
    }

    private fun report(source: Profile?, settings: ByteArray, includeProfile: Boolean = false): JSONObject {
        require(settings.size in 1..65536)
        val result = checkNotNull(NativeProfile.runtimeProfile(source?.format ?: 0,
            source?.bytes ?: validationProfile, settings, includeProfile))
        return JSONObject(result.decodeToString(throwOnInvalidSequence = true)).also {
            if (it.opt("reason") == "lossy_conversion") throw LossyConversion()
            check(it.get("status") == "ok")
        }
    }

    fun managedSource(dir: File, revision: String): String = synchronized(lock) {
        val marker = File(dir, "selection-source")
        val fields = marker.privateInput()?.use { input ->
            require(input.channel.size() in 64L..194L)
            input.bufferedReader().readText().split(':')
        } ?: return@synchronized sourceDigest("managed", dir.path)
        require(fields.all(digestPattern::matches) && (fields.size == 1 || fields.size == 3))
        if (fields.size == 3 && fields[1] == revision) fields[2] else fields[0]
    }

    // A pull can change the origin of the managed copy. Until the profile rename succeeds,
    // the previous source still owns the file. Never store document URIs or sync credentials.
    fun saveManaged(dir: File, reviewed: Profile, checkVersion: () -> Unit, save: () -> String): String = synchronized(lock) {
        checkVersion()
        val id = requireNotNull(reviewed.sourceId)
        require(digestPattern.matches(id))
        val marker = File(dir, "selection-source")
        val previous = reviewed.managedRevision?.let { managedSource(dir, it) }
        if (previous != reviewed.managedSourceId) throw SettingsConflict()
        if (previous == null && !File(dir, "profile.yaml").exists()) {
            marker.replacePrivate(id.encodeToByteArray())
        } else if (previous != null && previous != id) {
            val target = NativeProfile.inspect(0, reviewed.bytes).contract(1, "offline_profile").getString("profile_id")
            if (target != reviewed.managedRevision) marker.replacePrivate("$previous:$target:$id".encodeToByteArray())
        }
        val revision = try { save() } catch (failure: Exception) {
            if (previous != null && previous != id) marker.replacePrivate(previous.encodeToByteArray())
            throw failure
        }
        if (previous != null && previous != id) marker.replacePrivate(id.encodeToByteArray())
        if (managedSource(dir, revision) != id) throw SettingsReadbackFailure()
        revision
    }

    private fun selectionFile(profile: Profile): File {
        val id = requireNotNull(profile.sourceId)
        require(digestPattern.matches(id) && !profile.sampleOnly)
        return File(directory, "selections-$id.json")
    }

    fun selections(profile: Profile): SelectionSnapshot {
        val input = selectionFile(profile).privateInput() ?: return SelectionSnapshot(profile, null, emptyMap())
        return input.use {
            val size = it.channel.size()
            if (size > SELECTION_LIMIT) {
                // Oversized corruption is never parsed or sent to JNI, but can still be reviewed for removal.
                val digest = java.security.MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(8192)
                while (true) {
                    val n = it.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                }
                return SelectionSnapshot(profile, null, null, digest.digest())
            }
            val data = ByteArray(size.toInt())
            java.io.DataInputStream(it).readFully(data)
            check(it.read() == -1)
            val members = try { decodeMembers(data) } catch (_: Exception) { null }
            SelectionSnapshot(profile, data, members)
        }
    }

    fun commitSelection(profile: Profile, before: SelectionSnapshot, choice: Command.Select?,
                        live: () -> JSONObject?): SelectionSnapshot = synchronized(lock) {
        if (before.profile !== profile) throw SettingsConflict()
        val members = if (choice == null) emptyMap() else checkNotNull(before.members) + (choice.group to choice.member)
        val data = JSONObject(members).toString().encodeToByteArray(throwOnInvalidSequence = true)
        require(data.size <= SELECTION_LIMIT && decodeMembers(data) == members)
        selectionFile(profile).replacePrivate(data) {
            if (!before.matches(selections(profile))) throw SettingsConflict()
            val snapshot = live()
            if (choice == null) {
                if (snapshot != null) throw SettingsConflict()
            } else {
                val groups = snapshot?.optJSONObject("groups") ?: throw SettingsConflict()
                if (groups.optJSONObject(choice.group)?.opt("now") != choice.member || members.any { (group, member) ->
                    groups.optJSONObject(group)?.acceptsMember(member) != true
                }) throw SettingsConflict()
            }
        }
        val after = try { selections(profile) } catch (_: Exception) { throw SettingsReadbackFailure() }
        if (!data.contentEquals(after.data) || after.members != members) throw SettingsReadbackFailure()
        after
    }

    fun vpnWarning(source: Profile): String? =
        report(source, read()).getJSONObject("settings").missingVpnRoute()?.vpnWarning()

    fun compose(source: Profile, vpn: Boolean = false): RuntimeProfile {
        val choices = if (source.sourceId == null) SelectionSnapshot(source, null, emptyMap()) else try {
            selections(source).also { checkNotNull(it.members) }
        } catch (_: Exception) { throw SelectionFailure() }
        val data = read()
        if (data.decodeToString(throwOnInvalidSequence = true).all { it in " \t\r\n{}" }) {
            val settings = report(source, data).getJSONObject("settings")
            if (vpn) settings.missingVpnRoute()?.let { throw VpnRouteRequired(it) }
            if (settings.getJSONObject(RuntimeField.Lan.key).get("value") as Boolean) throw LanAccessRequired()
            return RuntimeProfile(source.format, source.bytes,
                checkNotNull(routingMode(settings.getJSONObject("mode").get("value"))),
                settings.getJSONObject("dns.enable").getBoolean("value"), RuntimeSettings(), choices)
        }
        val reply = report(source, data, includeProfile = true)
        val effective = reply.getJSONObject("effective")
        if (vpn) effective.missingVpnRoute()?.let { throw VpnRouteRequired(it) }
        if (effective.get(RuntimeField.Lan.key) as Boolean) throw LanAccessRequired()
        val target = reply.get("format") as Int
        val runtime = (reply.get("profile") as String).encodeToByteArray(throwOnInvalidSequence = true)
        check(target in 0..2 && runtime.size in 1..(8 * 1024 * 1024))
        return RuntimeProfile(target, runtime, checkNotNull(routingMode(effective.get("mode"))),
            effective.getBoolean("dns.enable"), fields(JSONObject(data.decodeToString())).networkOnly(), choices)
    }

    private fun fields(json: JSONObject): RuntimeSettings {
        return RuntimeSettings(
            networkIPv6 = json.opt("ipv6") as Boolean?,
            routingMode = json.opt("mode") as String?,
            enabled = json.opt("dns.enable") as Boolean?,
            ipv6 = json.opt("dns.ipv6") as Boolean?,
            mode = json.opt("dns.enhanced-mode") as String?,
            excludeSimple = json.opt("dns.x-clashnext-exclude-simple-hostnames") as Boolean?,
            dns = buildMap { for (field in DnsField.entries) if (json.has(field.key)) put(field, field.read(json)) },
            overrides = buildMap {
                for (field in RuntimeField.entries) if (json.has(field.key)) put(field, field.read(json.get(field.key)))
            },
        )
    }

    fun snapshot(previous: SettingsSnapshot? = null): SettingsSnapshot {
        val folder = folderStat()
        val stored = readVersion(folder)
        if (previous != null && previous.folder.sameFolder(folder) && previous.matches(stored)) return previous
        val data = stored ?: "{}".encodeToByteArray()
        // Validate before Android's lenient parser can normalize or drop invalid input.
        if (data.size != 2 || data[0] != '{'.code.toByte() || data[1] != '}'.code.toByte()) report(null, data)
        return SettingsSnapshot(data, fields(JSONObject(data.decodeToString(throwOnInvalidSequence = true))), folder, stored != null)
    }

    fun requiresLan(profile: Profile, saved: SettingsSnapshot): Boolean =
        report(profile, saved.data).getJSONObject("settings").getJSONObject(RuntimeField.Lan.key).get("value") as Boolean

    fun effectiveMode(profile: Profile, saved: SettingsSnapshot): String {
        val mode = report(profile, saved.data).getJSONObject("settings").getJSONObject("mode")
        return checkNotNull(routingMode(mode.get("value")))
    }

    fun preview(profile: Profile?, before: SettingsSnapshot, reviewed: RuntimeField? = null,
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
        if (old.excludeSimple != next.excludeSimple) json.put("dns.x-clashnext-exclude-simple-hostnames", next.excludeSimple)
        for (field in DnsField.entries) {
            if (old.dns[field] != next.dns[field]) json.put(field.key, next.dns[field]?.let(field::encode))
        }
        for (field in RuntimeField.entries) {
            if (old.overrides[field] != next.overrides[field]) json.put(field.key, next.overrides[field]?.let(field::encode))
        }
        val data = json.toString().encodeToByteArray(throwOnInvalidSequence = true)
        val candidate = report(profile, data)
        val settings = candidate.getJSONObject("settings")
        val lanBlocked = settings.getJSONObject(RuntimeField.Lan.key).get("value") as Boolean
        check(!lanBlocked || !json.has(RuntimeField.Lan.key))
        val mode = settings.getJSONObject("mode")
        val effective = checkNotNull(routingMode(mode.get("value")))
        check(mode.get("source") == (if (next.routingMode == null) "inherited" else "local"))
        check(next.routingMode == null || effective == next.routingMode)
        val summary = reviewed?.let { field ->
            val entry = settings.getJSONObject(field.key)
            val local = json.has(field.key)
            check(entry.get("source") == if (local) "local" else "inherited")
            when {
                !local && profile == null -> null
                field == RuntimeField.Lan && lanBlocked -> null
                entry.isNull("value") -> "未指定"
                field == RuntimeField.Skip -> "${entry.getJSONArray("value").length()} 项"
                else -> field.summary(field.read(entry.get("value")))
            }
        }
        return SettingsEdit(before, SettingsSnapshot(data, fields(json), before.folder), candidate.getString("revision"),
            if (profile != null) effective else next.routingMode, summary, lanBlocked,
            settings.missingVpnRoute()?.vpnWarning())
    }

    fun commit(profile: Profile?, edit: SettingsEdit, checkSource: () -> Unit = {}): SettingsSnapshot = synchronized(lock) {
        val data = edit.after.data
        // The shared revision binds the reviewed candidate to the exact subscription and format.
        if (report(profile, data).getString("revision") != edit.revision) throw SettingsConflict()
        withSettingsFile(edit.before) { target ->
            target.replacePrivate(data) {
                checkSource()
                checkVersion(edit.before)
            }
        }
        verifySaved(edit.after)
        edit.after
    }

    private fun verifySaved(expected: SettingsSnapshot) {
        try { checkVersion(expected) } catch (_: Exception) { throw SettingsReadbackFailure() }
    }

    // Stage on IO, then serialize the last foreground check, rename, readback and
    // model update with Tunnel.begin. No suspension between publishing and accepting.
    suspend fun publishPortable(profile: Profile?, edit: SettingsEdit, restoreMissing: Boolean,
                                checkFiles: () -> Unit, checkSession: () -> Unit, accept: (SettingsSnapshot) -> Unit) {
        if (report(profile, edit.after.data).getString("revision") != edit.revision) throw SettingsConflict()
        suspend fun publish(destination: File, temp: File?, target: SettingsSnapshot) {
            checkFiles()
            commitSync(checkSession) {
                synchronized(lock) {
                    checkVersion(edit.before)
                    if (temp == null) {
                        if (!destination.delete()) throw SettingsReadbackFailure()
                    } else Os.rename(temp.path, destination.path)
                    verifySaved(target)
                    accept(target)
                }
            }
        }
        withSettingsFile(edit.before) { destination ->
            if (restoreMissing) {
                check(edit.after.data.decodeToString() == "{}")
                publish(destination, null, SettingsSnapshot(edit.after.data, edit.after.value, edit.before.folder, present = false))
            } else destination.withStagedBytes(edit.after.data) { publish(destination, it, edit.after) }
        }
    }

    fun update(profile: Profile?, before: SettingsSnapshot,
               change: (RuntimeSettings) -> RuntimeSettings): SettingsSnapshot {
        val edit = preview(profile, before, change = change)
        return commit(profile, edit)
    }
}
