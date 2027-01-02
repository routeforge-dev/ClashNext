package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Instrumentation
import android.app.Notification
import android.content.ContentValues
import android.content.res.Configuration
import android.net.NetworkCapabilities.*
import android.os.Bundle
import android.provider.MediaStore
import android.service.quicksettings.Tile
import android.util.Base64
import android.view.View
import android.widget.FrameLayout
import android.widget.TextView
import kotlin.math.roundToInt
import kotlinx.coroutines.launch

class FixtureInstrumentation : Instrumentation() {
    private lateinit var payload: ByteArray
    private lateinit var filename: String
    private var dailyUi = false
    private var tunUi = false
    private var measurementUi = false

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        dailyUi = arguments?.getString("dailyUi") == "1"
        tunUi = arguments?.getString("tunUi") == "1"
        measurementUi = arguments?.getString("measurementUi") == "1"
        if (!dailyUi && !tunUi && !measurementUi) payload = Base64.decode(requireNotNull(arguments?.getString("fixture")), Base64.DEFAULT)
        filename = if (arguments?.getString("candidate") == "1") "instrument-next.yaml" else "inspector-smoke.yaml"
        start()
    }

    private fun exerciseRuntimePreferences() {
        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val file = java.io.File(dir, "runtime-settings.json")
        try {
            val preferences = RuntimePreferences(dir)
            fun update(profile: Profile?, change: (RuntimeSettings) -> RuntimeSettings) =
                preferences.update(profile, preferences.snapshot(), change).value
            val original = "# source\nmode: rule\nlog-level: info\nipv6: false\ndns:\n  ipv6: true\nrules:\n  - MATCH,DIRECT\n"
            val source = Profile(0, original.encodeToByteArray(), org.json.JSONObject())
            check(preferences.compose(source).bytes === source.bytes)
            update(null) { it.copy(ipv6 = false) }
            val servers = "192.168.1.1\nhttps://1.1.1.1/dns-query"
            update(source) { it.edit(DnsField.Servers, servers) }
            val saved = RuntimePreferences(dir).snapshot().value
            check(saved.ipv6 == false && saved.dns[DnsField.Servers] == servers && "192.168" !in saved.toString())
            val runtime = preferences.compose(source)
            check(runtime.format == 0 && !runtime.bytes.contentEquals(source.bytes))
            check(source.bytes.decodeToString() == original)
            val before = file.readBytes()
            for ((field, value) in listOf(
                DnsField.Servers to "not a server",
                DnsField.Direct to "bad://invalid",
                DnsField.Bootstrap to "https://1.1.1.1/dns-query",
                DnsField.Hosts to "a.example=192.0.2.8\na.example=192.0.2.9",
                DnsField.Policy to "a.example=127.0.0.1:5454\na.example=127.0.0.1:5353",
                DnsField.Policy to "bad.example=bad://invalid",
                DnsField.Range4 to "not-a-cidr", DnsField.Range6 to "198.18.0.0/15",
                DnsField.Listen to "0.0.0.0:1053", DnsField.Listen to "127.0.0.1:0",
            )) {
                check(runCatching { update(source) { it.edit(field, value) } }.isFailure)
                check(file.readBytes().contentEquals(before))
            }
            update(source) { it.copy(enabled = false) }
            val disabled = file.readBytes()
            for (bad in listOf("bad name = 192.0.2.1", "a.test = bad alias", "A.test = 192.0.2.1\na.test = 192.0.2.2")) {
                check(runCatching { update(source) { it.edit(DnsField.Hosts, bad) } }.isFailure)
                check(file.readBytes().contentEquals(disabled))
            }
            update(source) { it.copy(enabled = null) }
            val fields = mapOf(
                DnsField.Direct to "127.0.0.1:5354", DnsField.Bootstrap to "127.0.0.1:5355",
                DnsField.Hosts to "v4.example = 192.0.2.8", DnsField.Policy to "*.example.org = 127.0.0.1:5454",
                DnsField.Range4 to "198.18.0.0/15", DnsField.Range6 to "fc00::/18",
                DnsField.Filter to "*.lan\n*.local", DnsField.Listen to "127.0.0.1:1053",
            )
            val staleDns = preferences.snapshot()
            for ((field, value) in fields) update(source) { it.edit(field, value) }
            update(source) { it.copy(excludeSimple = false) }
            val advanced = RuntimePreferences(dir).snapshot().value
            check(advanced.excludeSimple == false && advanced.dns == fields + (DnsField.Servers to servers))
            check(runCatching { preferences.update(source, staleDns) { it.edit(DnsField.Listen, null) } }
                .exceptionOrNull() is SettingsConflict)
            check(preferences.snapshot().value == advanced)
            update(source) { it.edit(DnsField.Filter, "") }
            check(org.json.JSONObject(file.readText()).getJSONArray("dns.fake-ip-filter").length() == 0)
            for (field in fields.keys) {
                update(source) { it.edit(field, null) }
                val json = org.json.JSONObject(file.readText())
                check(!json.has(field.key) && json.get("dns.x-clashnext-exclude-simple-hostnames") == false)
            }
            update(source) { it.copy(excludeSimple = null) }
            update(source) { it.edit(DnsField.Servers, null) }
            val remaining = org.json.JSONObject(file.readText())
            check(remaining.length() == 1 && remaining.get("dns.ipv6") == false)
            update(source) { it.copy(ipv6 = null) }
            check(preferences.compose(source).bytes === source.bytes)

            val baseline = preferences.snapshot()
            val direct = preferences.preview(source, baseline) { it.copy(routingMode = "direct") }
            check(direct.effectiveMode == "direct" && preferences.compose(source).mode == "rule")
            val changed = Profile(0, original.replace("mode: rule", "mode: global").encodeToByteArray(), org.json.JSONObject())
            check(runCatching { preferences.commit(changed, direct) }.exceptionOrNull() is SettingsConflict)
            check(preferences.compose(changed).mode == "global")
            preferences.commit(source, direct)
            val reopened = RuntimePreferences(dir)
            val pinned = reopened.snapshot()
            check(pinned.value.routingMode == "direct" && reopened.compose(changed).mode == "direct")
            val inherit = reopened.preview(changed, pinned) { it.copy(routingMode = null) }
            check(inherit.effectiveMode == "global" && reopened.compose(changed).mode == "direct")
            reopened.commit(changed, inherit)
            check(reopened.compose(changed).bytes === changed.bytes && reopened.compose(source).mode == "rule")
            check(source.bytes.decodeToString() == original)

            val inherited = reopened.snapshot()
            val stale = reopened.preview(source, inherited) { it.copy(routingMode = "global") }
            val replacement = java.io.File(dir, "replacement")
            replacement.writeText("""{"log-level":"warning","dns.ipv6":false}""")
            android.system.Os.rename(replacement.path, file.path)
            val newer = file.readBytes()
            check(runCatching { preferences.commit(source, stale) }.exceptionOrNull() is SettingsConflict)
            check(file.readBytes().contentEquals(newer))
            val oldEditor = preferences.snapshot()
            update(source) { it.copy(routingMode = "rule") }
            check(runCatching { reopened.update(source, oldEditor) { it.copy(ipv6 = true) } }
                .exceptionOrNull() is SettingsConflict)
            check(reopened.snapshot().value.let { it.routingMode == "rule" && it.ipv6 == false })
            val runtimeRule = preferences.compose(source)
            val session = Session(source)
            for (bad in listOf(org.json.JSONObject(), org.json.JSONObject("""{"mode":"bad"}"""),
                               org.json.JSONObject("""{"mode":"direct"}"""))) {
                check(runCatching { session.verifyStartup(runtimeRule, bad) }.isFailure && session.savedMode == null)
            }
            session.verifyStartup(runtimeRule, org.json.JSONObject("""{"mode":"rule"}"""))
            check(session.savedMode == "rule")

            file.writeText("""{"log-level":"warning"}""")
            update(source) { it.copy(ipv6 = false) }
            update(source) { it.copy(networkIPv6 = true) }
            update(source) { it.copy(routingMode = "direct") }
            val restored = RuntimePreferences(dir).snapshot().value
            check(restored.networkIPv6 == true && restored.ipv6 == false && restored.routingMode == "direct")
            val composed = preferences.compose(source)
            val diff = NativeProfile.diff(0, source.bytes, composed.format, composed.bytes).contract(2, "offline_profile")
            check(diff.getString("new_mode") == "direct")
            check(settingChanges(diff).containsAll(listOf("ipv6 false → true", "dns.ipv6 true → false", "log-level info → warning")))
            val reset = update(source) { it.copy(networkIPv6 = null) }
            check(reset.networkIPv6 == null && reset.ipv6 == false && reset.routingMode == "direct")
            update(source) { it.copy(routingMode = null) }
            update(source) { it.copy(ipv6 = null) }
            val hidden = org.json.JSONObject(file.readText())
            check(hidden.length() == 1 && hidden.get("log-level") == "warning")
            check(!preferences.compose(source).bytes.contentEquals(source.bytes))

            for (invalid in listOf("""{"unknown":true}""", """{"mode":"bad"}""", """{"mode":"direct","mode":"rule"}""",
                                   """{"hosts":{"a.test":"192.0.2.1","a.test":"192.0.2.2"}}""",
                                   """{"dns.nameserver-policy":{"a.test":"127.0.0.1","a.test":"127.0.0.2"}}""",
                                   """{"ipv6":"false"}""", """{"dns.ipv6":null}""")) {
                file.writeText(invalid)
                check(runCatching { preferences.compose(source) }.isFailure)
                check(runCatching { update(source) { it.copy(routingMode = "rule") } }.isFailure)
                check(file.readBytes().contentEquals(invalid.encodeToByteArray()))
            }
        } finally {
            file.delete()
            dir.delete()
        }
    }

    private fun exerciseOverrides() {
        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val file = java.io.File(dir, "runtime-settings.json")
        val yaml = "mixed-port: 7890\nallow-lan: false\nlog-level: info\ntun: {mtu: 1400}\nrules: ['MATCH,DIRECT']\n"
        val source = Profile(0, yaml.encodeToByteArray(), org.json.JSONObject())
        val preferences = RuntimePreferences(dir)
        fun preview(field: RuntimeField, value: String?) = preferences.preview(source, preferences.snapshot(), field) {
            it.edit(field, value)
        }
        try {
            file.writeText("""{"mode":"direct","dns.ipv6":false,"hosts":{"local.test":"192.0.2.7"}}""")
            val baseline = preferences.snapshot().value
            check(!preferences.localOnly())
            preferences.saveTakeover(true)
            check(RuntimePreferences(dir).localOnly() && preferences.snapshot().value == baseline)
            preferences.saveTakeover(false)
            check(!RuntimePreferences(dir).localOnly())
            val inherited = preferences.compose(source)
            check(inherited.localPort == 0 && inherited.vpnMtu == 1500)
            for ((field, text) in listOf(RuntimeField.Port to "1", RuntimeField.Port to "65535",
                RuntimeField.Mtu to "1280", RuntimeField.Mtu to "9000", RuntimeField.Skip to "",
                RuntimeField.Protocols to "http", RuntimeField.Protocols to "tls")) {
                val edit = preview(field, text)
                check(edit.after.value.overrides[field] == text && preferences.snapshot().value == baseline)
                if (field == RuntimeField.Skip) check(edit.candidateSummary == "0 项")
            }
            for ((level, label) in listOf("silent" to "静默", "error" to "错误", "warning" to "警告", "info" to "信息", "debug" to "调试")) {
                val edit = preview(RuntimeField.Log, level)
                check(edit.candidateSummary == label && edit.after.value.overrides[RuntimeField.Log] == level)
            }
            val original = file.readBytes()
            for ((field, invalid) in listOf(RuntimeField.Port to "0", RuntimeField.Port to "65536",
                RuntimeField.Port to "1.5", RuntimeField.Mtu to "1279", RuntimeField.Mtu to "9001",
                RuntimeField.Lan to "true", RuntimeField.Lan to "0", RuntimeField.Lan to "False",
                RuntimeField.Log to "trace", RuntimeField.Sniff to "1", RuntimeField.Protocols to "",
                RuntimeField.Protocols to "quic", RuntimeField.Protocols to "tls\nhttp\ntls",
                RuntimeField.Skip to "\tsecret", RuntimeField.Skip to "x".repeat(256),
                RuntimeField.Skip to List(129) { "example.test" }.joinToString("\n"))) {
                check(runCatching { preview(field, invalid) }.isFailure && file.readBytes().contentEquals(original))
            }
            val stale = preview(RuntimeField.Sniff, "false")
            val changed = Profile(0, "# newer\n$yaml".encodeToByteArray(), org.json.JSONObject())
            check(runCatching { preferences.commit(changed, stale) }.exceptionOrNull() is SettingsConflict)
            val loopback = java.net.InetAddress.getByName("127.0.0.1")
            val port = java.net.ServerSocket(0, 1, loopback).use { occupied ->
                val requested = occupied.localPort
                preferences.commit(source, preview(RuntimeField.Port, requested.toString()))
                val runtime = preferences.compose(source)
                check(NativeProfile.localOpen(runtime.format, runtime.bytes, runtime.dnsEnabled, runtime.localPort, null) == 0L)
                requested
            }
            check(runCatching { preferences.commit(source, stale) }.exceptionOrNull() is SettingsConflict)
            val values = mapOf(RuntimeField.Port to port.toString(), RuntimeField.Lan to "false", RuntimeField.Log to "warning",
                RuntimeField.Sniff to "true", RuntimeField.Protocols to "tls\nhttp", RuntimeField.Skip to "private.example",
                RuntimeField.Mtu to "1350", RuntimeField.AutoRoute to "false", RuntimeField.Detect to "true",
                RuntimeField.Strict to "false")
            for ((field, text) in values) {
                val edit = preview(field, text)
                check("private.example" !in checkNotNull(edit.candidateSummary))
                preferences.commit(source, edit)
            }
            val reopened = RuntimePreferences(dir)
            check(reopened.snapshot().value == baseline.copy(overrides = values))
            val runtime = reopened.compose(source)
            check(runtime.localPort == port && runtime.vpnMtu == 1350 && runtime.mode == "direct")
            check(reopened.vpnWarning(source)?.startsWith("tun.auto-route") == true)
            check(runCatching { reopened.compose(source, vpn = true) }.exceptionOrNull() is VpnRouteRequired)
            check(source.bytes.decodeToString() == yaml && "private.example" !in runtime.networkSettings.toString())
            val report = org.json.JSONObject(checkNotNull(NativeProfile.runtimeProfile(runtime.format, runtime.bytes,
                "{}".encodeToByteArray(), false)).decodeToString()).getJSONObject("settings")
            for ((field, expected) in values) check(field.read(report.getJSONObject(field.key).get("value")) == expected)
            val session = Session(source, local = true)
            val handle = session.adoptHandle(NativeProfile.localOpen(runtime.format, runtime.bytes, runtime.dnsEnabled,
                runtime.localPort, null), runtime)
            try {
                val snapshot = NativeProfile.localSnapshot(handle).contract(2, "live_runtime")
                val takeover = snapshot.getJSONObject("takeover")
                check(takeover.getString("listen_addr") == "127.0.0.1:$port" && takeover.getBoolean("sniff_enabled"))
                session.verifyStartup(runtime, snapshot)
                java.net.Socket(loopback, port).use { socket ->
                    socket.soTimeout = 3000
                    socket.getOutputStream().write(byteArrayOf(5, 1, 0))
                    val input = socket.getInputStream()
                    check(input.read() == 5 && input.read() == 0)
                }
                takeover.put("listen_addr", "127.0.0.1:1")
                check(runCatching { Session(source, true).verifyStartup(runtime, snapshot) }.isFailure)
            } finally { session.closeHandle() }
            for (field in values.keys) {
                val inherit = preview(field, null)
                if (field == RuntimeField.Mtu) check(inherit.candidateSummary == "1400")
                if (field == RuntimeField.Port) check(inherit.candidateSummary == "7890")
                preferences.commit(source, inherit)
                check(!org.json.JSONObject(file.readText()).has(field.key))
            }
            check(reopened.snapshot().value == baseline && reopened.compose(source).localPort == 0)
            for (bad in listOf("""{"mixed-port":"9999"}""", """{"tun.mtu":1400.5}""",
                """{"tun.auto-route":"true"}""", """{"sniffer.protocols":"tls"}""", """{"sniffer.skip-domain":[3]}""")) {
                file.writeText(bad)
                check(runCatching { preferences.snapshot() }.isFailure && runCatching { preferences.compose(source) }.isFailure)
                check(file.readText() == bad)
            }
            android.util.Log.i("ClashNextVPN", "runtime overrides: ten fields, inheritance, conflicts, occupied port and loopback SOCKS5 verified")
        } finally { dir.deleteRecursively() }
    }

    private fun exerciseVpnRoutes() {
        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val preferences = RuntimePreferences(dir)
        fun source(tun: String) = Profile(0, ("# private.example\ntun: {$tun}\nrules: ['MATCH,DIRECT']\n")
            .encodeToByteArray(), org.json.JSONObject())
        val defaults = source("mtu: 1500")
        fun blocked(profile: Profile, key: String) {
            val reopened = RuntimePreferences(dir)
            val warning = checkNotNull(reopened.vpnWarning(profile))
            check(warning.startsWith(key) && "已关闭" in warning && "开启" in warning && "private.example" !in warning)
            val failure = runCatching { reopened.compose(profile, vpn = true) }.exceptionOrNull()
            check(failure is VpnRouteRequired && Session(profile, local = false).failureNote(failure) == warning)
        }
        try {
            check(preferences.vpnWarning(defaults) == null)
            check(preferences.compose(defaults, vpn = true).bytes === defaults.bytes)
            for ((field, key) in listOf(RuntimeField.AutoRoute to "tun.auto-route",
                RuntimeField.Detect to "tun.auto-detect-interface", RuntimeField.Strict to "tun.strict-route")) {
                val inherited = source(key.removePrefix("tun.") + ": false")
                blocked(inherited, key)
                val enable = preferences.preview(inherited, preferences.snapshot(), field) { it.edit(field, "true") }
                check(enable.vpnWarning == null && enable.candidateSummary == "开启")
                preferences.commit(inherited, enable)
                check(preferences.vpnWarning(inherited) == null)
                check(preferences.compose(inherited, vpn = true).networkSettings.overrides[field] == "true")
                val reset = preferences.preview(inherited, preferences.snapshot(), field) { it.edit(field, null) }
                check(reset.vpnWarning?.startsWith(key) == true && reset.candidateSummary == "关闭")
                preferences.commit(inherited, reset)
                blocked(inherited, key)
                val disable = preferences.preview(defaults, preferences.snapshot(), field) { it.edit(field, "false") }
                check(disable.vpnWarning?.startsWith(key) == true && preferences.vpnWarning(defaults) == null)
                preferences.commit(defaults, disable)
                blocked(defaults, key)
                check(preferences.compose(defaults).networkSettings.overrides[field] == "false")
                preferences.update(defaults, preferences.snapshot()) { it.edit(field, null) }
                check(preferences.vpnWarning(defaults) == null)
            }
            blocked(source("auto-route: false, auto-detect-interface: false, strict-route: false"), "tun.auto-route")
            blocked(source("auto-detect-interface: false, strict-route: false"), "tun.auto-detect-interface")
            android.util.Log.i("ClashNextVPN", "VPN route requirements: defaults, inherited and local refusals, priority, recovery and Mixed verified")
        } finally { dir.deleteRecursively() }
    }

    private fun exerciseLanAccess() {
        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val file = java.io.File(dir, "runtime-settings.json")
        val yaml = "# untouched\nallow-lan: true\nrules: ['MATCH,DIRECT']\n"
        val source = Profile(0, yaml.encodeToByteArray(), org.json.JSONObject())
        val preferences = RuntimePreferences(dir)
        val field = RuntimeField.Lan
        fun blocked() {
            val failure = runCatching { preferences.compose(source) }.exceptionOrNull()
            check(failure is LanAccessRequired)
            for (local in listOf(true, false)) check(Session(source, local).failureNote(failure) == LAN_WARNING)
        }
        try {
            blocked()
            val original = preferences.snapshot()
            check(preferences.requiresLan(source, original))
            val edit = preferences.preview(source, original, field) { it.edit(field, "false") }
            check(!file.exists() && !edit.lanBlocked && edit.candidateSummary == "仅本机")
            preferences.commit(source, edit)
            val reopened = RuntimePreferences(dir)
            val pinned = reopened.snapshot()
            check(pinned.value.overrides[field] == "false" && !reopened.requiresLan(source, pinned))
            val unrelated = reopened.update(source, pinned) { it.copy(routingMode = "direct") }
            check(org.json.JSONObject(file.readText()).get(field.key) == false)
            val runtime = reopened.compose(source)
            val diff = NativeProfile.diff(0, source.bytes, runtime.format, runtime.bytes).contract(2, "offline_profile")
            check("allow-lan true → false" in settingChanges(diff) && runtime.mode == "direct")
            val session = Session(source, local = true)
            val handle = session.adoptHandle(NativeProfile.localOpen(runtime.format, runtime.bytes, runtime.dnsEnabled,
                runtime.localPort, null), runtime)
            try {
                session.verifyStartup(runtime, NativeProfile.localSnapshot(handle).contract(2, "live_runtime"))
            } finally { session.closeHandle() }
            val restore = reopened.preview(source, unrelated, field) { it.edit(field, null) }
            check(restore.lanBlocked && restore.candidateSummary == null)
            reopened.commit(source, restore)
            val saved = org.json.JSONObject(file.readText())
            check(!saved.has(field.key) && saved.get("mode") == "direct")
            blocked()
            check(source.bytes.decodeToString() == yaml)
            for (invalid in listOf("true", "\"false\"", "0", "1", "null", "false,\"allow-lan\":false")) {
                val bad = "{\"allow-lan\":$invalid}"
                file.writeText(bad)
                check(runCatching { preferences.snapshot() }.isFailure)
                check(runCatching { preferences.compose(source) }.isFailure && file.readText() == bad)
            }
            android.util.Log.i("ClashNextVPN", "LAN access: inherited refusal, loopback only, restart, reset and invalid values verified")
        } finally { dir.deleteRecursively() }
    }

    private fun exerciseSelections() {
        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val yaml = """
            mode: rule
            proxy-groups:
              - {name: 入口, type: select, proxies: [DIRECT, REJECT]}
              - {name: 备用, type: select, proxies: [REJECT, DIRECT]}
            rules: ['DOMAIN,backup.example,备用', 'MATCH,入口']
        """.trimIndent()
        fun profile(name: String) = Profile(0, yaml.encodeToByteArray(), org.json.JSONObject(),
            sourceId = sourceDigest("document", "content://private/$name?token=not-for-storage"))
        val first = profile("one")
        val other = profile("two")
        val preferences = RuntimePreferences(dir)
        val path = java.io.File(dir, "selections-${first.sourceId}.json")
        val reject = Command.Select("入口", "REJECT")
        val backup = Command.Select("备用", "DIRECT")
        val vpn = InstrumentVpnService()
        fun open(runtime: RuntimeProfile, local: Boolean, data: ByteArray? = runtime.selections.data) =
            if (local) NativeProfile.localOpen(runtime.format, runtime.bytes, runtime.dnsEnabled, runtime.localPort, data)
            else NativeProfile.open(vpn, runtime.bytes, runtime.vpnMtu, data)
        fun inspect(profile: Profile, local: Boolean, block: (Long, org.json.JSONObject) -> Unit) {
            val runtime = RuntimePreferences(dir).compose(profile)
            val session = Session(profile, local)
            val handle = session.adoptHandle(open(runtime, local), runtime)
            try {
                val snapshot = (if (local) NativeProfile.localSnapshot(handle) else NativeProfile.snapshot(handle))
                    .contract(2, "live_runtime")
                session.verifyStartup(runtime, snapshot)
                block(handle, snapshot)
            } finally { session.closeHandle() }
        }
        try {
            val before = preferences.selections(first)
            inspect(first, true) { handle, snapshot ->
                check(snapshot.currentMember("入口") == "DIRECT")
                check(runCatching { preferences.commitSelection(first, before, reject) { snapshot } }
                    .exceptionOrNull() is SettingsConflict)
                check(NativeProfile.localSelect(handle, "入口".encodeToByteArray(), "REJECT".encodeToByteArray()) == 0)
                val switched = NativeProfile.localSnapshot(handle).contract(2, "live_runtime")
                check(switched.currentMember("入口") == "REJECT" && !path.exists())
                val pinned = preferences.commitSelection(first, before, reject) { switched }
                check(pinned.members == mapOf("入口" to "REJECT"))
                check(NativeProfile.localSelect(handle, "备用".encodeToByteArray(), "DIRECT".encodeToByteArray()) == 0)
                val second = NativeProfile.localSnapshot(handle).contract(2, "live_runtime")
                check(runCatching { preferences.commitSelection(first, before, backup) { second } }
                    .exceptionOrNull() is SettingsConflict)
                check(runCatching { preferences.commitSelection(other, pinned, backup) { second } }
                    .exceptionOrNull() is SettingsConflict)
                preferences.commitSelection(first, pinned, backup) { second }
                preferences.commitSelection(other, preferences.selections(other), backup) { second }
                check(NativeProfile.localSelect(handle, "入口".encodeToByteArray(), "DIRECT".encodeToByteArray()) == 0)
                val temporary = NativeProfile.localSnapshot(handle).contract(2, "live_runtime")
                check(temporary.currentMember("入口") == "DIRECT")
                check(runCatching { Session(first, true).verifyStartup(preferences.compose(first), temporary) }
                    .exceptionOrNull() is SelectionFailure)
            }
            check("private" !in path.readText() && "token" !in path.readText() && "rules" !in path.readText())
            check(android.system.Os.stat(path.path).st_mode and 63 == 0)
            val updated = editedProfile(first, "# refreshed\n$yaml").first
            val removed = editedProfile(first, yaml.replace("[DIRECT, REJECT]", "[DIRECT]")).first
            for (local in listOf(true, false)) {
                val stale = preferences.compose(removed)
                check(open(stale, local) == 0L)
                check(open(stale, local, ByteArray(65537)) == 0L)
                inspect(updated, local) { _, snapshot ->
                    check(snapshot.currentMember("入口") == "REJECT" && snapshot.currentMember("备用") == "DIRECT")
                }
            }
            inspect(other, true) { _, snapshot ->
                check(snapshot.currentMember("入口") == "DIRECT" && snapshot.currentMember("备用") == "DIRECT")
            }
            val reviewed = preferences.selections(removed)
            check(runCatching { preferences.commitSelection(updated, reviewed, null) { null } }
                .exceptionOrNull() is SettingsConflict)
            preferences.commitSelection(removed, reviewed, null) { null }
            inspect(removed, true) { _, snapshot -> check(snapshot.currentMember("备用") == "REJECT") }
            check(preferences.selections(other).members == mapOf("备用" to "DIRECT"))
            for (invalid in listOf("""{"入口":"REJECT","入口":"DIRECT"}""", """{"入口":false}""", "x".repeat(65537))) {
                path.writeText(invalid)
                val broken = preferences.selections(first)
                check(broken.members == null && runCatching { preferences.compose(first) }.exceptionOrNull() is SelectionFailure)
                check(preferences.commitSelection(first, broken, null) { null }.members == emptyMap<String, String>())
            }
            val stale = preferences.selections(first)
            val replacement = java.io.File(dir, "replacement").apply { writeText("""{"入口":"REJECT"}""") }
            android.system.Os.rename(replacement.path, path.path)
            check(runCatching { preferences.commitSelection(first, stale, null) { null } }.exceptionOrNull() is SettingsConflict)
            check(preferences.selections(first).members == mapOf("入口" to "REJECT"))
        } finally { dir.deleteRecursively() }
    }

    private fun exerciseDailyStats() {
        val selection = org.json.JSONObject("""{"groups":{"GLOBAL":{},"global":{},"B":{}},"group_order":["GLOBAL","B","global"]}""")
        check(selection.homePolicyGroup("rule") == "B")
        check(selection.homePolicyGroup("global") == "GLOBAL")
        check(selection.homePolicyGroup("direct") == null)
        val groupsByName = selection.getJSONObject("groups")
        groupsByName.remove("B")
        check(selection.homePolicyGroup("rule") == "global")
        groupsByName.remove("global")
        check(selection.homePolicyGroup("rule") == null)
        groupsByName.put("节点选择", org.json.JSONObject())
        groupsByName.remove("GLOBAL")
        check(selection.homePolicyGroup("global") == null && selection.homePolicyGroup("rule") == "节点选择")
        fun policies(expected: Series, vararg names: String?) {
            for (name in names) {
                check(policySeries(name) == expected) { "Unexpected policy series for $name" }
                check(routeSeries("DIRECT", name) == expected) { "Unexpected request series for $name" }
            }
        }
        policies(Series.Teal, "流媒体", "Streaming")
        policies(Series.Magenta, "AI 服务", "AI", "𠮷", "proxy")
        policies(Series.Orange, "漏网之鱼", "Final", "A", "上海")
        policies(Series.Steel, "节点选择", "代理", "Proxy", "PROXY", "GLOBAL", "Main")
        policies(Series.Mint, "Office-3")
        policies(Series.Violet, "自动选择", "Auto")
        policies(Series.Sand, "直连", "DIRECT", "Direct")
        policies(Series.Slate, "Apple", "REJECT", "REJECT-DROP", "", null, "其他", "其他策略", "策略未记录", "策略未确认")
        check(routeSeries("REJECT", "Streaming") == Series.Slate && routeSeries("REJECT-DROP", "A") == Series.Slate)
        check(routeSeries(null, null) == Series.Slate && routeSeries("A", "A") == Series.Orange)
        check(listOf("CN", "TW", "US", "KR", "HK", "JP", "SG", "DE", null).map(::regionSeries) ==
            listOf(Series.Sand, Series.Teal, Series.Steel, Series.Magenta, Series.Orange, Series.Violet, Series.Mint, Series.Slate, Series.Slate))
        check(regionSeries(nominalRegion("中国大陆 01")) == Series.Sand && regionSeries("cn") == Series.Sand)
        check(listOf("ss", "SS2022", "Shadowsocks", "Shadowsocks 2022", "SHADOWSOCKS-2022").all { protocolSeries(it) == Series.Teal })
        check(listOf("VLESS", "VLESS Reality", "vless-reality").all { protocolSeries(it) == Series.Violet })
        check(protocolSeries("Trojan") == Series.Steel && protocolSeries("unknown") == Series.Slate)
        check(protocolSeries("HY2") == Series.Orange && protocolSeries("Hysteria2") == Series.Orange)
        val trace = org.json.JSONObject("""{"dns_step":{"status":"numeric_ip"},
            "rule_step":{"status":"matched","rule_index":0,"kind":"MATCH","target":"rule"},
            "group_hops":[{"group":"rule","selected":"global"}],
            "outbound_chain":[{"node":"global","protocol":"vmess"}],"final_action":"proxy"}""")
        check(trace.traceSummary() == "DNS / IP 地址\n规则 / 已命中 No.1 MATCH → rule\nrule → global\nglobal / VMess\n最终动作 / 代理")
        trace.put("dns_step", org.json.JSONObject().put("status", "estimated"))
        trace.put("rule_step", org.json.JSONObject().put("status", "needs_address").put("rule_index", 0))
        check(trace.traceSummary().startsWith("DNS / 离线估算\n规则 / 需要解析 IP No.1\nrule → global"))
        trace.getJSONObject("dns_step").put("status", "fake_ip_cached")
        trace.put("rule_step", org.json.JSONObject().put("status", "no_match"))
        check(trace.traceSummary().startsWith("DNS / 已缓存 Fake-IP\n规则 / 未命中\n"))
        val snapshot = org.json.JSONObject("""{
            "sampled_unix_ms":1798070400000,
            "traffic":{"bytes_uploaded":1000,"bytes_downloaded":9000}
        }""")
        check(DailyTraffic.read(snapshot) == null && DnsToday.read(snapshot) == null)
        val daily = org.json.JSONObject("""{
            "date":"2026-12-24","from_unix_ms":1798066800000,"uploaded":4,"downloaded":12,
            "days":[{"date":"2026-12-18","uploaded":2,"downloaded":3},{"date":"2026-12-24","uploaded":4,"downloaded":12}],
            "routes":[{"policy":"A","node":"日本 01","country_code":"HK","uploaded":1,"downloaded":8},
                      {"policy":"A","node":"香港 02","country_code":null,"uploaded":2,"downloaded":2},
                      {"policy":"DIRECT","node":"DIRECT","country_code":null,"uploaded":1,"downloaded":2}]
        }""")
        val hourly = org.json.JSONArray()
        repeat(24) { hour -> hourly.put(org.json.JSONObject().put("uploaded", if (hour == 8) 4 else 0).put("downloaded", if (hour == 8) 12 else 0)) }
        daily.put("hourly", hourly)
        snapshot.getJSONObject("traffic").put("daily", daily)
        val bytes = checkNotNull(DailyTraffic.read(snapshot))
        check(bytes.bytes.total == 16L && bytes.days.map { it.bytes.total } == listOf(5L, 16L) && bytes.hourly[8].total == 16L)
        check(bytes.policies.first().label == "A" && bytes.policies.first().value == 13L && bytes.policies.sumOf { it.value } == 16L)
        check(bytes.policies.map { it.series } == listOf(Series.Orange, Series.Sand))
        val routes = daily.getJSONArray("routes")
        routes.getJSONObject(0).put("policy", "𠮷")
        routes.getJSONObject(1).put("policy", "")
        routes.getJSONObject(2).remove("policy")
        check(checkNotNull(DailyTraffic.read(snapshot)).policies == listOf(
            Share("𠮷", 9L, Series.Magenta), Share("其他策略", 7L, Series.Slate)))
        check(bytes.nodes.first().value == 9L && bytes.exits.single { it.unconfirmed }.value == 7L)
        check(bytes.exits.single { !it.unconfirmed }.series == Series.Orange)
        exerciseDayBoundaries(snapshot, daily)
        daily.put("downloaded", Long.MAX_VALUE)
        check(DailyTraffic.read(snapshot) == null)
        snapshot.put("dns_today", org.json.JSONObject("""{"direct":{"cache":0,"local":3},"proxy":{"fake_ip":2,"cache":1,"failed":1}}"""))
        val dns = checkNotNull(DnsToday.read(snapshot))
        check(dns.total == 7L && dns.resultTotal(DnsResult.Cache) == 1L && dns.routeTotal(DnsRoute.Direct) == 3L)
        check(dns[DnsRoute.Direct, DnsResult.Cache] == 0L && dns[DnsRoute.Direct, DnsResult.Fake] == null)
        check(dns.routeTotal(DnsRoute.Tailnet) == null && dns.results.sumOf { it.value } == 7L)
        check(dns.results.single { it.label == "本地" }.series == Series.Steel)
        check(dns.results.single { it.label == "Fake-IP" }.value == 2L)
        val node = org.json.JSONObject("""{"name":"新加坡 04","ewma_rtt_ms":32}""")
        check(node.successRate() == "未采样" && node.disconnectCount() == "未采样")
        check(node.exitState(10) == ExitState.Unknown && NodeExit(node, 10).mismatch == null)
        node.put("healthy", true).put("success_count", 0).put("failure_count", 0)
            .put("last_sample_unix_ms", 1).put("handshake_rtt_ms", 0)
        check(node.connectionRecord() == "未采样")
        node.put("exit_observation", org.json.JSONObject("""{"observed_unix_ms":1,"country_code":"SG"}"""))
        check(node.connectionRecord() == "未采样" && node.exitState(10) == ExitState.Verified)
        check(node.routeAvailability() == "未采样")
        node.put("probe_rtt_ms", 0)
        check(node.routeAvailability() == "可用")
        node.put("healthy", false).put("last_error", "timed_out")
        check(node.routeAvailability() == "不可用（超时）" && node.latency("probe_rtt_ms") == "超时")
        node.remove("last_error")
        node.put("last_rtt_ms", 0)
        check(node.connectionRecord() == "未采样" && node.latency("probe_rtt_ms") == "0 ms" && node.successRate() == "未采样")
        node.put("success_count", 1)
        check(node.connectionRecord().endsWith("成功 1 │ 失败 0") && node.successRate() == "未采样")
        node.put("success_count", 0).put("failure_count", 1).remove("last_sample_unix_ms")
        check(node.connectionRecord() == "成功 0 │ 失败 1")
        node.remove("probe_rtt_ms")
        node.remove("last_rtt_ms")
        check(node.routeAvailability() == "不可用")
        node.put("success_ewma_ppm", 0).put("disconnect_count", 0).put("exit_failed_unix_ms", 2)
        check(node.successRate() == "0.0%" && node.disconnectCount() == "0 次" && node.exitState(10) == ExitState.Failed)
        node.put("exit_observation", org.json.JSONObject("""{"observed_unix_ms":3,"country_code":"HK"}"""))
        check(NodeExit(node, 10).mismatch == true && node.exitState(10) == ExitState.Verified && node.exitState(86_400_004) == ExitState.Expired)
    }

    private fun exerciseCurrentNodeExit() {
        val snapshot = org.json.JSONObject("""{
            "sampled_unix_ms":100,
            "groups":{"入口":{"now":"日本 01"}},
            "nodes":{"日本 01":{"name":"日本 01","exit_observation":{
                "exit_ip":"203.0.113.7","observed_unix_ms":100,"country_code":" hk ","asn":64512
            }}}
        }""")
        val nodes = snapshot.getJSONObject("nodes")
        val node = checkNotNull(snapshot.resolvedNode("入口"))
        val observation = node.getJSONObject("exit_observation")
        fun reading() = NodeExit(node, snapshot.countValue("sampled_unix_ms"))
        fun unavailable(expected: ExitState) {
            val sample = snapshot.countValue("sampled_unix_ms")
            val exit = reading()
            check(exit.state == expected && exit.nominal == "JP" && exit.regionLabel == expected.label)
            check(exit.ip == null && exit.measured == null && exit.mismatch == null)
            val summary = exit.label
            check((if (expected == ExitState.Unknown) "未观测" else expected.label) in summary)
            check("出口不符" !in summary && "203.0.113.7" !in summary && "HK" !in summary.uppercase() && "64512" !in summary)
            check(NodeFilter.Pending.matches(node, sample) && !NodeFilter.Mismatch.matches(node, sample))
            check(matchingNodes(nodes, sample, " HK ", NodeFilter.All, false).isEmpty())
            check(matchingNodes(nodes, sample, "jP", NodeFilter.Pending, false) == listOf("日本 01"))
            check("暂无可比较地区" in exitSummary(nodes, sample))
        }
        val fresh = reading()
        check(fresh.state == ExitState.Verified && fresh.ip == "203.0.113.7" && fresh.measured == "HK")
        check(fresh.mismatch == true && "出口不符" in fresh.label && fresh.regionLabel == "实测 HK")
        check(NodeFilter.Mismatch.matches(node, 100) && !NodeFilter.Pending.matches(node, 100))
        check(matchingNodes(nodes, 100, " 香港 ", NodeFilter.Mismatch, true) == listOf("日本 01"))
        check(matchingNodes(nodes, 100, "hK", NodeFilter.Pending, true).isEmpty())
        val times = org.json.JSONObject("""{
            "A":{"name":"日本 / 香港","protocol":"naive","last_error":"timed_out","probe_rtt_ms":1},
            "B":{"name":"B","protocol":"ss","probe_rtt_ms":20},"C":{"name":"C","protocol":"ss","probe_rtt_ms":0}
        }""")
        check(matchingNodes(times, 100, " ", NodeFilter.All, true) == listOf("C", "B", "A"))
        check(matchingNodes(times, 100, "jp", NodeFilter.All, true).isEmpty())
        check(matchingNodes(times, 100, "NaïveProxy", NodeFilter.Timeout, true) == listOf("A"))
        check(times.getJSONObject("A").latency("probe_rtt_ms") == "超时")
        android.util.Log.i("ClashNextVPN", "node search: declared and measured regions, zero RTT and stale timeout passed")
        check("出口不符 1 / 可比 1" in exitSummary(nodes, 100))
        snapshot.put("sampled_unix_ms", 86_400_099L)
        check(reading().mismatch == true)
        snapshot.put("sampled_unix_ms", 86_400_100L)
        unavailable(ExitState.Expired)
        check("历史采样时间 100" in reading().label)
        node.put("exit_failed_unix_ms", 100)
        unavailable(ExitState.Failed)
        snapshot.put("sampled_unix_ms", 99)
        unavailable(ExitState.Unknown)
        node.put("exit_failed_unix_ms", 99)
        unavailable(ExitState.Failed)
        snapshot.remove("sampled_unix_ms")
        unavailable(ExitState.Unknown)
        snapshot.put("sampled_unix_ms", 101)
        check(reading().mismatch == true)
        node.put("exit_failed_unix_ms", 101)
        unavailable(ExitState.Failed)
        node.put("exit_failed_unix_ms", 102)
        check(reading().mismatch == true)
        for (code in listOf(null, "", " ", "XX", " zz ", "A", "GBR", "A1", "ß", "ıT", "éA")) {
            observation.put("country_code", code)
            val exit = reading()
            check(exit.state == ExitState.Verified && exit.ip == "203.0.113.7" && exit.measured == null)
            check(exit.mismatch == null && "地区未确认" in exit.label && "出口不符" !in exit.label)
            check(NodeFilter.Pending.matches(node, 101) && !NodeFilter.Mismatch.matches(node, 101))
            check("暂无可比较地区" in exitSummary(nodes, 101))
        }
        observation.put("country_code", " jp ")
        check(reading().mismatch == false && "出口不符 0 / 可比 1" in exitSummary(nodes, 101))
        observation.put("country_code", " Fr ")
        check(reading().measured == "FR" && reading().mismatch == true)
        val unlocated = org.json.JSONObject("""{"name":"台湾 02","exit_observation":{"observed_unix_ms":100,"exit_ip":"203.0.113.8"}}""")
        nodes.put("台湾 02", unlocated)
        val summary = exitSummary(nodes, 101)
        check("IP 已核验 2" in summary && "地区未确认 1" in summary && "出口不符 1 / 可比 1" in summary)
        nodes.remove("台湾 02")
        for (name in listOf("中转", "日本 / 香港", "SG 英国", "德国 东京")) {
            node.put("name", name)
            val exit = reading()
            check(exit.nominal == null && exit.measured == "FR" && exit.mismatch == null)
            check(!NodeFilter.Mismatch.matches(node, 101) && "暂无可比较地区" in exitSummary(nodes, 101))
        }
        for ((name, code) in mapOf("香港" to "HK", "台湾" to "TW", "日本" to "JP", "韩国" to "KR",
            "新加坡" to "SG", "美国" to "US", "英国" to "GB", "德国" to "DE", "中国大陆" to "CN",
            "台灣" to "TW", "Hong-Kong" to "HK", "Tokyo JP" to "JP", "UK" to "GB")) {
            check(nominalRegion("$name 01") == code)
        }
    }

    private fun exerciseTrafficHistory() {
        fun hostMemory(phase: String) {
            val status = java.io.File("/proc/self/status").readLines()
            fun bytes(key: String) = status.first { it.startsWith("$key:") }
                .substringAfter(':').trim().removeSuffix("kB").trim().toLong() * 1024L
            val rss = bytes("VmRSS")
            val peak = bytes("VmHWM")
            check(rss > 0 && peak >= rss)
            android.util.Log.i("ClashNextVPN", "HOST_MEMORY android-instrumentation phase=$phase rss_bytes=$rss peak_rss_bytes=$peak")
        }
        hostMemory("before-local")
        val root = java.io.File(targetContext.noBackupFilesDir, java.util.UUID.randomUUID().toString())
        check(root.mkdir())
        try {
            val source = Profile(0, "rules: ['MATCH,DIRECT']\n".encodeToByteArray(), org.json.JSONObject())
            val runtime = RuntimePreferences(root).compose(source)
            val local = Session(source, local = true)
            val saved: List<DayVolume>
            try {
                val handle = local.adoptHandle(NativeProfile.localOpen(runtime.format, runtime.bytes,
                    runtime.dnsEnabled, 0, null), runtime)
                fun sample() = NativeProfile.localSnapshot(handle).contract(3, "live_runtime")
                val blocked = java.io.File(root, "traffic-history")
                check(blocked.createNewFile())
                local.bindHistory(root)
                val first = sample()
                check(first.getJSONObject("takeover").getBoolean("proxy_listening"))
                check(local.historyNote(first).contains("仅统计本次会话"))
                check(blocked.delete())
                local.bindHistory(root)
                val port = first.getJSONObject("takeover").getString("listen_addr").substringAfterLast(':').toInt()
                exchangeHttp(port)
                // Wait for the forwarding task to publish its last delta before comparing both modes.
                val deadline = android.os.SystemClock.elapsedRealtime() + 1000
                var snapshot = sample()
                while (snapshot.getJSONObject("counts").getInt("active_connections") > 0 &&
                    android.os.SystemClock.elapsedRealtime() < deadline) {
                    android.os.SystemClock.sleep(10)
                    snapshot = sample()
                }
                check(local.historyNote(snapshot).isEmpty())
                saved = checkNotNull(DailyTraffic.read(snapshot)).days
                check(saved.any { it.bytes.up > 0 } && saved.any { it.bytes.down > 0 })
                hostMemory("loopback")
            } finally { local.closeHandle() }
            val tun = Session(source)
            try {
                // No route installation or VPN grant: only open the userspace engine.
                val handle = tun.adoptHandle(NativeProfile.open(InstrumentVpnService(), runtime.bytes,
                    runtime.vpnMtu, null), runtime)
                tun.bindHistory(root)
                val snapshot = NativeProfile.snapshot(handle).contract(3, "live_runtime")
                check(tun.historyNote(snapshot).isEmpty())
                val traffic = snapshot.getJSONObject("traffic")
                check(traffic.getLong("bytes_uploaded") == 0L && traffic.getLong("bytes_downloaded") == 0L)
                val days = checkNotNull(DailyTraffic.read(snapshot)).days
                check(days.containsAll(saved))
            } finally { tun.closeHandle() }
            hostMemory("after-tun-close")
        } finally { root.deleteRecursively() }
    }

    private fun exerciseRequestCapture() {
        val rows = org.json.JSONArray("""[
            {"seq":1,"connection_id":42,"protocol":"https","method":null,"status":null,"upload":13,"download":24,
             "url":"https://private-sentinel.invalid/", "user_agent":"private-sentinel", "rule":"DOMAIN[7]",
             "chains":["NODE-0aacb123","GROUP-a123abcd"]},
            {"seq":2,"connection_id":43,"protocol":"http","method":"POST","status":399,"upload":15,"download":26,
             "rule":"private-sentinel[7]","chains":["private-sentinel"]},
            {"seq":3,"connection_id":44,"protocol":"http","method":"private-sentinel","status":400,"upload":17,"download":28,
             "rule":"MATCH[2]","chains":["DIRECT"]},
            {"seq":4,"connection_id":45,"protocol":"private-sentinel","method":"GET","status":200,"upload":1,"download":2}
        ]""")
        val records = recentRequests(rows)
        check(records.map { it.seq } == listOf(3L, 2L, 1L))
        val error = records.single { it.matches(RequestProtocol.HTTP, RequestStatus.Error) }
        check(error.summary == "#44 / HTTP — / HTTP 错误 400" && error.rule == "MATCH[2]" && error.chain == "DIRECT")
        val ok = records.single { it.matches(null, RequestStatus.Observed) }
        check(ok.method == "POST" && ok.status == 399 && ok.rule == null && ok.chain == null)
        check(ok.ruleIndex == null && error.ruleIndex == 2L && records.single { it.ruleIndex == 7L }.seq == 1L)
        val unknown = records.single { it.matches(RequestProtocol.HTTPS, RequestStatus.Unknown) }
        check(unknown.summary == "#42 / HTTPS — / 未观测" && !unknown.matches(null, RequestStatus.Error))
        check(unknown.chain == "NODE-0aacb123 → GROUP-a123abcd" && unknown.rule == "DOMAIN[7]")
        check(error.series == Series.Sand && ok.series == Series.Slate && unknown.series == policySeries("GROUP-a123abcd"))
        check(unknown.upload == 13L && unknown.download == 24L && records.none { "private-sentinel" in it.summary })
        check(error.reason == "请求无效" && ok.reason == null && unknown.reason == null)
        fun reason(status: Int?, failure: String?): RequestRecord {
            val entry = org.json.JSONObject().put("seq", 1).put("connection_id", 2).put("protocol", "http")
                .put("upload", 1).put("download", 0).put("status", status ?: org.json.JSONObject.NULL).put("failure", failure)
            return recentRequests(org.json.JSONArray().put(entry)).single()
        }
        check(reason(404, "upstream_timeout").reason == "未找到")
        check(reason(418, null).reason == "客户端请求错误" && reason(599, null).reason == "服务端错误")
        check(reason(200, "upstream_reset").reason == null)
        for ((code, label) in mapOf("upstream_reset" to "上游连接重置", "upstream_timeout" to "上游连接超时",
            "upstream_io" to "上游传输错误", "upstream_io:private-sentinel" to null, "UPSTREAM_RESET" to null, null to null)) {
            val item = reason(null, code)
            check(item.kind == RequestStatus.Unknown && item.reason == label && "private-sentinel" !in item.summary)
        }
        android.util.Log.i("ClashNextVPN", "request reasons: HTTP 400/404, transport allowlist and unknown status verified")

        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        try {
            val profile = Profile(0, "mode: rule\ndns: {enable: true, nameserver: ['127.0.0.1:5353']}\nhosts: {daily.example: '192.0.2.99'}\nrules: ['MATCH,DIRECT']\n".encodeToByteArray(), org.json.JSONObject())
            val runtime = RuntimePreferences(dir).compose(profile)
            var previous: Session? = null
            // No VpnService.prepare/establish, system consent or device traffic: only open the native TUN handle.
            for (local in listOf(true, false, true)) {
                val session = checkNotNull(Tunnel.begin(profile, local))
                try {
                    val handle = session.adoptHandle(if (local) NativeProfile.localOpen(runtime.format, runtime.bytes,
                        runtime.dnsEnabled, 0, null) else NativeProfile.open(InstrumentVpnService(), runtime.bytes,
                        runtime.vpnMtu, null), runtime)
                    if (dailyUi) session.bindHistory(dir)
                    fun sample() = (if (local) NativeProfile.localSnapshot(handle) else NativeProfile.snapshot(handle))
                        .contract(3, "live_runtime")
                    fun current() = checkNotNull(Tunnel.state.value.capture)
                    fun publish() {
                        val snapshot = sample()
                        check("private-sentinel" !in snapshot.optJSONArray("requests")?.toString().orEmpty())
                        Tunnel.publish(session, snapshot, null, "")
                        check(!checkNotNull(Tunnel.state.value.snapshot).has("requests"))
                    }
                    fun change(enabled: Boolean) {
                        val stale = sample()
                        check(Tunnel.changeCapture(session, enabled))
                        val command = session.commands.remove() as Command.Capture
                        check(current().pending === command && current().rows.isEmpty())
                        Tunnel.publish(session, stale, null, "")
                        check(current().pending === command && current().rows.isEmpty())
                        val note = session.applyCapture(command)
                        val actual = sample()
                        check(actual.getJSONObject("capabilities").get("requests") == enabled && note.isEmpty())
                        check((actual.optJSONArray("requests")?.length() ?: 0) == 0)
                        Tunnel.publish(session, actual, null, note, command)
                        check(current().enabled == enabled && current().pending == null && !current().failed)
                    }
                    val first = sample()
                    session.verifyStartup(runtime, first)
                    check(!first.capabilities.requests && (first.optJSONArray("requests")?.length() ?: 0) == 0)
                    if (dailyUi) check(first.capabilities.trafficHistory && session.historyNote(first).isEmpty())
                    check(checkNotNull(DailyTraffic.read(first)).bytes.total == 0L && first.getJSONObject("rule_hits").length() == 0)
                    kotlinx.coroutines.runBlocking {
                        check("192.0.2.99" in checkNotNull(session.queryDns("daily.example", DnsKind.A)))
                        check(session.clearDnsCache())
                    }
                    val inspected = sample()
                    val dns = checkNotNull(DnsToday.read(inspected))
                    check(dns.total == 1L && dns.resultTotal(DnsResult.Local) == 1L && inspected.countValue("dns_cache_entries") == 0L)
                    Tunnel.publish(session, first, null, "")
                    val takeover = first.getJSONObject("takeover")
                    check(takeover.get("kill_switch") == false && takeover.get("kill_switch_tripped") == false)
                    check(connectionStatus(Tunnel.state.value).guard == KernelGuard.Off)
                    previous?.let { stale ->
                        check(!Tunnel.changeCapture(stale, true))
                        Tunnel.publish(stale, first, null, "stale")
                        check(current().session === session && Tunnel.state.value.note.isEmpty())
                    }
                    check(!current().enabled && current().rows.isEmpty())
                    val port = if (local) first.getJSONObject("takeover").getString("listen_addr").substringAfterLast(':').toInt() else 0
                    if (local) {
                        exchangeHttp(port)
                        check((sample().optJSONArray("requests")?.length() ?: 0) == 0)
                    }
                    // The command was queued, but the unchanged live snapshot must not be treated as approval.
                    check(Tunnel.changeCapture(session, true))
                    val unconfirmed = session.commands.remove() as Command.Capture
                    Tunnel.publish(session, sample(), null, "", unconfirmed)
                    check(current().failed && !current().enabled && current().rows.isEmpty())
                    change(true)
                    if (local) {
                        exchangeHttp(port) {
                            publish()
                            val record = current().rows.single()
                            check(record.kind == RequestStatus.Unknown && record.ruleIndex == 0L)
                            check("最终动作 / 直连" in session.observed(record.connection))
                        }
                        // The socket can deliver the response before the forwarding task publishes its counters.
                        val deadline = android.os.SystemClock.elapsedRealtime() + 1000
                        publish()
                        var observed = current().rows.single()
                        while ((observed.status == null || observed.upload == 0L || observed.download == 0L) &&
                            android.os.SystemClock.elapsedRealtime() < deadline) {
                            android.os.SystemClock.sleep(10)
                            publish()
                            observed = current().rows.single()
                        }
                        check(observed.status == 400 && observed.method == "GET" && observed.rule == "MATCH[0]")
                        check(observed.chain == "DIRECT" && observed.upload > 0 && observed.download > 0)
                        val readback = checkNotNull(Tunnel.state.value.snapshot)
                        check(connectionStatus(Tunnel.state.value).guard == KernelGuard.Off)
                        val day = checkNotNull(DailyTraffic.read(readback))
                        check(day.bytes.up > 0L && day.bytes.down > 0L && day.hourly.sumOf { it.total } == day.bytes.total)
                        check(day.exits.single().unconfirmed && day.nodes.single().label == "DIRECT")
                        check(readback.getJSONObject("rule_hits").getLong("0") == 2L)
                        val report = diagnostics(Tunnel.state.value)
                        check("private-sentinel" !in report && "MATCH[0]" !in report && "GET" !in report)
                        if (dailyUi) {
                            exerciseDailyChart(day)
                            return
                        }
                    }
                    change(false)
                    check(current().rows.isEmpty())
                    change(true)
                    Tunnel.stop(session)
                    check(Tunnel.state.value.capture == null && !Tunnel.changeCapture(session, true))
                    check(connectionStatus(Tunnel.state.value).guard == KernelGuard.NoSnapshot)
                    previous = session
                } finally {
                    session.closeHandle()
                    Tunnel.finish(session, "")
                }
            }
            check(!java.io.File(dir, "runtime-settings.json").exists())
            android.util.Log.i("ClashNextVPN", "private requests: loopback, TUN readback, filters, privacy and session reset verified")
        } finally { dir.deleteRecursively() }
    }

    private fun checkConnectionWidget(state: VpnState) {
        val reading = widgetReading(state)
        runOnMainSync {
            val sizes = listOf(Triple(220, 110, 2f), Triple(340, 156, 1f))
            val themes = listOf(Configuration.UI_MODE_NIGHT_NO, Configuration.UI_MODE_NIGHT_YES)
            for (night in themes) for ((width, height, scale) in sizes) {
                val config = Configuration(targetContext.resources.configuration).apply {
                    uiMode = (uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or night
                    fontScale = scale
                }
                val host = targetContext.createConfigurationContext(config)
                val density = host.resources.displayMetrics.density
                fun dp(value: Int) = (value * density).roundToInt()
                fun exact(value: Int) = View.MeasureSpec.makeMeasureSpec(dp(value), View.MeasureSpec.EXACTLY)
                val view = connectionWidgetViews(host, reading).apply(host, FrameLayout(host))
                view.measure(exact(width), exact(height))
                view.layout(0, 0, view.measuredWidth, view.measuredHeight)
                val home = view.requireViewById<View>(R.id.widget_home)
                check(home.isClickable && home.isFocusable && home.height >= dp(48))
                val up = view.requireViewById<TextView>(R.id.widget_up)
                val down = view.requireViewById<TextView>(R.id.widget_down)
                val upKey = view.requireViewById<View>(R.id.widget_up_key)
                val downKey = view.requireViewById<View>(R.id.widget_down_key)
                check((upKey.visibility == View.VISIBLE) == (reading.up != null))
                check((downKey.visibility == View.VISIBLE) == (reading.down != null))
                val quiet = host.getColor(R.color.widget_quiet)
                val dark = night == Configuration.UI_MODE_NIGHT_YES
                val upload = android.graphics.Color.parseColor(if (dark) "#FFAA65" else "#954409")
                val download = android.graphics.Color.parseColor(if (dark) "#56D5D8" else "#006C71")
                check(up.currentTextColor == if (reading.up == null) quiet else upload)
                check(down.currentTextColor == if (reading.down == null) quiet else download)
                if (reading.up == 0L) check(up.text.toString() == "↑ 0 B/s")
                if (reading.down == 1500L) check(down.text.toString() == "↓ 1.50 KB/s")
                val button = view.requireViewById<TextView>(R.id.widget_action)
                val details = view.requireViewById<View>(R.id.widget_details)
                val label = view.requireViewById<TextView>(R.id.widget_state)
                val policy = view.requireViewById<TextView>(R.id.widget_policy)
                val exit = view.requireViewById<TextView>(R.id.widget_exit)
                check(label.currentTextColor == host.getColor(R.color.widget_ink))
                check(label.text.toString() == reading.status.label && policy.text.toString() == reading.status.policy)
                if (reading.status.blocked) {
                    check(label.text.toString() == "内核已阻断" && button.text.toString() == "断开")
                    check(exit.text.toString() == "排障后手动重置" && "已连接" !in checkNotNull(home.contentDescription))
                    check(up.text.toString() == "↑ 未采样" && down.text.toString() == "↓ 未采样")
                }
                check(button.height >= dp(48) && button.width >= dp(48) && details.height >= dp(48))
                check(details.bottom <= view.height && details.isClickable && details.isFocusable)
                check(button.isEnabled == (state.phase != Phase.Stopping))
                val actionLabel = checkNotNull(button.contentDescription)
                val detailsLabel = checkNotNull(details.contentDescription)
                check(actionLabel.contains(label.text) && actionLabel.contains(button.text))
                check(detailsLabel.contains(policy.text) && detailsLabel.contains(exit.text) && detailsLabel.contains("打开路由模式"))
                check("上传" in detailsLabel && "下载" in detailsLabel && "203.0.113." !in detailsLabel)
                for (line in listOf(button, label, policy, exit, up, down)) {
                    val layout = checkNotNull(line.layout)
                    check(layout.lineCount == 1 && layout.getEllipsisCount(0) == 0)
                    check(layout.height <= line.height - line.paddingTop - line.paddingBottom)
                }
                if (reading.up != null && reading.down != null) {
                    check((upKey.background as android.graphics.drawable.ColorDrawable).color == host.getColor(R.color.widget_upload))
                    check((downKey.background as android.graphics.drawable.ColorDrawable).color == host.getColor(R.color.widget_download))
                    check(host.getColor(R.color.widget_upload) != host.getColor(R.color.widget_download))
                    // Launchers reapply updates to an existing tree. Stopping must clear every live reading.
                    connectionWidgetViews(host, widgetReading(VpnState(Phase.Stopping, state.snapshot))).reapply(host, view)
                    check(!button.isEnabled && upKey.visibility == View.INVISIBLE && downKey.visibility == View.INVISIBLE)
                    check(up.text.toString() == "↑ 未采样" && down.text.toString() == "↓ 未采样" && "未采样" in exit.text)
                    check(up.currentTextColor == quiet && down.currentTextColor == quiet)
                }
            }
        }
    }

    private fun exerciseConnectionLifecycle(profile: Profile) {
        val before = checkNotNull(connectionActionIntent(targetContext, connectionStatus(Tunnel.state.value)))
        val first = checkNotNull(Tunnel.begin(profile))
        try {
            val starting = Tunnel.state.value
            val notice = connectionNotice(targetContext, connectionStatus(starting))
            check(connectionStatus(starting).tileState == Tile.STATE_INACTIVE)
            check(checkNotNull(notice.actions.last().actionIntent).isActivity)
            check(notice.visibility == Notification.VISIBILITY_PRIVATE && checkNotNull(notice.publicVersion).actions.isNullOrEmpty())
            check(notice.actions.last().title == "取消" && notice.extras.getCharSequence(Notification.EXTRA_TEXT).toString().contains("正在连接"))
            checkConnectionWidget(starting)
            Tunnel.stop(first)
            val stopping = Tunnel.state.value
            check(connectionStatus(stopping).summary == "正在断开")
            check(connectionStatus(stopping).tileState == Tile.STATE_UNAVAILABLE)
            check(connectionNotice(targetContext, connectionStatus(stopping)).actions.none { it.title == "断开" || it.title == "取消" })
            checkConnectionWidget(stopping)
        } finally { Tunnel.finish(first, "") }
        val cancelled = Tunnel.state.value
        check(cancelled.prompt == ConnectionPrompt.Cancelled && cancelled.note.isEmpty())
        check(connectionStatus(cancelled).summary == "已取消" && connectionStatus(cancelled).action == "连接")
        val after = checkNotNull(connectionActionIntent(targetContext, connectionStatus(cancelled)))
        check(connectionAction(targetContext, before) != connectionAction(targetContext, after))
        checkConnectionWidget(cancelled)
        val next = checkNotNull(Tunnel.begin(profile))
        try {
            kotlinx.coroutines.runBlocking {
                requestConnection(targetContext, Phase.Starting, first.id) { error("Stale action opened the app") }
            }
            check(Tunnel.session === next && !next.stopping)
            Tunnel.revoke(next)
        } finally { Tunnel.finish(next, "") }
        val revoked = connectionStatus(Tunnel.state.value)
        check(revoked.summary == "授权已撤销" && revoked.scope == null)
        checkConnectionWidget(Tunnel.state.value)
        val terminal = connectionNotice(targetContext, revoked)
        check(terminal.actions.isNullOrEmpty() && terminal.flags and Notification.FLAG_ONGOING_EVENT == 0)
        check(terminal.extras.getCharSequence(Notification.EXTRA_TEXT).toString().contains("授权已撤销"))
        val reset = checkNotNull(Tunnel.begin(profile))
        Tunnel.finish(reset, "")
        check(connectionStatus(Tunnel.state.value).summary == "未连接")
        val failed = VpnState(note = "private-sentinel")
        checkConnectionWidget(failed)
        val failure = connectionNotice(targetContext, connectionStatus(failed))
        check(failure.actions.single().title == "重试" && checkNotNull(failure.actions.single().actionIntent).isActivity)
        check("private-sentinel" !in failure.extras.getCharSequence(Notification.EXTRA_TEXT).toString())
        check(failure.flags and Notification.FLAG_ONGOING_EVENT == 0)
    }

    // Exercise the display boundary, never set or trip a real guard. The listener can
    // remain open in all four combinations, including a blocked DIRECT session.
    private fun exerciseKernelGuard() {
        val takeover = org.json.JSONObject().put("proxy_listening", true).put("tun_active", false)
        val snapshot = org.json.JSONObject("""{"schema_version":3,"origin":"live_runtime","status":"ok","mode":"direct",
            "traffic":{"up_bps":0,"down_bps":1500},"connections":[]}""").put("takeover", takeover)
        val state = VpnState(Phase.Live, snapshot)
        fun read(enabled: Any?, tripped: Any?): ConnectionStatus {
            takeover.put("kill_switch", enabled).put("kill_switch_tripped", tripped)
            return connectionStatus(state)
        }
        check(read(false, false).guard == KernelGuard.Off)
        check(read(true, false).guard == KernelGuard.Armed)
        check(read(false, true).guard == KernelGuard.Unknown)
        for (invalid in listOf(null, org.json.JSONObject.NULL, "true", "false", 0, 1, org.json.JSONObject())) {
            check(read(invalid, false).guard == KernelGuard.Unknown)
            check(read(true, invalid).guard == KernelGuard.Unknown)
            check(read(false, invalid).guard == KernelGuard.Unknown)
            val partial = widgetReading(state)
            check(partial.status.summary == "仅本地端口 · 直连" && partial.down == 1500L)
        }
        check(read(null, null).guard == KernelGuard.Unknown)
        check(read(true, true).guard == KernelGuard.Blocked)
        for (tun in listOf(false, true)) {
            takeover.put("tun_active", tun)
            val rejected = state.copy(note = MODE_REJECTED)
            val blocked = widgetReading(rejected)
            val status = blocked.status
            check(status.blocked && status.scope == if (tun) "增强模式" else "仅本地端口")
            check(status.tileState == Tile.STATE_INACTIVE && status.action == "断开")
            check(status.summary == "内核已阻断 · 含直连" && "已连接" !in status.description)
            check(blocked.up == null && blocked.down == null && blocked.exit == "未采样")
            checkConnectionWidget(rejected)
            if (tun) {
                val notice = connectionNotice(targetContext, status)
                val text = notice.extras.getCharSequence(Notification.EXTRA_TEXT).toString()
                check("内核已阻断" in text && "直连" in text && "手动重置" in text && "已连接" !in text)
                check(notice.actions.map { it.title } == listOf("路由模式", "断开"))
                check("阻断" !in checkNotNull(notice.publicVersion).extras.getCharSequence(Notification.EXTRA_TEXT).toString())
            }
        }
        check(connectionStatus(state.copy(phase = Phase.Offline)).guard == KernelGuard.Disconnected)
        for (phase in listOf(Phase.Starting, Phase.Stopping))
            check(connectionStatus(state.copy(phase = phase)).guard == KernelGuard.NoSnapshot)
        check(connectionStatus(VpnState(Phase.Live)).guard == KernelGuard.NoSnapshot)
        snapshot.put("origin", "offline_profile")
        check(connectionStatus(state).guard == KernelGuard.NoSnapshot && widgetReading(state).down == null)
        snapshot.put("origin", "live_runtime").put("schema_version", 2)
        check(read(true, false).guard == KernelGuard.Armed)
        takeover.put("tun_active", false).put("proxy_listening", false)
        check(read(false, false).guard == KernelGuard.NoSnapshot)
        android.util.Log.i("ClashNextVPN", "kernel guard projection: strict pairs, unknown, offline, blocked DIRECT, tile, widget and notification verified")
    }

    // The UI only offers valid modes, so the rejection is driven against the real cores here.
    private fun exerciseModeRejection() {
        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val file = java.io.File(dir, "runtime-settings.json")
        val source = Profile(0, "mode: rule\nrules:\n  - MATCH,DIRECT\n".encodeToByteArray(), org.json.JSONObject())
        val vpn = InstrumentVpnService()
        try {
            val preferences = RuntimePreferences(dir)
            preferences.update(source, preferences.snapshot()) { it.copy(routingMode = "direct") }
            val saved = file.readBytes()
            for (local in listOf(true, false)) {
                val runtime = preferences.compose(source)
                val session = checkNotNull(Tunnel.begin(source, local))
                try {
                    val handle = session.adoptHandle(
                        if (local) NativeProfile.localOpen(runtime.format, runtime.bytes, runtime.dnsEnabled, runtime.localPort, null)
                        else NativeProfile.open(vpn, runtime.bytes, runtime.vpnMtu, null), runtime)
                    fun switch(index: Int) =
                        modeNote(if (local) NativeProfile.localMode(handle, index) else NativeProfile.mode(handle, index))
                    fun publish(note: String, command: Command.Mode? = null, started: Long = android.os.SystemClock.elapsedRealtime()) {
                        val snapshot = (if (local) NativeProfile.localSnapshot(handle) else NativeProfile.snapshot(handle))
                            .contract(2, "live_runtime")
                        Tunnel.publish(session, snapshot, null, note, command, started)
                    }
                    session.verifyStartup(runtime, (if (local) NativeProfile.localSnapshot(handle)
                        else NativeProfile.snapshot(handle)).contract(2, "live_runtime"))
                    check(switch(routingModes.indexOf("rule")) == "")
                    publish("")
                    check(Tunnel.state.value.liveMode == "rule" && Tunnel.state.value.note == "")
                    Tunnel.stopFromShortcut(Phase.Starting, session.id)
                    check(!session.stopping)
                    // A submitted request alone cannot replace the core's last observed mode.
                    publish("", Command.Mode(routingModes.indexOf("direct")))
                    check(Tunnel.state.value.note == MODE_UNCONFIRMED && connectionStatus(Tunnel.state.value).summary == "切换未确认 · 规则")
                    checkConnectionWidget(Tunnel.state.value)
                    publish(switch(routingModes.size))
                    val rejected = Tunnel.state.value
                    check(rejected.note == "路由模式切换未生效，仍在使用原模式。" && rejected.liveMode == "rule")
                    val status = connectionStatus(rejected)
                    check(status.scope == (if (local) "仅本地端口" else "增强模式"))
                    check(status.summary == "切换失败 · 规则" && status.action == "断开")
                    check(status.tileState == Tile.STATE_ACTIVE)
                    checkConnectionWidget(rejected)
                    if (!local) {
                        val notice = connectionNotice(targetContext, status)
                        check(notice.extras.getCharSequence(Notification.EXTRA_TEXT).toString().contains("切换失败 · 规则"))
                        check(notice.actions.map { it.title } == listOf("路由模式", "断开"))
                        check(checkNotNull(notice.actions.last().actionIntent).isActivity)
                        val publicText = checkNotNull(notice.publicVersion).extras.getCharSequence(Notification.EXTRA_TEXT).toString()
                        check("规则" !in publicText && "rule" !in publicText)
                    }
                    check(modeReadback(rejected.liveMode, preferences.snapshot().value.routingMode) == "待重连 / 直连")
                    check(file.readBytes().contentEquals(saved))
                    publish(switch(routingModes.indexOf("direct")))
                    check(Tunnel.state.value.note == "" && modeReadback(Tunnel.state.value.liveMode, "direct") == "已生效")
                    val live = connectionStatus(Tunnel.state.value)
                    check(live.summary == "${status.scope} · 直连")
                    checkConnectionWidget(Tunnel.state.value)
                    if (!local) {
                        val text = connectionNotice(targetContext, live).extras.getCharSequence(Notification.EXTRA_TEXT).toString()
                        check("已连接" in text && "增强模式 · 直连" in text && "规则" !in text && "direct" !in text)
                    }
                    val started = android.os.SystemClock.elapsedRealtime()
                    publish("", started = started)
                    val deadline = started + SNAPSHOT_LIFETIME_MS
                    Tunnel.expireSnapshot(deadline - 1)
                    check(connectionStatus(Tunnel.state.value).guard == KernelGuard.Off)
                    Tunnel.expireSnapshot(deadline)
                    val expired = widgetReading(Tunnel.state.value)
                    check(expired.status.guard == KernelGuard.NoSnapshot && expired.status.scope == null)
                    check(expired.status.label == "未确认" && expired.status.tileState == Tile.STATE_INACTIVE)
                    check(expired.status.action == "断开" && expired.status.sessionId == session.id)
                    check(expired.up == null && expired.down == null && Tunnel.state.value.liveMode == null)
                    publish("", started = started - SNAPSHOT_LIFETIME_MS)
                    check(Tunnel.state.value.snapshot == null)
                    val cached = (if (local) NativeProfile.localSnapshot(handle) else NativeProfile.snapshot(handle))
                        .contract(2, "live_runtime").put("sampled_unix_ms", System.currentTimeMillis() - SNAPSHOT_LIFETIME_MS)
                    Tunnel.publish(session, cached, null, "", readStartedAt = android.os.SystemClock.elapsedRealtime())
                    check(connectionStatus(Tunnel.state.value).guard == KernelGuard.NoSnapshot)
                    publish("")
                    check(connectionStatus(Tunnel.state.value) == live)
                } finally {
                    session.closeHandle()
                    Tunnel.finish(session, "")
                }
                check(connectionStatus(Tunnel.state.value).guard == KernelGuard.Disconnected)
            }
            android.util.Log.i("ClashNextVPN", "kernel guard readback: loopback and TUN, expiry, late read, recovery and disconnect verified")
            android.util.Log.i("ClashNextVPN", "mode rejection: note shown, live mode kept, saved preference unchanged")
        } finally {
            file.delete()
            dir.delete()
        }
    }

    // Local overrides on a source that cannot become Clash YAML losslessly are refused with their own note.
    private fun exerciseLossyConversion() {
        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val file = java.io.File(dir, "runtime-settings.json")
        val lossy = Profile(2, """{"outbounds":[{"type":"vless","tag":"edge","server":"127.0.0.1","server_port":443,"uuid":"a2597bca-ffff-4aab-ae86-2a0b93d50caf","tls":{"enabled":true},"transport":{"type":"http","method":"POST","headers":{"x-one":"one","x-many":["one","two"]}}}],"route":{"final":"edge"}}"""
            .encodeToByteArray(), org.json.JSONObject())
        val broken = Profile(2, """{"outbounds":[""".encodeToByteArray(), org.json.JSONObject())
        try {
            val preferences = RuntimePreferences(dir)
            check(preferences.compose(lossy).bytes === lossy.bytes)
            preferences.update(null, preferences.snapshot()) { it.copy(ipv6 = false) }
            val saved = file.readBytes()
            fun note(profile: Profile, change: (RuntimeSettings) -> RuntimeSettings) = settingsFailureNote(
                runCatching { preferences.update(profile, preferences.snapshot(), change) }.exceptionOrNull() as Exception)
            for (change in listOf<(RuntimeSettings) -> RuntimeSettings>(
                { it.copy(routingMode = "direct") }, { it.edit(DnsField.Servers, "192.0.2.53") })) {
                check(note(lossy, change) == "此配置格式无法无损套用本机设置，未保存。请改用 Clash YAML 配置，或直接编辑源文件。")
                check(file.readBytes().contentEquals(saved))
                check(note(broken, change) == "无法校验或保存本机设置，原设置未更改。")
                check(file.readBytes().contentEquals(saved))
            }
            for (local in listOf(true, false)) {
                val attempt = checkNotNull(Tunnel.begin(lossy, local))
                val failure = runCatching { preferences.compose(lossy) }.exceptionOrNull() as Exception
                Tunnel.finish(attempt, attempt.failureNote(failure))
                val refused = Tunnel.state.value
                check(refused.phase == Phase.Offline && refused.note ==
                    "此配置格式无法无损套用本机设置。请恢复继承或改用 Clash YAML 配置。")
                val invalid = runCatching { preferences.compose(broken) }.exceptionOrNull() as Exception
                check(attempt.failureNote(invalid) == if (local) "本地端口启动或运行失败。"
                    else "VPN 连接已结束，请检查系统授权和配置。")
                check(file.readBytes().contentEquals(saved))
                val retry = checkNotNull(Tunnel.begin(lossy, local))
                check(Tunnel.state.value.note.isEmpty())
                Tunnel.finish(retry, "")
            }
            preferences.update(null, preferences.snapshot()) { it.copy(ipv6 = null) }
            check(preferences.compose(lossy).bytes === lossy.bytes)
            android.util.Log.i("ClashNextVPN", "lossy startup: local and VPN refusals cleared on retry, inherited source preserved")
            android.util.Log.i("ClashNextVPN", "lossy conversion: reason shown, generic note kept for syntax errors, saved settings unchanged")
        } finally {
            file.delete()
            dir.delete()
        }
    }

    private fun exerciseDns() = kotlinx.coroutines.runBlocking {
        val dir = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val preferences = RuntimePreferences(dir)
        val source = Profile(0, """
            hosts: {v4.example: '192.0.2.44', v6.example: '2001:db8::44'}
            dns:
              enable: true
              ipv6: true
              nameserver: ['127.0.0.1:5353']
              direct-nameserver: ['127.0.0.1:5353']
            rules: ['MATCH,DIRECT']
        """.trimIndent().encodeToByteArray(), org.json.JSONObject())
        suspend fun inspect(block: suspend (Session, Long) -> Unit) {
            val runtime = preferences.compose(source)
            val session = Session(source, local = true)
            val handle = session.adoptHandle(NativeProfile.localOpen(runtime.format, runtime.bytes,
                runtime.dnsEnabled, runtime.localPort, runtime.selections.data), runtime)
            try { block(session, handle) } finally { session.closeHandle() }
            check(session.queryDns("v4.example", DnsKind.A) == null)
        }
        try {
            inspect { session, handle ->
                val v4 = checkNotNull(session.queryDns("v4.example", DnsKind.A))
                check("真实地址 / 192.0.2.44" in v4 && "来源 / 本地记录" in v4 && "无上游 TTL" in v4 && "未映射" in v4)
                check("2001:db8::44" in checkNotNull(session.queryDns("v6.example", DnsKind.AAAA)))
                check("没有此类型的记录" in checkNotNull(session.queryDns("v4.example", DnsKind.AAAA)))
                check("未找到映射" in checkNotNull(session.queryDns("198.18.0.1", DnsKind.Reverse)))
                check("有效的 IP" in checkNotNull(session.queryDns("v4.example", DnsKind.Reverse)))
                check("255 字节" in checkNotNull(session.queryDns("界".repeat(86), DnsKind.A)))
                val pool = NativeProfile.localSnapshot(handle).contract(2, "live_runtime")
                    .getJSONObject("takeover").getJSONObject("fake_ip_pool")
                check(pool.getLong("ipv4_used") == 0L && pool.getLong("ipv6_used") == 0L)
                val changed = preferences.update(source, preferences.snapshot()) {
                    it.edit(DnsField.Hosts, "v4.example = 192.0.2.45\nv6.example = 2001:db8::44")
                }
                check(changed.value.dns.containsKey(DnsField.Hosts))
                check("192.0.2.44" in checkNotNull(session.queryDns("v4.example", DnsKind.A)))
                session.stopping = true
                check(session.queryDns("v4.example", DnsKind.A) == null)
            }
            inspect { session, _ ->
                check("192.0.2.45" in checkNotNull(session.queryDns("v4.example", DnsKind.A)))
                preferences.update(source, preferences.snapshot()) { it.edit(DnsField.Hosts, null) }
                check("192.0.2.45" in checkNotNull(session.queryDns("v4.example", DnsKind.A)))
            }
            check(preferences.compose(source).bytes === source.bytes)
            preferences.update(source, preferences.snapshot()) { it.copy(ipv6 = false) }
            inspect { session, _ ->
                check("192.0.2.44" in checkNotNull(session.queryDns("v4.example", DnsKind.A)))
                check("已禁用 AAAA" in checkNotNull(session.queryDns("v6.example", DnsKind.AAAA)))
            }
            preferences.update(source, preferences.snapshot()) { it.copy(enabled = false) }
            inspect { session, handle ->
                check("未启用 DNS" in checkNotNull(session.queryDns("v4.example", DnsKind.A)))
                val snapshot = NativeProfile.localSnapshot(handle).contract(2, "live_runtime")
                val saved = preferences.snapshot().value
                check(NetworkReadings(VpnState(Phase.Live, snapshot), saved, saved).currentDns == "未启用")
            }
        } finally {
            java.io.File(dir, "runtime-settings.json").delete()
            dir.delete()
        }
        val answer = org.json.JSONObject("""{"status":"ok","type":"A","source":"upstream","addresses":["192.0.2.3","192.0.2.4"],"ttl":0,"fake_ip":"198.18.0.1","elapsed_ms":37}""")
        val summary = dnsSummary(DnsKind.A, answer)
        check("192.0.2.3" in summary && "192.0.2.4" in summary && "Fake-IP / 198.18.0.1" in summary)
        check("TTL / 0 s" in summary && "37 ms" in summary && "来源 / 默认上游" in summary)
        val cached = dnsSummary(DnsKind.A, answer.put("source", "cache"))
        check("来源 / DNS 缓存" in cached && "192.0.2.4" in cached && "TTL / 0 s" in cached)
        val reverse = org.json.JSONObject("""{"status":"ok","source":"fake_ip_pool","domain":"mapped.example"}""")
        check(dnsSummary(DnsKind.Reverse, reverse) == "Fake-IP 反查 / mapped.example\n来源 / Fake-IP 地址池")
        check("超时" in dnsSummary(DnsKind.A, org.json.JSONObject().put("status", "timeout")))
        check("解析失败" in dnsSummary(DnsKind.A, org.json.JSONObject().put("status", "resolution_failed")))
    }

    private fun exerciseCron() {
        val now = java.time.OffsetDateTime.parse("2026-12-15T12:15:00+08:00")
        val source = """
            ${'$'}httpClient.get('https://fixture.invalid', (error) => {
                if (!error) throw Error();
                ${'$'}persistentStore.write('saved','k');
                for (let i = 0; i < 4; i++) ${'$'}notification.post('Local');
                ${'$'}done();
            });
        """.trimIndent()
        val job = CronSession(source, "15 12 * * *")
        val input = checkNotNull(job.prepare(now))
        check(job.prepare(now.plusSeconds(10)) == null)
        val reply = job.execute(input)
        val denied = CronSession(source, "* * * * *", "https://127.0.0.1/")
        check(denied.execute(checkNotNull(denied.prepare(now))).getString("status") == "invalid_policy")
        val restricted = CronSession(source, "* * * * *", "https://1.1.1.1/status")
        val rejected = restricted.execute(checkNotNull(restricted.prepare(now)))
        check(rejected.getString("status") == "completed")
        check(restricted.commit(rejected, true).size == 3)
        check(reply.getString("status") == "completed")
        check(job.commit(reply, false).isEmpty())
        val next = org.json.JSONObject(checkNotNull(job.prepare(now.plusMinutes(1))).decodeToString())
        check(next.getJSONObject("input").getJSONObject("store").getString("k") == "saved")
        check(next.getLong("last_attempt") == now.toEpochSecond() / 60)
        val enabled = CronSession(source, "* * * * *")
        checkNotNull(enabled.prepare(now))
        check(enabled.commit(reply, true).size == 3)
        check(enabled.commit(reply, true).isEmpty())
        val stopped = CronSession(source, "* * * * *")
        checkNotNull(stopped.prepare(now))
        stopped.stop()
        check(stopped.commit(reply, true).isEmpty())
        check(runCatching { stopped.execute(input) }.isFailure)
        for ((body, expected) in listOf("for (;;) {}" to "timeout", "throw Error('private-guest-error')" to "execution",
            "${'$'}done(['界'.repeat(50000), '界'.repeat(50000)])" to "size")) {
            val code = "${'$'}persistentStore.write('sensitive','key'); ${'$'}notification.post('private'); " + body
            val failed = CronSession(code, "* * * * *")
            val failure = failed.execute(checkNotNull(failed.prepare(now)))
            check(failure.getString("status") == "script_error" && failure.getString("reason") == expected)
            check(!failure.has("effects") && !failure.toString().contains("private"))
            check(failed.commit(failure, true).isEmpty() && failed.prepare(now.plusSeconds(1)) == null)
            check(when (expected) {
                "timeout" -> "超时" in failed.status
                "size" -> "大小限制" in failed.status
                else -> failed.status == "脚本执行失败"
            })
            val subsequent = org.json.JSONObject(checkNotNull(failed.prepare(now.plusMinutes(1))).decodeToString())
            check(subsequent.getLong("last_attempt") == now.toEpochSecond() / 60)
            check(subsequent.getJSONObject("input").getJSONObject("store").length() == 0)
        }
        android.util.Log.i("ClashNextVPN", "cron failures: timeout, execution and byte limit classified without effects")
        val grants = CronGrants()
        grants.allowNetwork(true)
        grants.editEndpoint("https://1.1.1.1/status")
        grants.allowNotices(true, true)
        check(grants.notices && grants.endpoint.isNotEmpty())
        grants.clear()
        grants.editEndpoint("https://1.1.1.1/stale")
        check(!grants.notices && !grants.network && grants.endpoint.isEmpty())
        grants.allowNetwork(true)
        grants.allowNotices(true, false)
        check(grants.endpoint.isEmpty() && !grants.notices)
        grants.allowNotices(true, true)
        check(grants.notices)
        android.util.Log.i("ClashNextVPN", "cron grants: endpoint cleared, stopped work denied and explicit notification regrant verified")
    }

    private fun exerciseUnderlay() {
        check(underlayKind { it == TRANSPORT_WIFI } == "wifi")
        check(underlayKind { it == TRANSPORT_ETHERNET } == "wired")
        check(underlayKind { it == TRANSPORT_CELLULAR } == "cellular")
        check(underlayKind { it == TRANSPORT_WIFI || it == TRANSPORT_VPN } == null)
        check(underlayKind { it == TRANSPORT_WIFI || it == TRANSPORT_CELLULAR } == null)
        check(underlayKind { false } == null)

        val wifi = """{"kind":"wifi","router":"192.0.2.1"}"""
        val mobile = """{"kind":"cellular"}"""
        var current: String? = wifi
        var attempts = 0
        var removals = 0
        lateinit var changed: () -> Unit
        val sent = mutableListOf<String?>()
        fun session() = UnderlayMonitor(register = { callback ->
            if (++attempts == 1) throw SecurityException()
            changed = callback
            { removals += 1 }
        }, sample = { current }, publish = { sent.add(it); 0 })
        val first = session()
        first.refresh(0); first.refresh(1)
        check(attempts == 1 && sent == listOf(null))
        first.refresh(5_000); first.refresh(5_001)
        check(attempts == 2 && sent.last() == wifi)
        val lateWifiEvent = changed
        current = mobile
        changed(); first.refresh(5_002)
        lateWifiEvent(); first.refresh(5_003)
        check(sent == listOf(null, wifi, mobile))
        current = null
        changed(); first.refresh(5_004)
        check(sent.last() == null)
        first.stop(); first.stop()
        current = mobile
        val second = session()
        second.refresh(6_000)
        lateWifiEvent(); first.refresh(60_000); first.stop()
        check(attempts == 3 && removals == 1 && sent.last() == mobile)
        second.stop(); second.stop()
        check(removals == 2 && sent.last() == null)
        try {
            check(NativeProfile.setNetworkContext(wifi) == 0)
            check(NativeProfile.setNetworkContext("""{"kind":"vpn"}""") == 1)
        } finally {
            check(NativeProfile.setNetworkContext(null) == 0)
        }
    }

    private fun exerciseEditor(uri: android.net.Uri) {
        lateinit var model: ProfileInspector
        fun awaitIdle() {
            repeat(200) {
                var idle = false
                runOnMainSync { idle = !model.busy }
                if (idle) return
                Thread.sleep(50)
            }
            error("Offline profile operation timed out")
        }
        fun act(block: () -> Unit) {
            runOnMainSync { block() }
            awaitIdle()
        }
        fun resolve(apply: Boolean) = act { model.resolve(checkNotNull(model.comparison), apply) }
        val directory = java.io.File(targetContext.cacheDir, "review-" + java.util.UUID.randomUUID())
        runOnMainSync {
            model = ProfileInspector(targetContext.applicationContext as android.app.Application, directory)
            model.inspect(uri)
        }
        awaitIdle()
        val importedSource = checkNotNull(model.profile?.sourceId)
        val manual = "# 手工修改\r\nmode: 'rule' # keep\r\n" + payload.decodeToString()
        val changed = manual.replaceFirst("'rule'", "'global'")
        runOnMainSync {
            val approved = checkNotNull(model.connectableProfile)
            check(approved.bytes.contentEquals(payload))
            check(model.requestConsent() && !model.requestConsent())
            check(model.consumeConsent(false) == null && model.consumeConsent(true) == null)
            check(model.requestConsent() && model.consumeConsent(true) === approved)
            check(model.consumeConsent(true) == null)
            check(model.requestConsent())
            model.beginEdit()
            check(model.consumeConsent(true) == null && !model.requestConsent())
            check(model.draft == payload.decodeToString() && model.connectableProfile == null)
            model.previewEdit()
        }
        awaitIdle()
        runOnMainSync {
            check(model.feedback == "配置未修改。" && model.comparison == null)
            check(model.draft == payload.decodeToString() && model.connectableProfile == null)
            model.updateDraft("proxies: [")
            model.previewEdit()
        }
        awaitIdle()
        runOnMainSync {
            check(model.draft == "proxies: [" && model.comparison == null)
            check(model.feedback == "配置校验失败，原配置未更改。")
            model.patchDraft("mode", "global")
        }
        awaitIdle()
        runOnMainSync {
            check(model.draft == "proxies: [" && model.comparison == null)
            check(model.connectableProfile == null && !model.feedback.contains("proxies"))
            val invalid = checkNotNull(model.draft)
            model.updateDraft(invalid)
            model.updateDraft("x".repeat(EDIT_LIMIT + 1))
            check(model.canUndoDraft && model.draft === invalid)
            model.undoDraft(invalid)
            check(!model.canUndoDraft && model.draft == payload.decodeToString())
            model.updateDraft(manual)
            model.updateDraft(changed)
            model.undoDraft(invalid)
            check(model.draft == changed && model.canUndoDraft)
            model.undoDraft(checkNotNull(model.draft))
            check(model.draft == manual && !model.canUndoDraft && model.comparison == null)
        }
        val paged = "# 手工修改\r\nsecret: private\r\ndns:\r\n  ipv6: false\r\nrules:\r\n" +
            "  - DOMAIN,private.example,DIRECT\r\n".repeat(33)
        lateinit var first: FieldPage
        runOnMainSync {
            model.updateDraft(paged)
            model.loadFields()
        }
        awaitIdle()
        runOnMainSync {
            first = checkNotNull(model.fieldPage)
            check(first.total == 34 && first.next == 32 && first.nested.first().label == "DNS · IPv6 开关")
            check(first.nested.none { it.label.contains("private") || it.path.contains("private") })
            model.loadFields(32, first)
        }
        awaitIdle()
        runOnMainSync {
            val last = checkNotNull(model.fieldPage)
            check(last.next == null && last.nested.map { it.label } == listOf("规则 32", "规则 33"))
            model.patchDraft("dns.ipv6", "true", first)
            check(!model.busy && model.draft == paged)
            model.loadFields(0, last)
        }
        awaitIdle()
        runOnMainSync {
            val fresh = checkNotNull(model.fieldPage)
            check(fresh !== first)
            model.patchDraft("dns.ipv6", "true", fresh)
        }
        awaitIdle()
        runOnMainSync {
            check(model.draft == paged.replaceFirst("false", "true") && model.fieldPage == null)
            check(model.canUndoDraft)
            model.undoDraft(checkNotNull(model.draft))
            check(!model.canUndoDraft && model.draft == paged && model.fieldPage == null)
            check(model.comparison == null && model.connectableProfile == null)
            model.loadFields()
        }
        awaitIdle()
        runOnMainSync {
            val stale = checkNotNull(model.fieldPage)
            model.updateDraft(manual)
            model.loadFields(32, stale)
            model.patchDraft("rule.0", "MATCH,DIRECT", stale)
            check(model.fieldPage == null && model.draft == manual && !model.busy)
            model.updateDraft(paged)
            model.loadRules()
        }
        awaitIdle()
        lateinit var staleRules: RulePage
        runOnMainSync {
            staleRules = checkNotNull(model.rulePage)
            check(staleRules.next == 32 && staleRules.total == 33)
            model.loadRules(32, staleRules)
        }
        awaitIdle()
        runOnMainSync {
            val last = checkNotNull(model.rulePage)
            check(last.next == null && last.rows.single() == "DOMAIN,private.example,DIRECT")
            model.editRule(last, RuleAction.Delete, 32)
        }
        awaitIdle()
        runOnMainSync {
            check(model.rulePage?.total == 32 && model.rulePage?.offset == 0)
            model.undoDraft(checkNotNull(model.draft))
            check(model.draft == paged && model.rulePage == null)
            model.updateDraft(manual)
            model.editRule(staleRules, RuleAction.Delete, 0)
            check(model.draft == manual && !model.feedback.contains("private") && model.comparison == null)
        }
        for (apply in listOf(false, true)) {
            runOnMainSync {
                if (model.draft == null) {
                    check(model.requestConsent())
                    model.beginEdit()
                }
                model.updateDraft(manual)
                model.patchDraft("mode", "global")
            }
            awaitIdle()
            runOnMainSync {
                check(model.draft == changed && model.comparison == null && model.connectableProfile == null)
                model.previewEdit()
            }
            awaitIdle()
            runOnMainSync {
                check(model.draft == null && model.connectableProfile == null)
                check(model.comparison?.getString("new_mode") == "global")
                check(checkNotNull(model.profile).bytes.contentEquals(payload))
                check(!model.canUndoDraft && model.comparisonSource == "编辑草稿")
            }
            resolve(apply)
            runOnMainSync {
                if (apply) check(model.consumeConsent(true) == null)
                check(model.canUndoEdit == apply)
                val expected = if (apply) changed.encodeToByteArray() else payload
                check(checkNotNull(model.connectableProfile).bytes.contentEquals(expected))
            }
        }
        runOnMainSync { model.saveManaged(checkNotNull(model.profile)) }
        awaitIdle()
        runOnMainSync {
            check(model.profile?.managedRevision?.length == 64 && model.profile?.sourceId == importedSource)
            check(!model.canUndoEdit)
        }
        val saved = java.io.File(directory, "profile.yaml")
        check(saved.readBytes().contentEquals(changed.encodeToByteArray()))
        runOnMainSync { model.openManaged() }
        awaitIdle()
        saved.writeBytes(payload)
        runOnMainSync {
            check(model.comparison != null)
            model.resolve(checkNotNull(model.comparison), true)
        }
        awaitIdle()
        runOnMainSync {
            check(model.comparison == null && model.feedback.contains("重新比较"))
            check(checkNotNull(model.connectableProfile).bytes.contentEquals(changed.encodeToByteArray()))
            model.openManaged()
        }
        awaitIdle()
        resolve(true)
        val reopened = checkNotNull(model.connectableProfile)
        check(reopened.bytes.contentEquals(payload) && reopened.sourceId == importedSource)
        val external = "# 外部替换\n" + payload.decodeToString()
        val annotated = "# private-sentinel\r\n" + payload.decodeToString()
        fun compareComment() {
            act { model.beginEdit() }
            act { model.updateDraft(annotated); model.previewEdit() }
            val range = sourceRangeReading(checkNotNull(model.comparison))
            check("原范围 / 0 行（插入）" in range && "private-sentinel" !in range && model.profile === reopened)
        }
        compareComment()
        saved.writeText(external)
        resolve(true)
        check(model.profile === reopened && !model.canUndoEdit && "未应用" in model.feedback && saved.readText() == external)
        saved.writeBytes(payload)
        compareComment()
        resolve(true)
        val edited = checkNotNull(model.connectableProfile)
        check(edited.bytes.decodeToString() == annotated && model.canUndoEdit && saved.readBytes().contentEquals(payload))
        fun reviewUndo() {
            act { model.previewUndoEdit(edited) }
            check(model.reviewingEditUndo && model.comparisonSource == "编辑前原文" && model.connectableProfile == null)
            check("新范围 / 0 行（删除）" in sourceRangeReading(checkNotNull(model.comparison)))
        }
        reviewUndo()
        val cancelled = checkNotNull(model.comparison)
        resolve(false)
        check(model.profile === edited && model.canUndoEdit && saved.readBytes().contentEquals(payload))
        reviewUndo()
        val pending = checkNotNull(model.comparison)
        act { model.resolve(cancelled, true) }
        check(model.comparison === pending && model.profile === edited)
        val live = checkNotNull(Tunnel.begin(edited, local = true))
        try {
            act { model.resolve(pending, true) }
            check(Tunnel.session === live && !live.stopping && model.profile === edited && model.comparison === pending)
        } finally { Tunnel.finish(live, "") }
        resolve(true)
        check(model.profile === edited && model.canUndoEdit && "未应用" in model.feedback)
        reviewUndo()
        saved.writeText(external)
        resolve(true)
        check(model.profile === edited && "未应用" in model.feedback && saved.readText() == external)
        act { model.previewUndoEdit(edited) }
        check(model.comparison == null && model.profile === edited && "未撤销" in model.feedback)
        saved.writeBytes(payload)
        reviewUndo()
        resolve(true)
        check(model.connectableProfile === reopened && !model.canUndoEdit && saved.readBytes().contentEquals(payload))
        check("下次连接" in model.feedback && Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline)
        // Another writer replaces the managed copy. The editor reviews the file on disk before editing.
        saved.writeText(external)
        runOnMainSync { model.beginEdit() }
        awaitIdle()
        runOnMainSync {
            check(model.draft == null && model.comparison != null && model.feedback.contains("外部替换"))
            check(checkNotNull(model.profile).bytes.contentEquals(payload))
            model.resolve(checkNotNull(model.comparison), true)
        }
        awaitIdle()
        runOnMainSync { model.beginEdit() }
        awaitIdle()
        val newer = "# 再次替换\n" + payload.decodeToString()
        runOnMainSync {
            check(model.draft == external)
            model.updateDraft("$external# 草稿\n")
        }
        saved.writeText(newer)
        runOnMainSync { model.previewEdit() }
        awaitIdle()
        runOnMainSync {
            check(model.feedback == "托管副本已被外部替换，草稿未保存。请放弃编辑并重新打开托管副本。")
            check(model.comparison == null && model.draft == "$external# 草稿\n")
            model.updateDraft(null)
            check(!model.canUndoDraft && !model.canUndoEdit)
            model.saveManaged(checkNotNull(model.profile))
        }
        awaitIdle()
        runOnMainSync {
            check(model.feedback.contains("未覆盖") && checkNotNull(model.profile).bytes.contentEquals(external.encodeToByteArray()))
        }
        check(saved.readText() == newer)
        check(checkNotNull(targetContext.contentResolver.openInputStream(uri)).use { it.readBytes() }.contentEquals(payload))
        android.util.Log.i("ClashNextVPN", "profile edit undo: text, fields, rules, cancellation, stale reviews, live session and managed conflicts verified")
        // Exercise the shared home/tile/widget gate without ever requesting system permission.
        for (enabled in listOf(false, true)) {
            saved.writeText("# private.example\ntun: {strict-route: $enabled}\nrules: ['MATCH,DIRECT']\n")
            runOnMainSync { model.openManaged() }
            awaitIdle()
            resolve(true)
            kotlinx.coroutines.runBlocking(kotlinx.coroutines.Dispatchers.Main) {
                val selected = checkNotNull(model.connectableProfile)
                val result = model.preflightVpn()
                check(Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline)
                if (enabled) {
                    check(result === selected && Tunnel.state.value.note.isEmpty())
                    check(model.requestConsent() && model.consumeConsent(false) == null)
                } else {
                    val note = Tunnel.state.value.note
                    check(result == null && note.startsWith("tun.strict-route") && "private.example" !in note)
                    val rejected = connectionStatus(Tunnel.state.value)
                    check(rejected.summary == "连接失败" && rejected.action == "重试")
                    val text = connectionNotice(targetContext, rejected).extras.getCharSequence(Notification.EXTRA_TEXT).toString()
                    check("连接失败" in text && "tun.strict-route" !in text)
                    check(model.connectableProfile === selected && model.consumeConsent(true) == null)
                }
            }
        }
        android.util.Log.i("ClashNextVPN", "VPN preflight: rejected before consent and recovered on profile replacement")
    }

    private fun exerciseLocalCertificates() = kotlinx.coroutines.runBlocking {
        val root = java.io.File(targetContext.cacheDir, "ca-" + java.util.UUID.randomUUID())
        check(root.mkdir())
        try {
            var elapsed = 1_000L
            fun manager() = LocalCertificates(now = { elapsed }) { root }
            fun review(owner: LocalCertificates): CertificateReview {
                owner.startReview()
                return checkNotNull(owner.review)
            }
            suspend fun closeBeforeWrite(expected: CertificateStatus) {
                val entered = kotlinx.coroutines.CompletableDeferred<Unit>()
                val proceed = java.util.concurrent.CountDownLatch(1)
                var hold = false
                val queued = LocalCertificates(now = { elapsed }) {
                    if (hold) {
                        entered.complete(Unit)
                        check(proceed.await(10, java.util.concurrent.TimeUnit.SECONDS))
                    }
                    root
                }
                queued.refresh()
                check(queued.status == expected)
                val approved = review(queued)
                hold = true
                val pending = launch { queued.confirm(approved) }
                try {
                    kotlinx.coroutines.withTimeout(10_000L) { entered.await() }
                    queued.close()
                } finally { proceed.countDown() }
                pending.join()
                check(queued.status == null && queued.review == null && !queued.busy)
                val independent = manager()
                independent.refresh()
                check(independent.status == expected)
            }
            val owner = manager()
            val other = manager()
            owner.refresh()
            check(owner.status == CertificateStatus.Empty)
            closeBeforeWrite(CertificateStatus.Empty)
            val expired = review(owner)
            elapsed += 60_000L
            owner.confirm(expired)
            check(owner.status == CertificateStatus.Expired && owner.review == null)
            owner.refresh()
            check(owner.status == CertificateStatus.Empty)
            val cancelled = review(owner)
            owner.cancel()
            val create = review(owner)
            owner.confirm(cancelled)
            other.refresh()
            check(other.status == CertificateStatus.Empty && owner.review === create)
            elapsed += 59_999L
            owner.confirm(create)
            val first = owner.status as CertificateStatus.Ready
            check(first.protectedKey && first.validIdentity && first.digest.matches(Regex("[0-9a-f]{64}")))
            other.refresh()
            check(other.status == first)
            closeBeforeWrite(first)
            val expiredRevoke = review(owner)
            elapsed += 60_000L
            owner.confirm(expiredRevoke)
            check(owner.status == CertificateStatus.Expired && owner.review == null)
            owner.refresh()
            check(owner.status == first)
            val stale = review(other)
            val cancelledRevoke = review(owner)
            owner.cancel()
            owner.confirm(cancelledRevoke)
            owner.refresh()
            check(owner.status == first)
            val revoke = review(owner)
            check(revoke.before.fingerprint == first.digest)
            owner.confirm(revoke)
            check(owner.status == CertificateStatus.Revoked(first.digest))
            closeBeforeWrite(CertificateStatus.Revoked(first.digest))
            owner.confirm(review(owner))
            val replacement = owner.status as CertificateStatus.Ready
            check(replacement.digest != first.digest)
            other.confirm(stale)
            check(other.status == CertificateStatus.Conflict && other.review == null)
            other.refresh()
            check(other.status == replacement)
            check(revoke.readback(CertificateStatus.Revoked(first.digest), replacement) == CertificateStatus.Conflict)
            val closing = launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) { other.refresh() }
            other.close()
            closing.join()
            check(other.status == null)
            owner.confirm(review(owner))
            check(owner.status == CertificateStatus.Revoked(replacement.digest))

            fun parse(text: String) = CertificateStatus.parse(text.encodeToByteArray())
            val unsafe = parse("""{"status":"ready","fingerprint_sha256":"${first.digest}","key_protected":false,"identity_valid":true,"path":"/private/sentinel"}""")
            check(unsafe.action != null && "请勿信任" in unsafe.summary && "sentinel" !in unsafe.summary)
            check("请勿信任" in CertificateStatus.Ready(first.digest, true, false).summary)
            val states = listOf(false, true).flatMap { protected ->
                listOf(false, true).map { valid -> CertificateStatus.Ready(replacement.digest, protected, valid) }
            }
            val rotate = CertificateReview(CertificateStatus.Revoked(first.digest))
            for (review in listOf(create, rotate)) for (written in states) for (current in states) {
                val shown = review.readback(written, current) as CertificateStatus.Ready
                val confirmed = written == replacement && current == replacement
                check(shown.protectedKey == current.protectedKey && shown.validIdentity == current.validIdentity)
                check(shown.creationUnconfirmed == !confirmed && ("创建未确认" in shown.summary) == !confirmed)
                check(("请勿信任" in shown.summary) == !confirmed && shown.action == "撤销本机证书")
                check(CertificateReview(shown).readback(CertificateStatus.Revoked(replacement.digest),
                    CertificateStatus.Revoked(replacement.digest)) == CertificateStatus.Revoked(replacement.digest))
            }
            check(rotate.readback(first, first) == CertificateStatus.Failed)
            check(create.readback(first, replacement) == CertificateStatus.Conflict)
            check(parse("""{"status":"revoked","revoked_sha256":null}""").action == null)
            check(parse("""{"status":"revoked","revoked_sha256":"/private/sentinel"}""") == CertificateStatus.Failed)
            check(parse("""{"status":"ready","fingerprint_sha256":"/private/sentinel","key_protected":true,"identity_valid":true}""") == CertificateStatus.Failed)
            val error = parse("""{"status":"io","error":"/private/sentinel","key":"secret-sentinel"}""")
            check(error.action == null && error.fingerprint == null && "sentinel" !in error.summary)
        } finally {
            check(root.deleteRecursively())
        }
        android.util.Log.i("ClashNextVPN", "local certificate: isolated create, cancel, revoke, rotation, 32 protection pairs, stale review, 59999/60000 ms expiry and redaction verified; closed before native create, revoke and rotation preserved identity")
    }

    private fun exerciseManagedStorage() {
        val dir = java.io.File(targetContext.cacheDir, "managed-" + java.util.UUID.randomUUID())
        check(dir.mkdir())
        val location = dir.absolutePath.encodeToByteArray()
        fun save(bytes: ByteArray, expected: String?) = org.json.JSONObject(checkNotNull(
            NativeProfile.save(location, bytes, expected?.encodeToByteArray())
        ).decodeToString())
        val initial = "# 测试\r\nmode: rule\r\n".encodeToByteArray()
        val first = save(initial, null)
        check(first.getString("status") == "saved")
        val rev = first.getString("revision")
        check(rev == NativeProfile.inspect(0, initial).contract(1, "offline_profile").getString("profile_id"))
        val current = java.io.File(dir, "profile.yaml")
        check(save(initial, null).getString("status") == "conflict")
        check(save("rules: [".encodeToByteArray(), rev).getString("status") == "invalid")
        check(current.readBytes().contentEquals(initial))
        val changed = "mode: global".encodeToByteArray()
        check(save(changed, rev).getString("status") == "saved")
        check(save(initial, rev).getString("status") == "conflict")
        check(current.readBytes().contentEquals(changed))
        check(NativeProfile.save(location, initial, byteArrayOf()) == null)
        check(!java.io.File(dir, "last-applied.yaml").exists())
    }

    private fun exerciseRemoteModules(root: java.io.File, library: ModuleLibrary, before: ModuleList) {
        val profile = library.profile
        val dir = java.io.File(root.canonicalFile, "modules-${profile.sourceId}")
        val file = java.io.File(dir, "modules.json")
        val original = file.readBytes()
        val address = "http://modules.invalid/private-path"
        for (index in listOf(null, 0)) {
            val op = moduleImport(index, address, "policy=private-value", remote = true)
            check(op.getString("op") == if (index == null) "remote_add" else "remote_update")
            check(op.has("index") == (index != null) && !op.has("source"))
            check(op.getJSONArray("arguments").getJSONArray(0).getString(1) == "private-value")
            val request = op.toString().encodeToByteArray()
            for (revision in listOf(null, before.revision)) {
                val reply = checkNotNull(NativeProfile.moduleRemote(dir.path.encodeToByteArray(), profile.bytes,
                    request, revision?.encodeToByteArray())).decodeToString()
                check(org.json.JSONObject(reply).getString("status") == "invalid")
                check("private" !in reply && "modules.invalid" !in reply && "secret" !in reply)
            }
            check(runCatching { library.preview(before, op, "review", remote = true) }.isFailure)
            check(file.readBytes().contentEquals(original) && library.list().revision == before.revision)
        }
        check(runCatching { moduleImport(null, "https://modules.invalid/" + "界".repeat(2800), "", true) }.isFailure)
        val row = org.json.JSONObject().put("index", 0).put("enabled", true).put("digest", before.entries.single().digest)
            .put("remote_host", "modules.example.com").put("deferred", org.json.JSONObject()).put("mitm_hostnames", 0)
            .put("rules", 1).put("hosts", 2).put("arguments", 1).put("duplicate_rule_selectors", 1).put("host_overrides", 2)
            .put("url", address).put("source", "private-body")
        val summary = ModuleRow(row, 0).summary
        check("modules.example.com" in summary && "SHA-256 / ${before.entries.single().digest}" in summary)
        check("重复规则 1" in summary && "主机覆盖 2" in summary && "private" !in summary)
        row.put("remote_host", address)
        check(runCatching { ModuleRow(row, 0) }.isFailure)
        android.util.Log.i("ClashNextVPN", "module remote: HTTP refused, library preserved and host, digest and conflicts reviewed")
    }

    private fun exerciseModules() {
        val root = java.io.File(targetContext.cacheDir, java.util.UUID.randomUUID().toString())
        check(root.mkdir())
        val yaml = "secret: fixture-private\nrules:\n  - MATCH,DIRECT\n"
        fun profile(id: String) = Profile(0, yaml.encodeToByteArray(), org.json.JSONObject(), sourceId = sourceDigest("document", id))
        val source = profile("one")
        val library = ModuleLibrary(root, source)
        fun action(op: String) = org.json.JSONObject().put("op", op)
        fun preview(op: org.json.JSONObject) = library.preview(library.list(), op, "review")
        fun save(op: org.json.JSONObject): ModuleList {
            check(library.confirm(preview(op)) == null)
            return library.list()
        }
        try {
            val module = "#!arguments=policy:DIRECT\n[Rule]\nDOMAIN,private.test,{{{policy}}}\n" +
                "[Script]\nx = type=http-response,script-path=x.js\n[MITM]\nhostname = %APPEND% private.test"
            val add = moduleImport(null, module, "policy=REJECT")
            val pending = preview(add)
            check(library.list().entries.isEmpty() && !pending.result.entries.single().enabled)
            check(runCatching { preview(moduleImport(null, module, "policy=DIRECT\npolicy=REJECT")) }.isFailure)
            check(runCatching { preview(moduleImport(null, module, "other=private")) }.isFailure)
            check(library.confirm(pending) == null)
            val reopened = ModuleLibrary(root, source).list()
            val first = reopened.entries.single()
            check(!first.enabled && "private" !in first.summary && "未生效段 1" in first.summary && "MITM 域名 1" in first.summary)
            check(ModuleLibrary(root, profile("other")).list().entries.isEmpty())
            val stale = preview(action("remove").put("index", 0))
            val enable = action("enable").put("index", 0).put("enabled", true)
            val enabled = save(enable)
            check(enabled.entries.single().enabled)
            exerciseRemoteModules(root, library, enabled)
            check(runCatching { library.confirm(stale) }.exceptionOrNull() is SettingsConflict)
            check(runCatching { library.preview(reopened, enable, "stale") }.exceptionOrNull() is SettingsConflict)
            val render = preview(action("render"))
            val result = checkNotNull(library.confirm(render)).decodeToString()
            check("DOMAIN,private.test,REJECT" in result && "x.js" !in result && "fixture-private" in result)
            check(source.bytes.decodeToString() == yaml && Tunnel.session == null)
            val replacement = save(moduleImport(0, "[Rule]\nDOMAIN,new.test,DIRECT", "")).entries.single()
            check(replacement.enabled && first.digest != replacement.digest)
            check(runCatching { library.confirm(render) }.exceptionOrNull() is SettingsConflict)
            check(save(action("rollback")).entries.single().digest == first.digest)
            save(moduleImport(null, "[Rule]\nDOMAIN,private.test,DIRECT", ""))
            val both = save(action("enable").put("index", 1).put("enabled", true))
            check("重复规则 1" in both.entries.last().summary)
            val reordered = save(action("move").put("index", 0).put("to", 1))
            check(reordered.entries.last().digest == first.digest)
            check(!save(action("enable").put("index", 1).put("enabled", false)).entries.last().enabled)
            check(save(action("remove").put("index", 0)).entries.single().digest == first.digest)
            val altered = preview(action("remove").put("index", 0))
            val other = ModuleReview(library, action("rollback").toString().encodeToByteArray(), "other", false, altered.result)
            check(runCatching { library.confirm(other) }.exceptionOrNull() is SettingsConflict)
            check(library.list().entries.single().digest == first.digest)
            android.util.Log.i("ClashNextVPN", "module library: private import, conflicts, order, rollback and reviewed render verified")
            val local = "[Map Local]\n^https://a.test/local data=\"private\" status-code=201"
            val disabled = save(moduleImport(0, local, ""))
            val url = "https://a.test/local?token=hidden"
            check("已启用模块 0" in library.rewrite(disabled, null))
            check("原址转发" in library.rewrite(disabled, url))
            val active = save(enable)
            check(runCatching { library.rewrite(disabled, url) }.exceptionOrNull() is SettingsConflict)
            val inspection = library.rewrite(active, null)
            check("已启用模块 1" in inspection && "本地映射 1 / 网址 0" in inspection && "头部 0 / 正文 0" in inspection)
            val match = library.rewrite(active, url)
            check("本地映射 / 索引 0" in match && "状态码 201" in match)
            check(listOf("hidden", "private", "a.test", "local", "token").none { it in match || it in inspection })
            val miss = library.rewrite(active, "https://a.test/miss")
            check("原址转发" in miss && "请求头 0 / 响应头 0 / 响应正文 0" in miss)
            for (invalid in listOf("https://user@a.test/", "file:///private", "$url\n$url", url + "中".repeat(2800))) {
                check(runCatching { library.rewrite(active, invalid) }.isFailure)
            }
            check(library.list().revision == active.revision && Tunnel.session == null)
            android.util.Log.i("ClashNextVPN", "module rewrite: offline counts, redaction, invalid input and stale revision verified")
            if (filename == "inspector-smoke.yaml") {
                val rendered = Profile(0, result.encodeToByteArray(), org.json.JSONObject(), sourceId = source.sourceId,
                    moduleBase = source.bytes)
                val saved = save(moduleImport(0, "[Map Local]\n/session$ data=first status-code=201", ""))
                val reviewed = ModuleLibrary(root, rendered)
                check(reviewed.list().revision == saved.revision)
                val runtime = RuntimePreferences(root).compose(rendered)
                check(!runtime.bytes.contentEquals(source.bytes))
                fun <T> connected(block: (Session, Int) -> T): T {
                    val session = Session(rendered, local = true)
                    val handle = session.adoptHandle(NativeProfile.localOpen(runtime.format, runtime.bytes,
                        runtime.dnsEnabled, 0, runtime.selections.data), runtime)
                    try {
                        val snapshot = NativeProfile.localSnapshot(handle).contract(2, "live_runtime")
                        session.verifyStartup(runtime, snapshot)
                        val address = snapshot.getJSONObject("takeover").getString("listen_addr")
                        return block(session, address.substringAfterLast(':').toInt())
                    } finally { session.closeHandle() }
                }
                fun expect(port: Int, body: String) {
                    java.net.Socket("127.0.0.1", port).use { socket ->
                        socket.soTimeout = 3000
                        val request = "GET http://127.0.0.1:1/session HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n"
                        socket.getOutputStream().write(request.encodeToByteArray())
                        val reply = socket.getInputStream().bufferedReader().readText()
                        check(reply.startsWith("HTTP/1.1 201 ") && reply.endsWith("\r\n\r\n$body"))
                    }
                }
                // The listener records a hit after finishing the response, potentially just after EOF.
                fun awaitHit(session: Session, expected: Long): RewriteState {
                    val deadline = android.os.SystemClock.elapsedRealtime() + 1000
                    var state = session.rewriteStatus()
                    while (state.mappedHits < expected && android.os.SystemClock.elapsedRealtime() < deadline) {
                        android.os.SystemClock.sleep(10)
                        state = session.rewriteStatus()
                    }
                    check(state.mappedHits == expected)
                    return state
                }
                val previous = connected { session, port ->
                    val idle = session.rewriteStatus()
                    check(!idle.enabled && !idle.rules.available)
                    check(runCatching { ModuleLibrary(root, profile("other")).reviewRewrite(idle) }.isFailure)
                    val review = reviewed.reviewRewrite(idle)
                    check(review.rules == RewriteRules(1, 0, 0, 0) && !session.rewriteStatus().enabled)
                    val loaded = session.activateRewrite(review)
                    check(loaded.enabled && loaded.generation != idle.generation && loaded.mappedHits == 0L)
                    check(runCatching { session.activateRewrite(review) }.exceptionOrNull() is SettingsConflict)
                    expect(port, "first")
                    val hit = awaitHit(session, 1)
                    check("本地映射 1 / 网址 0" in hit.hits && "请求头 0 / 响应头 0 / 响应正文 0" in hit.hits)
                    val staleReview = reviewed.reviewRewrite(hit)
                    save(moduleImport(0, "[Map Local]\n/session$ data=second status-code=201", ""))
                    check(runCatching { session.activateRewrite(staleReview) }.exceptionOrNull() is SettingsConflict)
                    expect(port, "first")
                    val retained = awaitHit(session, 2)
                    check(retained.generation == hit.generation)
                    val reloaded = session.activateRewrite(reviewed.reviewRewrite(retained))
                    check(reloaded.generation != retained.generation && reloaded.mappedHits == 0L)
                    check(runCatching { session.revokeRewrite(retained) }.exceptionOrNull() is SettingsConflict)
                    expect(port, "second")
                    val revoked = session.revokeRewrite(awaitHit(session, 1))
                    check(!revoked.enabled && !revoked.rules.available && revoked.mappedHits == 0L)
                    check(!session.rewriteStatus().enabled)
                    val restart = reviewed.reviewRewrite(revoked)
                    check(session.activateRewrite(restart).enabled)
                    restart
                }
                check(runCatching { previous.before.session.rewriteStatus() }.isFailure)
                connected { session, _ ->
                    check(runCatching { session.activateRewrite(previous) }.isFailure)
                    val idle = session.rewriteStatus()
                    check(!idle.enabled && !idle.rules.available && idle.mappedHits == 0L)
                    val fresh = reviewed.reviewRewrite(idle)
                    session.stopping = true
                    check(runCatching { session.activateRewrite(fresh) }.isFailure)
                }
                android.util.Log.i("ClashNextVPN", "session rewrite: loopback hits, stale review, reload, revoke and restart verified")
            }
        } finally { root.deleteRecursively() }
    }

    private fun exerciseSourceRanges() {
        fun compare(old: String, next: String) = NativeProfile.diff(0, old.encodeToByteArray(), 0, next.encodeToByteArray())
            .contract(2, "offline_profile")
        val text = "mode: rule\nsecret: private-sentinel\n"
        val comment = "# hidden-comment\n$text"
        val changed = compare(comment, comment.replace("hidden", "other"))
        check(!changed.getBoolean("mode_changed") && changed.getJSONObject("rules").getBoolean("equal"))
        val reading = sourceRangeReading(changed)
        check("原文有变更 / 3 → 3 行" in reading && "首处差异 / 第 1 行" in reading)
        check("hidden-comment" !in reading && "private-sentinel" !in reading && "secret" !in reading)
        val insertion = sourceRangeReading(compare(text, comment))
        check("原范围 / 0 行（插入）" in insertion && "新范围 / 第 1 行" in insertion)
        val deletion = sourceRangeReading(compare(comment, text))
        check("原范围 / 第 1 行" in deletion && "新范围 / 0 行（删除）" in deletion)
        check("首处差异 / 第 1 行" in sourceRangeReading(compare(text, text.replaceFirst("\n", "\r\n"))))
        check("首处差异 / 第 2 行" in sourceRangeReading(compare(text, text.dropLast(1))))
        val enclosing = sourceRangeReading(compare(comment, "# other\n${text.dropLast(1)}"))
        check("原范围 / 第 1 至 3 行" in enclosing && "新范围 / 第 1 至 3 行" in enclosing)
        val equal = compare(text, text)
        check(sourceRangeReading(equal) == "原文一致 / 共 2 行")
        fun unavailable(report: org.json.JSONObject) {
            val result = sourceRangeReading(report)
            check("不可用" in result && "原文一致" !in result && "private-sentinel" !in result)
        }
        val invalidId = org.json.JSONObject(equal.toString())
        invalidId.put("old_profile_id", "x".repeat(64)).put("new_profile_id", "x".repeat(64))
        unavailable(invalidId)
        val range = equal.getJSONObject("source_range")
        equal.remove("source_range")
        unavailable(equal)
        equal.put("source_range", range)
        range.remove("first_line")
        unavailable(equal)
        range.put("first_line", org.json.JSONObject.NULL)
        for (bad in listOf(-1, 1, 0.5, "0", "private-sentinel", org.json.JSONObject.NULL)) {
            range.put("old_span", bad)
            unavailable(equal)
        }
        val delta = changed.getJSONObject("source_range")
        for (bad in listOf(0, 4, "1", true, org.json.JSONObject.NULL)) {
            delta.put("first_line", bad)
            unavailable(changed)
        }
        delta.put("first_line", 1).put("new_span", 2)
        unavailable(changed)
        for ((format, original) in listOf(
            1 to "[Rule]\nDOMAIN,review.test,DIRECT\nFINAL,REJECT",
            2 to """{"outbounds":[{"type":"socks","tag":"edge","server":"127.0.0.1","server_port":1080}],"route":{"final":"edge"}}"""
        )) {
            val profile = Profile(format, original.encodeToByteArray(), org.json.JSONObject(), documentName = "private-sentinel")
            val (edited, diff) = editedProfile(profile, "$original\n")
            check(edited.format == format && edited.documentName == profile.documentName)
            val summary = sourceRangeReading(diff)
            check("首处差异 / 第 ${original.lines().size} 行" in summary && "private-sentinel" !in summary && "127.0.0.1" !in summary)
        }
        android.util.Log.i("ClashNextVPN", "profile source range: three formats, comments, zero spans, CRLF, EOF, enclosing ranges, legacy and malformed input verified")
    }

    private fun exerciseRules() {
        val header = "# 样例\r\nsecret: private\r\nrules: # keep\r\n"
        val first = "  - 'DOMAIN,one.test,DIRECT' # 标签"
        val last = "  - MATCH,REJECT"
        val source = "$header$first\r\n$last"
        val page = RulePage.read(source)
        check(page.rows == listOf("DOMAIN,one.test,DIRECT", "MATCH,REJECT"))
        val moved = page.edit(RuleAction.Move, 0, "1")
        check(moved == "$header$last\r\n$first")
        check(RulePage.read(moved).edit(RuleAction.Move, 1, "0") == source)
        val inserted = page.edit(RuleAction.Insert, 1, "DOMAIN,two.test,DIRECT")
        check(inserted == "$header$first\r\n  - 'DOMAIN,two.test,DIRECT'\r\n$last")
        check(RulePage.read(inserted).edit(RuleAction.Delete, 1, "") == source)
        check(page.edit(RuleAction.Replace, 1, "MATCH,DIRECT") == source.replace("MATCH,REJECT", "MATCH,DIRECT"))
        val one = RulePage.read("rules: # keep\n  - MATCH,DIRECT\n")
        val empty = one.edit(RuleAction.Delete, 0, "")
        check(empty == "rules: [] # keep\n")
        check(RulePage.read(empty).edit(RuleAction.Insert, 0, "MATCH,REJECT") == "rules: # keep\n  - 'MATCH,REJECT'\n")
        check(runCatching { page.edit(RuleAction.Insert, 0, "MATCH,missing") }.isFailure)
        check(runCatching { page.edit(RuleAction.Move, 0, "2") }.isFailure)
        check(runCatching { RulePage.read("rules: ['MATCH,DIRECT']") }.isFailure)
        val split = org.json.JSONObject("""{"start":0,"end":0,"parts":[{"start":1,"end":3}]}""")
        check(runCatching { applyRulePlan("界".encodeToByteArray(), split) }.isFailure)
        android.util.Log.i("ClashNextVPN", "rule plans: UTF-8, CRLF, empty list, insert, replace, move and delete verified")
    }

    private fun exerciseFields() {
        exerciseManagedStorage()
        val sample = checkNotNull(NativeProfile.sample()).decodeToString(throwOnInvalidSequence = true)
        val paths = generateSequence(draftFields(sample, 0)) { page ->
            page.next?.let { draftFields(sample, it) }
        }.flatMap { it.nested.asSequence() }.associate { it.path to it.label }
        check(paths["dns.enhanced-mode"] == "DNS 解析模式")
        for ((key, before, after) in listOf(
            Triple("dns.enable", "true", "false"), Triple("dns.enhanced-mode", "fake-ip", "redir-host"),
            Triple("node.1.port", "8443", "8444"),
            Triple("node.0.server", "tokyo.sample.example", "edge.sample.example"),
            Triple("group.0.member.0", "自动选择", "REJECT"),
            Triple("rule.0", "DOMAIN-SUFFIX,ads.sample.example,REJECT", "DOMAIN-SUFFIX,ads.sample.example,DIRECT"),
        )) {
            check(key in paths)
            val next = patchedDraft(sample, key, after)
            check(patchedDraft(next, key, before) == sample)
        }
        check(NativeProfile.fields(sample.encodeToByteArray(), -1) == null)
        check(runCatching { draftFields(sample, Int.MAX_VALUE) }.isFailure)
        check(runCatching { draftFields("# \uD800\nmode: rule", 0) }.isFailure)
        for ((key, value) in listOf("node.0.password" to "private", "node.0.port" to "65536",
            "rule.0" to "MATCH,DIRECT\nsecret: x", "group.0.member.0" to "界".repeat(342))) {
            check(runCatching { patchedDraft(sample, key, value) }.isFailure)
        }
        val prefix = "# 草稿 🔒\r\nmode: \"rule\"  # keep\r\nmixed-port: 7890\r\n"
        val tail = "allow-lan: false\r\nipv6: false\r\nlog-level: 'info'\r\ndns:\r\n  ipv6: false"
        var source = prefix + tail
        for ((key, old, value) in listOf(
            Triple("mode", "rule", "direct"), Triple("mixed-port", "7890", "65535"),
            Triple("allow-lan", "false", "true"), Triple("ipv6", "false", "true"),
            Triple("log-level", "info", "warning"),
        )) {
            val next = patchedDraft(source, key, value)
            check(next == source.replaceFirst(old, value))
            check(runCatching { patchedDraft(next, key, value) }.isFailure)
            source = next
        }
        val diff = NativeProfile.diff(0, (prefix + tail).encodeToByteArray(), 0, source.encodeToByteArray())
            .contract(2, "offline_profile")
        check(settingChanges(diff) == listOf("mixed-port 7890 → 65535", "allow-lan false → true",
            "ipv6 false → true", "log-level info → warning"))
        check(settingChanges(org.json.JSONObject()).isEmpty())
        val dnsDraft = patchedDraft(source, "dns.ipv6", "true")
        val dnsDiff = NativeProfile.diff(0, source.encodeToByteArray(), 0, dnsDraft.encodeToByteArray())
            .contract(2, "offline_profile")
        check(settingChanges(dnsDiff) == listOf("dns.ipv6 false → true"))
        val invalidChanges = org.json.JSONObject("""{"secret":["a","b"],"ipv6":[false,true],"log-level":["info","private"]}""")
        check(settingChanges(org.json.JSONObject().put("setting_changes", invalidChanges)).isEmpty())
        for (port in listOf("0", "01", "65536", "1\nsecret: x")) {
            check(runCatching { patchedDraft(source, "mixed-port", port) }.isFailure)
        }
        for (invalid in listOf(tail, "mode: rule\nmode: rule", "# \uD800\nmode: rule",
            "mode: rule #" + "界".repeat(EDIT_LIMIT / 2))) {
            check(runCatching { patchedDraft(invalid, "mode", "global") }.isFailure)
        }
    }

    override fun onStart() {
        val resolver = targetContext.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, filename)
            put(MediaStore.MediaColumns.MIME_TYPE, "application/yaml")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        try {
            if (measurementUi) {
                exerciseMeasurements()
                finish(Activity.RESULT_OK, Bundle().apply { putString("measurements", "verified") })
                return
            }
            if (tunUi) {
                exerciseTunCapture()
                finish(Activity.RESULT_OK, Bundle().apply { putString("tun", "headers") })
                return
            }
            if (dailyUi) {
                exerciseRequestCapture()
                finish(Activity.RESULT_OK, Bundle().apply { putString("daily", "selected") })
                return
            }
            val service = targetContext.packageManager.getServiceInfo(
                android.content.ComponentName(targetContext, InstrumentVpnService::class.java), 0)
            check(!service.exported && service.permission == android.Manifest.permission.BIND_VPN_SERVICE)
            val tile = targetContext.packageManager.getServiceInfo(
                android.content.ComponentName(targetContext, ConnectionTileService::class.java), 0)
            check(tile.exported && tile.permission == android.Manifest.permission.BIND_QUICK_SETTINGS_TILE)
            val commandHost = android.content.ComponentName(targetContext, ConnectionWidgetActivity::class.java)
            val shortcuts = checkNotNull(targetContext.getSystemService(android.content.pm.ShortcutManager::class.java))
                .manifestShortcuts.associateBy { it.id }
            for ((id, action) in listOf("connection" to OPEN_CONNECTION, "routing" to OPEN_ROUTING)) {
                val intent = checkNotNull(shortcuts.getValue(id).intent)
                check(intent.action == action && intent.component == commandHost)
                check(intent.extras?.isEmpty != false && intent.data == null)
            }
            check(!targetContext.packageManager.getActivityInfo(commandHost, 0).exported)
            val sample = org.json.JSONObject().put("direct_connections", 0).put("proxied_connections", 0)
            check(classifiedCounts(sample) == null)
            check(classifiedCounts(sample.put("rejected_connections", 0)) == null)
            sample.put("direct_connections", 3).put("proxied_connections", 1).put("total_connections", 99)
            check(classifiedCounts(sample) == listOf(3L, 1L, 0L))
            check(classifiedCounts(sample.put("rejected_connections", -1)) == null)
            check(classifiedCounts(sample.put("rejected_connections", Long.MAX_VALUE)) == null)
            val traffic = org.json.JSONObject().put("bytes_uploaded", 0)
            check(SessionBytes.read(traffic) == null)
            check(SessionBytes.read(traffic.put("bytes_downloaded", 0)) == null)
            traffic.put("bytes_uploaded", 512).put("bytes_downloaded", 1536)
            val bytes = checkNotNull(SessionBytes.read(traffic))
            check(bytes.total == 2048L && bytes.up == 512L && bytes.down == 1536L)
            check(SessionBytes.read(traffic.put("bytes_uploaded", -1)) == null)
            check(SessionBytes.read(traffic.put("bytes_uploaded", Long.MAX_VALUE)) == null)
            if (filename == "inspector-smoke.yaml") {
                exerciseDailyStats()
                exerciseCurrentNodeExit()
                exerciseTrafficHistory()
                exerciseRequestCapture()
                exerciseLocalCertificates()
                exerciseDns()
                exerciseDnsLab()
                exerciseSelections()
                exerciseSubscriptions()
                exerciseNodeLists()
                exerciseReviewedDocuments()
                exerciseProfileSync()
                exerciseSessionProbes()
                exerciseFields()
                val old = Profile(0, payload.copyOf(), org.json.JSONObject())
                val text = payload.decodeToString()
                val (next, diff) = editedProfile(old, "mode: global\n$text")
                check(next.format == old.format && next.counts.getInt("groups") == 2)
                check(diff.getString("old_mode") == "rule" && diff.getString("new_mode") == "global")
                for (invalid in listOf(text, " ", "proxies: [", "界".repeat(EDIT_LIMIT / 2))) {
                    check(runCatching { editedProfile(old, invalid) }.isFailure)
                }
                check(old.bytes.contentEquals(payload))
            } else exercisePreferenceDocuments()
            exerciseConnectionLifecycle(Profile(0, payload, org.json.JSONObject()))
            exerciseKernelGuard()
            // A live phase alone isn't evidence of system takeover or an observed exit.
            val offline = widgetReading(VpnState())
            check(offline.status.mode == "未采样" && offline.exit == "未采样")
            val liveSnapshot = org.json.JSONObject("""{"mode":"rule","connections":[{"chains":["n1"]}],"nodes":{"n1":{"exit_observation":{"exit_ip":"203.0.113.9","observed_unix_ms":1}}}}""")
            liveSnapshot.put("schema_version", 3).put("origin", "live_runtime").put("status", "ok")
            val rates = org.json.JSONObject().put("up_bps", 0).put("down_bps", 1500)
            liveSnapshot.put("traffic", rates)
            val unconfirmed = widgetReading(VpnState(Phase.Live, liveSnapshot))
            check(unconfirmed.status.label == "未确认" && unconfirmed.exit == "未采样")
            check(unconfirmed.status.tileState == Tile.STATE_INACTIVE && unconfirmed.up == null && unconfirmed.down == null)
            val liveTakeover = org.json.JSONObject().put("proxy_listening", true)
            liveSnapshot.put("takeover", liveTakeover)
            check(widgetReading(VpnState(Phase.Live, liveSnapshot)).exit == "未采样")
            liveSnapshot.getJSONArray("connections").getJSONObject(0).put("exit_observation",
                org.json.JSONObject("""{"exit_ip":"203.0.113.9","observed_unix_ms":1}"""))
            liveSnapshot.getJSONObject("nodes").getJSONObject("n1").getJSONObject("exit_observation").put("exit_ip", "203.0.113.10")
            val local = widgetReading(VpnState(Phase.Live, liveSnapshot))
            check(local.status.policy == "仅本地端口 · 规则" && local.status.mode == "rule" && local.exit == "IPv4")
            check(local.status.description == "已连接，仅本地端口 · 规则")
            check(local.up == 0L && local.down == 1500L)
            val observed = liveSnapshot.getJSONArray("connections").getJSONObject(0).getJSONObject("exit_observation")
            observed.put("country_code", "JP")
            liveSnapshot.getJSONObject("nodes").getJSONObject("n1").getJSONObject("exit_observation").put("country_code", "HK")
            check(widgetReading(VpnState(Phase.Live, liveSnapshot)).exit == "JP")
            checkConnectionWidget(VpnState(Phase.Live, liveSnapshot))
            rates.put("down_bps", -1)
            observed.put("country_code", "private-sentinel")
            val partial = widgetReading(VpnState(Phase.Live, liveSnapshot))
            check(partial.up == 0L && partial.down == null && partial.exit == "IPv4")
            liveTakeover.put("tun_active", true)
            check(widgetReading(VpnState(Phase.Live, liveSnapshot)).status.scope == "增强模式")
            check(widgetReading(VpnState(Phase.Offline, liveSnapshot)) == offline)
            for ((raw, label) in listOf("rule" to "规则", "global" to "全局", "direct" to "直连")) {
                liveSnapshot.put("mode", raw)
                val status = connectionStatus(VpnState(Phase.Live, liveSnapshot))
                check(status.mode == raw && status.summary == "增强模式 · $label")
                check(status.description == "已连接，增强模式 · $label")
            }
            check(connectionStatus(VpnState(Phase.Offline, liveSnapshot)).summary == "未连接")
            liveSnapshot.put("mode", "private-sentinel")
            check(widgetReading(VpnState(Phase.Live, liveSnapshot)).status.mode == "未采样")
            // An unsampled or foreign live mode is never reported as applied, whatever was saved.
            check(modeReadback(VpnState(Phase.Live, liveSnapshot).liveMode, "direct") == "未确认")
            liveSnapshot.put("mode", "rule")
            check(modeReadback(VpnState(Phase.Offline, liveSnapshot).liveMode, "rule") == "未确认")
            check(modeReadback(VpnState(Phase.Live, liveSnapshot).liveMode, "direct") == "待重连 / 直连")
            check(modeReadback(VpnState(Phase.Live, liveSnapshot).liveMode, null) == "未确认")
            liveSnapshot.put("mode", "direct")
            check(modeReadback(VpnState(Phase.Live, liveSnapshot).liveMode, "direct") == "已生效")
            liveSnapshot.put("mode", "private-sentinel")
            check(connectionStatus(VpnState(Phase.Live, liveSnapshot)).summary == "增强模式 · 未采样")
            val trace = NativeProfile.estimate(0, payload, "example.org".encodeToByteArray(), 443, false)
                .contract(2, "offline_profile")
            check(trace.getJSONObject("input").getString("target") == "example.org")
            check(Tunnel.state.value.phase == Phase.Offline && Tunnel.session == null)
            exerciseUnderlay()
            exerciseRuntimePreferences()
            exerciseOverrides()
            exerciseVpnRoutes()
            exerciseLanAccess()
            exerciseSourceRanges()
            exerciseRules()
            exerciseModules()
            exerciseModeRejection()
            exerciseLossyConversion()
            exerciseCron()
            val diagnosticInput = org.json.JSONObject("""{"schema_version":3,"rule_count":1,"counts":{"total_connections":0,"rejected_connections":0},"events":[{"seq":1,"kind":"mode_changed","subject":"fixture-private","detail":"fixture-private"}]}""")
            val report = diagnostics(VpnState(Phase.Live, diagnosticInput))
            check("mode_changed" in report && "fixture-private" !in report)
            val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values))
            try {
                checkNotNull(resolver.openOutputStream(uri)).use { it.write(payload) }
                check(checkNotNull(resolver.openInputStream(uri)).use { it.readBytes() }.contentEquals(payload))
                values.clear()
                values.put(MediaStore.MediaColumns.IS_PENDING, 0)
                check(resolver.update(uri, values, null, null) == 1)
                if (filename == "inspector-smoke.yaml") {
                    exerciseEditor(uri)
                    publishSubscriptionCandidates(payload)
                }
            } catch (e: Exception) {
                resolver.delete(uri, null, null)
                throw e
            }
            finish(Activity.RESULT_OK, Bundle().apply { putString("fixture", "published") })
        } catch (e: Exception) {
            val frame = e.stackTrace.firstOrNull { it.fileName in listOf("FixtureInstrumentation.kt", "SubscriptionInstrumentation.kt",
                "NodeListInstrumentation.kt", "ReviewedDocumentInstrumentation.kt", "SyncInstrumentation.kt",
                "DailyInstrumentation.kt", "DnsLabInstrumentation.kt",
                "TunCaptureInstrumentation.kt", "MeasurementInstrumentation.kt") }
            finish(Activity.RESULT_CANCELED, Bundle().apply {
                putString("fixture", "${e.javaClass.simpleName}:${frame?.fileName}:${frame?.lineNumber}")
                if (frame?.fileName == "TunCaptureInstrumentation.kt") {
                    putString("origin", e.stackTrace.filter { it.fileName == "SubscriptionInstrumentation.kt" ||
                        it.fileName == "MeasurementInstrumentation.kt" }.joinToString(",") { "${it.fileName}:${it.lineNumber}" })
                }
                if (dailyUi) {
                    putString("steps", e.stackTrace.filter { it.fileName == "DailyInstrumentation.kt" }.joinToString(",") { it.lineNumber.toString() })
                    e.message?.takeIf { it.startsWith("Missing daily chart control: ") }?.let { putString("control", it) }
                }
            })
        }
    }
}
