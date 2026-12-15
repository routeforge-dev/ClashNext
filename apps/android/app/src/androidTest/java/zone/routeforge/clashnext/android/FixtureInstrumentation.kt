package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Instrumentation
import android.content.ContentValues
import android.os.Bundle
import android.provider.MediaStore
import android.util.Base64

class FixtureInstrumentation : Instrumentation() {
    private lateinit var payload: ByteArray
    private lateinit var filename: String

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        payload = Base64.decode(requireNotNull(arguments?.getString("fixture")), Base64.DEFAULT)
        filename = if (arguments?.getString("candidate") == "1") "instrument-next.yaml" else "inspector-smoke.yaml"
        start()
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
        runOnMainSync {
            model = ProfileInspector(targetContext.applicationContext as android.app.Application)
            model.inspect(uri)
        }
        awaitIdle()
        val changed = "mode: global\n" + payload.decodeToString()
        runOnMainSync {
            check(checkNotNull(model.connectableProfile).bytes.contentEquals(payload))
            model.beginEdit()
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
        }
        for (apply in listOf(false, true)) {
            runOnMainSync {
                if (model.draft == null) model.beginEdit()
                model.updateDraft(changed)
                model.previewEdit()
            }
            awaitIdle()
            runOnMainSync {
                check(model.draft == null && model.connectableProfile == null)
                check(model.comparison?.getString("new_mode") == "global")
                check(checkNotNull(model.profile).bytes.contentEquals(payload))
                model.resolve(apply)
                val expected = if (apply) changed.encodeToByteArray() else payload
                check(checkNotNull(model.connectableProfile).bytes.contentEquals(expected))
            }
        }
        check(checkNotNull(targetContext.contentResolver.openInputStream(uri)).use { it.readBytes() }.contentEquals(payload))
    }

    private fun exerciseScriptHost() {
        val dir = java.io.File(targetContext.cacheDir, "script-" + java.util.UUID.randomUUID())
        check(dir.mkdir())
        check(NativeProfile.scriptCheck(byteArrayOf()) == null)
        repeat(2) {
            val raw = checkNotNull(NativeProfile.scriptCheck(dir.absolutePath.encodeToByteArray()))
            val report = org.json.JSONObject(raw.decodeToString(throwOnInvalidSequence = true))
            check(report.getString("status") == "ok" && report.getBoolean("storage"))
            check(report.getInt("notifications") == 1)
        }
        check(dir.listFiles()?.singleOrNull()?.extension == "json")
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
            exerciseScriptHost()
            val service = targetContext.packageManager.getServiceInfo(
                android.content.ComponentName(targetContext, InstrumentVpnService::class.java), 0)
            check(!service.exported && service.permission == android.Manifest.permission.BIND_VPN_SERVICE)
            val tile = targetContext.packageManager.getServiceInfo(
                android.content.ComponentName(targetContext, ConnectionTileService::class.java), 0)
            check(tile.exported && tile.permission == android.Manifest.permission.BIND_QUICK_SETTINGS_TILE)
            val request = org.json.JSONObject().put("connection_id", 42).put("protocol", "https")
                .put("url", "https://fixture.invalid/private").put("user_agent", "hidden")
            val sample = org.json.JSONObject().put("direct_connections", 0).put("proxied_connections", 0)
            check(classifiedCounts(sample) == null)
            check(classifiedCounts(sample.put("rejected_connections", 0)) == null)
            sample.put("direct_connections", 3).put("proxied_connections", 1).put("total_connections", 99)
            check(classifiedCounts(sample) == listOf(3L, 1L, 0L))
            check(classifiedCounts(sample.put("rejected_connections", -1)) == null)
            check(classifiedCounts(sample.put("rejected_connections", Long.MAX_VALUE)) == null)
            if (filename == "inspector-smoke.yaml") {
                val old = Profile(0, payload.copyOf(), org.json.JSONObject())
                val text = payload.decodeToString()
                val (next, diff) = editedProfile(old, "mode: global\n$text")
                check(next.format == old.format && next.counts.getInt("groups") == 2)
                check(diff.getString("old_mode") == "rule" && diff.getString("new_mode") == "global")
                for (invalid in listOf(text, " ", "proxies: [", "界".repeat(EDIT_LIMIT / 2))) {
                    check(runCatching { editedProfile(old, invalid) }.isFailure)
                }
                check(old.bytes.contentEquals(payload))
            }
            check(requestSummary(request) == "#42 / HTTPS / — / —")
            check(requestSummary(request.put("method", "GET").put("status", 204)) == "#42 / HTTPS / GET / 204")
            check(Phase.entries.map(::tileLabel) == listOf("未连接", "正在连接", "已连接", "正在断开"))
            // The widget never invents data: no live snapshot means "未采样".
            check(widgetReading(VpnState()) == WidgetReading(Phase.Offline, "未采样", "未采样"))
            val liveSnapshot = org.json.JSONObject("""{"mode":"rule","connections":[{"chains":["n1"]}],"nodes":{"n1":{"exit_observation":{"exit_ip":"203.0.113.9","observed_unix_ms":1}}}}""")
            check(widgetReading(VpnState(Phase.Live, liveSnapshot)) == WidgetReading(Phase.Live, "rule", "203.0.113.9"))
            val trace = NativeProfile.estimate(0, payload, "example.org".encodeToByteArray(), 443, false)
                .contract(2, "offline_profile")
            check(trace.getJSONObject("input").getString("target") == "example.org")
            check(Tunnel.state.value.phase == Phase.Offline && Tunnel.session == null)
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
                if (filename == "inspector-smoke.yaml") exerciseEditor(uri)
            } catch (e: Exception) {
                resolver.delete(uri, null, null)
                throw e
            }
            finish(Activity.RESULT_OK, Bundle().apply { putString("fixture", "published") })
        } catch (e: Exception) {
            finish(Activity.RESULT_CANCELED, Bundle().apply { putString("fixture", e.javaClass.simpleName) })
        }
    }
}
