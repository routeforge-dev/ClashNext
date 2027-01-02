package zone.routeforge.clashnext.android

import android.app.Instrumentation
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inspector.WindowInspector
import java.io.DataInputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject

private fun ServerSocket.request(): Socket = accept().apply {
    soTimeout = 3000
    val input = getInputStream().bufferedReader()
    check(checkNotNull(input.readLine()).startsWith("GET /check?private "))
    while (checkNotNull(input.readLine()).isNotEmpty()) Unit
}

private fun ServerSocket.respond(body: String) = request().use { peer ->
    peer.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n" +
        "Connection: close\r\n\r\n$body").encodeToByteArray())
}

private fun ServerSocket.greeting(): Socket = accept().apply {
    soTimeout = 3000
    val input = DataInputStream(getInputStream())
    check(input.readUnsignedByte() == 5)
    val methods = input.readUnsignedByte()
    check(methods > 0)
    input.readFully(ByteArray(methods))
}

private fun Session.measurementReply(ticket: NetworkControls, op: String, revision: String? = null): JSONObject {
    val request = JSONObject().put("op", op)
    if (revision != null) request.put("revision", revision)
    val bytes = checkNotNull(measurements(ticket, request))
    return try { JSONObject(bytes.decodeToString()) } finally { bytes.fill(0) }
}

private suspend fun Measurements.start(plan: MeasurementPlan): MeasurementPage {
    prepare(plan)
    confirm(checkNotNull(review))
    return checkNotNull(reading).also { check(it.running) }
}

private suspend fun Measurements.completed(): MeasurementPage {
    withTimeout(3000) {
        while (reading?.running == true) { delay(20); refresh() }
    }
    return checkNotNull(reading).also { check(it.phase == "complete") }
}

// In-process accessibility actions only. No screenshots, external hierarchy dumps, shell
// arguments or diagnostic text containing the form, endpoints or native replies.
private suspend fun Instrumentation.exerciseMeasurementWindow(session: Session, ticket: NetworkControls, origin: ServerSocket, url: String) {
    InspectorWindow(this).use { window ->
        window.click("工具")
        window.click("测试")
        window.click("主动连通性")
        window.await { it.text?.toString() == if (session.local) "本地端口 / 主动测试" else "VPN / 主动测试" }
        val field = window.await { it.isEditable }
        window.automation.waitForIdle(150, 3000)
        runOnMainSync {
            val view = WindowInspector.getGlobalWindowViews().single { it.hasWindowFocus() }
            check((view.layoutParams as WindowManager.LayoutParams).flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        }
        check(field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, url)
        }))
        window.await { it.isEditable && it.text?.toString() == url }
        window.click("核对测试范围")
        window.await { it.text?.toString() == "确认本次主动测试？" }
        check(session.measurementReply(ticket, "status").opt("phase") == "idle")
        window.click("同意并开始测试")
        if (session.local) {
            origin.request().use { peer ->
                window.await { it.text?.toString() == "测试中 / 0 / 1" }
                window.click("停止测试")
                check(peer.getInputStream().read() == -1)
                window.await { it.text?.toString() == "已取消 / 0 / 1" }
            }
            check(session.measurementReply(ticket, "status").opt("phase") == "cancelled")
            window.click("清空测试结果")
            window.await { it.isEditable }
            check(session.measurementReply(ticket, "status").opt("phase") == "idle")
            window.click("关闭测试")
        } else {
            // Finish the activity with an outstanding grant. The TUN session remains live;
            // only the foreground owner may clear this result, even on protection refusal.
            window.await { it.text?.toString() == "测试中 / 0 / 1" || it.text?.toString() == "已完成 / 1 / 1" }
            check(session.measurementReply(ticket, "status").getInt("total") == 1)
        }
    }
    waitForIdleSync()
    if (!session.local) withTimeout(3000) {
        while (session.measurementReply(ticket, "status").opt("phase") != "idle") delay(20)
    }
}

private suspend fun exerciseMixedBatch(session: Session, ticket: NetworkControls, origin: ServerSocket, url: String,
                                       publishFresh: () -> Unit) {
    val control = Measurements(session, ticket)
    try {
        control.refresh()
        val initial = checkNotNull(control.reading)
        val single = checkNotNull(MeasurementPlan.create("DIRECT", url, url))
        control.prepare(single)
        val rejected = checkNotNull(control.review)
        control.cancelReview()
        control.confirm(rejected)
        check(control.reading === initial && initial.phase == "idle")
        val batch = control.start(checkNotNull(MeasurementPlan.create(null, url, null)))
        check(batch.total == 10 && batch.completed == 0)
        repeat(9) { origin.greeting().close() }
        origin.greeting().use { peer ->
            control.refresh()
            val first = checkNotNull(control.reading)
            check(first.running && first.completed == 9 && first.rows.size == 8)
            control.page(8)
            val last = checkNotNull(control.reading)
            check(last.rows.single().index == 8 && last.rows.single().name == "private-08")
            check(session.measurementReply(ticket, "cancel", initial.revision).opt("status") == "conflict")
            control.stop(last)
            check(peer.getInputStream().read() == -1)
        }
        val cancelled = checkNotNull(control.reading)
        check(cancelled.phase == "cancelled" && cancelled.completed == 9 && cancelled.revision != batch.revision)
        control.report(cancelled)
        val partial = checkNotNull(control.preview)
        check(JSONObject(partial).getJSONArray("samples").length() == 9 && "private" !in partial)
        control.dismissPreview()
        control.clear(cancelled)
        check(session.measurementReply(ticket, "report", cancelled.revision).opt("status") == "conflict")
        val started = control.start(single)
        origin.respond("")
        origin.respond("203.0.113.10")
        val finished = control.completed()
        val row = finished.rows.single()
        check(finished.revision == started.revision && row.result == "ok" && row.delay != null && row.handshake != null &&
            row.exit == "203.0.113.10" && finished.exitRequested)
        control.report(finished)
        val preview = checkNotNull(control.preview)
        val safe = JSONObject(preview)
        check(safe.length() == 7 && safe.getString("kind") == "latency")
        val sample = safe.getJSONArray("samples").getJSONObject(0)
        check(sample.length() == 5 && sample.getBoolean("exit_observed") && sample.getLong("delay_ms") == row.delay)
        for (hidden in listOf("DIRECT", "private", "127.0.0.1", "203.0.113", "revision", started.revision)) check(hidden !in preview)
        val extra = JSONObject().put("status", "ok").put("report", safe.put("url", url))
        sample.put("exit_ip", row.exit)
        check(measurementReport(extra, finished) == preview)
        sample.put("result", "private")
        check(measurementReport(extra, finished) == null)
        var delivered: String? = null
        control.report(finished) { delivered = it }
        check(delivered == preview)
        control.report(finished)
        check(control.preview == preview)
        publishFresh()
        Tunnel.expireSnapshot(Long.MAX_VALUE)
        publishFresh()
        check(session.measurementTicket(Tunnel.state.value) !== ticket)
        control.report(finished) { error("Expired preview escaped") }
        check(control.preview == null && control.reading == null)
    } finally { control.close()?.join() }
}

internal fun Instrumentation.exerciseMeasurements() = runBlocking {
    val dir = File(targetContext.cacheDir, UUID.randomUUID().toString())
    check(dir.mkdir())
    try {
        for (invalid in listOf("", "file:///check", "https://user@sample.test/", "https://sample.test/#fragment", "http://sample.test:0")) {
            check(MeasurementPlan.create("DIRECT", invalid, null) == null)
            check(MeasurementPlan.create("DIRECT", "https://sample.test/", invalid) == null)
        }
        for (local in listOf(true, false)) ServerSocket(0, 12, InetAddress.getByName("127.0.0.1")).use { origin ->
            origin.soTimeout = 4000
            val url = "http://127.0.0.1:${origin.localPort}/check?private"
            val yaml = buildString {
                append("mode: global\ndns: {enable: true, nameserver: ['127.0.0.1']}\nproxies:\n")
                repeat(10) { append("  - {name: private-0$it, type: socks5, server: 127.0.0.1, port: ${origin.localPort}}\n") }
                append("rules: ['MATCH,REJECT']\n")
            }
            val profile = Profile(0, yaml.encodeToByteArray(), JSONObject())
            val runtime = RuntimePreferences(dir).compose(profile, vpn = !local)
            val session = checkNotNull(Tunnel.begin(profile, local))
            try {
                val handle = session.adoptHandle(if (local) NativeProfile.localOpen(0, runtime.bytes, runtime.dnsEnabled, 0, null)
                    else NativeProfile.open(InstrumentVpnService(), runtime.bytes, runtime.vpnMtu, null), runtime)
                fun snapshot() = (if (local) NativeProfile.localSnapshot(handle) else NativeProfile.snapshot(handle)).contract(2, "live_runtime")
                fun publishFresh() {
                    val start = SystemClock.elapsedRealtime()
                    Tunnel.publish(session, snapshot(), null, "", readStartedAt = start)
                }
                val first = snapshot()
                session.verifyStartup(runtime, first)
                check(session.measurementTicket(Tunnel.state.value) == null)
                Tunnel.publish(session, first, null, "")
                fun ticket() = checkNotNull(session.measurementTicket(Tunnel.state.value))
                if (local) {
                    exerciseMixedBatch(session, ticket(), origin, url, ::publishFresh)
                    Tunnel.expireSnapshot(Long.MAX_VALUE)
                    Tunnel.publish(session, snapshot(), null, "")
                    val owner = Measurements(session, ticket())
                    owner.refresh()
                    owner.start(checkNotNull(MeasurementPlan.create("private-00", url, null)))
                    origin.greeting().use { peer ->
                        owner.close()?.join()
                        check(peer.getInputStream().read() == -1)
                    }
                } else {
                    // A disposable TUN handle, not a system VPN grant. Read back begin and
                    // revoke it regardless of whether Android permits a protected socket.
                    val owner = Measurements(session, ticket())
                    owner.refresh()
                    val batch = owner.start(checkNotNull(MeasurementPlan.create("DIRECT", url, null)))
                    check(batch.total == 1 && session.measurementReply(ticket(), "status").opt("revision") == batch.revision)
                    owner.close()?.join()
                    check(session.measurementReply(ticket(), "report", batch.revision).opt("status") == "conflict")
                }
                val grant = ticket()
                check(session.measurementReply(grant, "status").opt("phase") == "idle")
                exerciseMeasurementWindow(session, grant, origin, url)
                Tunnel.stop(session)
                check(session.measurements(grant, JSONObject().put("op", "status")) == null)
            } finally { session.closeHandle(); Tunnel.finish(session, "") }
        }
    } finally { dir.deleteRecursively() }
}
