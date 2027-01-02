package zone.routeforge.clashnext.android

import android.app.Instrumentation
import android.content.ContentValues
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.MediaStore
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inspector.WindowInspector
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.json.JSONObject

// The disposable engine rejects every flow. No prepare(), establish(), system packets or sockets.
private const val PEER = "192.0.2.90"
private const val PORT = 4141
private fun datagram(): ByteArray = ByteBuffer.allocate(32).apply {
    put(0x45); put(0); putShort(32); putInt(0); put(64); put(17); putShort(0)
    putInt(0xc0000202.toInt()); putInt(0xc000025a.toInt())
    putShort(1234); putShort(PORT.toShort()); putShort(12); putShort(0)
    putInt(0x12345678)
}.array()

private fun inject(handle: Long) {
    val packet = datagram()
    fun send() = check(NativeProfile.send(handle, packet, packet.size) == 0)
    packet[19]++
    send()
    packet[19]--
    packet[23]++
    send()
    packet[23]--
    send()
}

private fun verifySaved(bytes: ByteArray) {
    val pcap = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    val packet = datagram()
    check(pcap.int == 0xa1b2c3d4.toInt() && pcap.int == 0x00040002)
    check(pcap.getInt(16) == 60 && pcap.getInt(20) == 101)
    check(pcap.getInt(32) == 28 && pcap.getInt(36) == packet.size)
    check(bytes.size == 40 + 28 && (0 until 28).all { bytes[40 + it] == packet[it] })
}

internal class InspectorWindow(private val host: Instrumentation) : AutoCloseable {
    val automation = checkNotNull(host.uiAutomation)
    private val activity = host.startActivitySync(mainScreen(host.targetContext))
    override fun close() = host.runOnMainSync { activity.finish() }
    private fun find(node: AccessibilityNodeInfo?, match: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo? {
        if (node == null) return null
        if (node.isVisibleToUser && match(node)) return node
        for (i in 0 until node.childCount) find(node.getChild(i), match)?.let { return it }
        return null
    }
    fun await(match: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo {
        val deadline = SystemClock.uptimeMillis() + 5000
        do {
            if (Build.VERSION.SDK_INT >= 34) automation.clearCache()
            val root = automation.rootInActiveWindow
            if (root?.packageName == host.targetContext.packageName) find(root, match)?.let { return it }
            SystemClock.sleep(60)
        } while (SystemClock.uptimeMillis() < deadline)
        error("Missing inspector control")
    }
    // The consent paragraph expands the scrollable Test page. Move only the
    // viewport, never reissue a click, and never log its protected hierarchy.
    fun revealProbeText(label: String) {
        val matches: (AccessibilityNodeInfo) -> Boolean = {
            it.text?.contains(label) == true || it.contentDescription?.toString() == label
        }
        val scroll = await { matches(it) || it.isScrollable && !it.isEditable }
        if (matches(scroll)) return
        if (find(scroll, matches) == null) {
            check(scroll.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD))
        }
        await(matches)
    }
    fun clickProbe(label: String) {
        revealProbeText(label)
        click(label)
    }
    fun click(label: String) {
        val node = await { it.contentDescription?.toString() == label || it.text?.toString() == label }
        val action = generateSequence(node) { it.parent }.first { it.isClickable }
        check(action.isEnabled && action.performAction(AccessibilityNodeInfo.ACTION_CLICK))
    }
}

private fun Instrumentation.exerciseHeaderForm(handle: Long) = InspectorWindow(this).use { window ->
    with(window) {
        fun fill() {
            // Set text in-process. Never dump the hierarchy or put a filter in a shell command.
            for (value in listOf(PEER, PORT.toString())) {
                val field = await { it.isEditable && it.text?.toString() != PEER }
                check(field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, Bundle().apply {
                    putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value)
                }))
                await { it.isEditable && it.text?.toString() == value }
            }
            click("协议 / UDP")
            await { it.contentDescription?.toString() == "协议 / UDP" && (it.isChecked || it.isSelected) }
            click("核对抓包范围")
            await { it.text?.startsWith("确认仅本次抓包") == true }
        }
        click("工具")
        click("抓包")
        click("打开当前抓包")
        await { it.isEditable }
        automation.waitForIdle(150, 3000)
        runOnMainSync {
            val window = WindowInspector.getGlobalWindowViews().single { it.hasWindowFocus() }
            check((window.layoutParams as WindowManager.LayoutParams).flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        }
        fill()
        click("取消抓包")
        await { it.isEditable }
        val status = checkNotNull(NativeProfile.tunCapture(handle, """{"op":"status"}""".encodeToByteArray()))
        check(JSONObject(status.decodeToString()).opt("status") == "idle")
        fill()
        click("同意并开始抓包")
        await { it.text?.toString() == "抓包中 / 0 包" }
        inject(handle)
        await { it.text?.toString() == "抓包中 / 1 包" }
        click("停止抓包")
        await { it.text?.toString() == "已停止 / 1 包" }
        await { it.text?.toString() == "另存 PCAP" || it.contentDescription?.toString() == "另存 PCAP" }
        click("清除抓包")
        await { it.isEditable }
        click("关闭抓包")
    }
}

internal fun Instrumentation.exerciseTunCapture() = runBlocking {
    val resolver = targetContext.contentResolver
    val dir = File(targetContext.cacheDir, UUID.randomUUID().toString())
    check(dir.mkdir())
    val documents = mutableListOf<Uri>()
    fun destination(): Uri {
        val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "${UUID.randomUUID()}.pcap")
            put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }))
        documents.add(uri)
        checkNotNull(resolver.openOutputStream(uri, "w")).close()
        return uri
    }
    fun empty(uri: Uri) = checkNotNull(resolver.openFileDescriptor(uri, "r")).use { it.statSize == 0L }
    fun target(peer: String = PEER, port: String = PORT.toString(), direction: HeaderDirection = HeaderDirection.Out) =
        HeaderTarget.parse(peer, port, HeaderProtocol.UDP, direction)
    val profile = Profile(0, "mode: rule\ndns: {enable: true, nameserver: ['127.0.0.1:5353']}\nrules: ['MATCH,REJECT']\n".encodeToByteArray(), JSONObject())
    try {
        for (bad in listOf("", "example.invalid", "*", "127.1", "0.0.0.0", "::", "ff02::1", "224.1.2.3", "::1%2", "$PEER/24", "$PEER:80"))
            check(target(peer = bad) == null)
        for (bad in listOf("", "-1", "+1", "0", "65536", "1.0", "1 ")) check(target(port = bad) == null)
        check(target(port = "1") != null && target("2001:db8::1", "65535", HeaderDirection.Both) != null)
        val runtime = RuntimePreferences(dir).compose(profile)
        var prior: TunCapture? = null
        val untouched = destination()
        for (local in listOf(true, false, false)) {
            val session = checkNotNull(Tunnel.begin(profile, local))
            val capture = TunCapture(session, resolver)
            try {
                val handle = session.adoptHandle(if (local) NativeProfile.localOpen(runtime.format, runtime.bytes, runtime.dnsEnabled, 0, null)
                    else NativeProfile.open(InstrumentVpnService(), runtime.bytes, runtime.vpnMtu, null), runtime)
                val snapshot = (if (local) NativeProfile.localSnapshot(handle) else NativeProfile.snapshot(handle)).contract(2, "live_runtime")
                session.verifyStartup(runtime, snapshot)
                capture.refresh()
                check(capture.reading == null)
                Tunnel.publish(session, snapshot, null, "")
                capture.refresh()
                if (local) {
                    check(capture.reading == null && session.tunCapture(JSONObject().put("op", "status")) == null)
                    continue
                }
                check(capture.reading?.phase == HeaderPhase.Idle)
                val previous = prior
                if (previous != null) {
                    previous.save(untouched)
                    check(empty(untouched) && previous.reading == null)
                    previous.close()?.join()
                    capture.refresh()
                    check(capture.reading?.phase == HeaderPhase.Idle)
                    exerciseHeaderForm(handle)
                    continue
                }
                fun shown() = checkNotNull(capture.reading)
                suspend fun start(direction: HeaderDirection = HeaderDirection.Out): HeaderReading {
                    val before = shown()
                    capture.prepare(checkNotNull(target(direction = direction)))
                    capture.confirm(checkNotNull(capture.review))
                    return shown().also { check(it.phase == HeaderPhase.Recording && it.revision != before.revision) }
                }
                fun raw(op: String, revision: String): JSONObject {
                    val request = JSONObject().put("op", op).put("revision", revision)
                    return JSONObject(checkNotNull(session.tunCapture(request)).decodeToString())
                }
                capture.prepare(checkNotNull(target()))
                val stale = checkNotNull(capture.review)
                capture.cancelReview()
                capture.confirm(stale)
                check(shown().phase == HeaderPhase.Idle)
                capture.prepare(checkNotNull(target()))
                val invalidated = checkNotNull(capture.review)
                NativeProfile.trim(handle)
                capture.confirm(invalidated)
                check(capture.reading == null && "失效" in capture.message)
                capture.refresh()
                val incoming = start(HeaderDirection.In)
                inject(handle)
                capture.stop(incoming)
                check(shown().packets == 0 && !capture.approve(shown()))
                capture.clear(shown())
                val active = start()
                check(raw("export", active.revision).opt("status") == "conflict" && !capture.approve(active))
                check(raw("clear", incoming.revision).opt("status") == "conflict")
                inject(handle)
                capture.stop(active)
                val stopped = shown()
                check(stopped.packets == 1 && stopped.exportable && stopped.reason == "user")
                check(!diagnostics(Tunnel.state.value).contains(PEER))
                val sample = NativeProfile.snapshot(handle).contract(2, "live_runtime").toString()
                check("pcap_hex" !in sample && active.revision !in sample)
                check(capture.approve(stopped))
                capture.save(null)
                capture.save(untouched)
                check(empty(untouched) && "取消" in capture.message)
                val saved = destination()
                check(capture.approve(stopped))
                capture.save(saved)
                check("新建并回读" in capture.message)
                val bytes = BackupDocuments.read(resolver, saved)
                verifySaved(bytes)
                // A provider or malformed response must not turn the header export into body capture.
                val withBody = bytes.copyOf(bytes.size + 4)
                ByteBuffer.wrap(withBody).order(ByteOrder.LITTLE_ENDIAN).putInt(32, 32)
                val invalid = withBody.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
                check(runCatching { decodeTunHeaders(invalid, 1) }.exceptionOrNull() is IllegalArgumentException)
                check(capture.approve(stopped))
                capture.save(saved)
                check("无法确认" in capture.message && BackupDocuments.read(resolver, saved).contentEquals(bytes))
                check(capture.approve(stopped))
                NativeProfile.trim(handle)
                capture.save(untouched)
                check(empty(untouched) && capture.reading == null && !capture.approve(stopped))
                capture.refresh()
                val late = TunCapture(session, resolver)
                late.refresh()
                late.prepare(checkNotNull(target()))
                val review = checkNotNull(late.review)
                val pending = launch(start = CoroutineStart.UNDISPATCHED) { late.confirm(review) }
                late.close()?.join()
                pending.join()
                check(late.reading == null)
                capture.refresh()
                check(shown().phase == HeaderPhase.Idle)
                start(HeaderDirection.Both)
                inject(handle)
                capture.stop(shown())
                check(capture.approve(shown()))
                prior = capture
            } finally {
                if (capture !== prior) capture.close()?.join()
                Tunnel.stop(session)
                session.closeHandle()
                Tunnel.finish(session, "")
            }
        }
        check(Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline)
    } finally {
        for (uri in documents) resolver.delete(uri, null, null)
        dir.deleteRecursively()
    }
}
