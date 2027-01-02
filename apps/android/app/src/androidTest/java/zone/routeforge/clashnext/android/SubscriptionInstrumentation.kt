package zone.routeforge.clashnext.android

import android.app.Application
import android.app.Instrumentation
import android.util.Log
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.util.UUID
import kotlinx.coroutines.CompletableDeferred
import okio.Buffer

/** No external network. Feed the downloader's exact bytes into the real store, inspector,
 * preference composition and both native startup paths. Android consent is tested separately. */
internal fun Instrumentation.exerciseSubscriptions() {
    val dir = File(targetContext.cacheDir, UUID.randomUUID().toString())
    check(dir.mkdir())
    val base = """
        mode: rule
        dns: {enable: true, nameserver: ['127.0.0.1'], direct-nameserver: ['127.0.0.1']}
        proxy-groups: [{name: Choice, type: select, proxies: [REJECT, DIRECT]}]
        rules: ['MATCH,Choice']
    """.trimIndent()
    val original = base.encodeToByteArray()
    val replacement = "# updated\n$base".encodeToByteArray()
    val other = base.replace("mode: rule", "mode: global").encodeToByteArray()
    val url = "https://subscriptions.example/profile?key=private-sentinel"
    val second = "https://subscriptions.example/second"
    val preferences = RuntimePreferences(dir)
    val files = SubscriptionFiles(dir)
    val app = targetContext.applicationContext as Application
    lateinit var model: ProfileInspector
    lateinit var manager: Subscriptions
    var initialized = false
    var attempts = 0
    var reply = CompletableDeferred(original)
    fun idle() {
        repeat(500) {
            var done = false
            runOnMainSync { done = !model.busy && !manager.busy }
            if (done) return
            Thread.sleep(10)
        }
        error("Subscription operation timed out")
    }
    fun act(action: () -> Unit) { runOnMainSync { action() }; idle() }
    fun row(n: Int) = manager.sources.single { it.number == n }
    fun preview(source: SubscriptionSource, revision: String? = source.pending): SubscriptionReview {
        act { manager.select(source); model.previewSubscription(source, checkNotNull(revision)) }
        return checkNotNull(manager.review)
    }
    fun apply(review: SubscriptionReview) = act { model.confirmSubscription(review, clear = false) }
    fun refresh(data: ByteArray, n: Int = 1) = act {
        reply = CompletableDeferred(data)
        manager.refresh(row(n))
    }
    try {
        for (bad in listOf("http://example.org/", "https://u@example.org/", "https://u:p@example.org/",
            "https://@example.org/", "https://example.org/#", "https://example.org/#fragment", "https://127.0.0.1/",
            "https://example.org:8443/", "https://example.org/\n", "https://example.org/" + "x".repeat(8192))) {
            check(runCatching { subscriptionAddress(bad) }.isFailure)
        }
        check(subscriptionAddress(url) == url)
        for (ip in listOf("127.0.0.1", "10.0.0.1", "198.18.0.1", "169.254.169.254", "::1", "fd00::1", "2001:db8::1"))
            check(!publicSubscriptionAddress(InetAddress.getByName(ip)))
        check(publicSubscriptionAddress(InetAddress.getByName("1.1.1.1")))
        fun refused(code: Int, length: Long, value: Buffer, encoding: String? = null) =
            (runCatching { subscriptionBody(code, encoding, length, value) }.exceptionOrNull() as SubscriptionFailure).problem
        check(refused(302, -1, Buffer().write(original)) == SubscriptionProblem.Redirect)
        check(refused(403, -1, Buffer()) == SubscriptionProblem.Response)
        check(refused(200, -1, Buffer(), "gzip") == SubscriptionProblem.Response)
        check(refused(200, 100, Buffer().writeByte(1)) == SubscriptionProblem.Response)
        check(refused(200, LIMIT + 1L, Buffer()) == SubscriptionProblem.Size)
        check(refused(200, -1, Buffer().write(ByteArray(LIMIT + 1))) == SubscriptionProblem.Size)
        check(subscriptionBody(200, "identity", -1, Buffer().write(original)).contentEquals(original))

        act {
            model = ProfileInspector(app, File(dir, "managed"), dir) { address ->
                check(address == url || address == second)
                attempts++
                reply.await()
            }
            manager = model.subscriptions
            initialized = true
            manager.resume()
        }
        act { manager.add(url, 0) }
        act { manager.add(second, 0) }
        val first = row(1)
        val encrypted = checkNotNull(first.sealedAddress)
        check(SubscriptionKeys.open(first.id, encrypted) == url)
        check(runCatching { SubscriptionKeys.open(row(2).id, encrypted) }.isFailure)
        check(!first.automatic && !row(2).automatic && attempts == 0 && model.profile == null)
        check(files.load() == manager.sources)
        val index = File(dir, "subscriptions/index.json")
        check(index.readText().let { "private-sentinel" !in it && "subscriptions.example" !in it })
        check(android.system.Os.stat(index.path).st_mode and 63 == 0)

        // Default-off, single-flight automatic fetch. A later selection never redirects the result.
        runOnMainSync {
            reply = CompletableDeferred()
            manager.select(first)
            manager.toggleAutomatic(first)
        }
        fun awaitAttempt(expected: Int) {
            repeat(200) {
                var running = false
                runOnMainSync { running = attempts == expected }
                if (running) return
                Thread.sleep(10)
            }
            error("Subscription download did not start")
        }
        awaitAttempt(1)
        act { manager.refresh(row(1)); manager.select(row(2)); reply.complete(original) }
        check(attempts == 1 && row(2).pending == null && manager.selected == row(2).id)
        check(row(1).pending != null && row(1).confirmed == null && model.profile == null)
        check(!row(1).due(row(1).attempted + SUBSCRIPTION_INTERVAL))
        val stale = preview(row(1))
        act { manager.select(row(2)); model.confirmSubscription(stale, false) }
        check(model.profile == null && row(1).confirmed == null)
        apply(preview(row(1)))
        val approved = checkNotNull(model.connectableProfile)
        val v1 = checkNotNull(row(1).confirmed)
        check(approved.bytes.contentEquals(original) && approved.sourceId == first.id && row(1).pending == null)
        check(!row(1).due(row(1).attempted + SUBSCRIPTION_INTERVAL - 1))
        check(row(1).due(row(1).attempted + SUBSCRIPTION_INTERVAL))
        act { manager.pause(); manager.resume() }
        check(attempts == 1 && model.profile === approved)
        act { manager.toggleAutomatic(row(1)) }
        runOnMainSync { reply = CompletableDeferred(); manager.refresh(row(1)) }
        awaitAttempt(2)
        act {
            manager.addressInput = url
            manager.pause()
            reply.complete(replacement)
        }
        check(manager.addressInput.isEmpty() && row(1).pending == null && row(1).confirmed == v1)
        act { manager.resume() }
        refresh(other, 2)
        val pending = checkNotNull(row(2).pending)
        act {
            check(model.requestConsent())
            manager.select(row(2))
            model.previewSubscription(row(2), pending)
            check(manager.review == null && model.consumeConsent(false) == null)
        }
        for (local in listOf(true, false)) {
            val session = checkNotNull(Tunnel.begin(approved, local))
            try {
                val runtime = preferences.compose(approved, vpn = !local)
                val handle = session.adoptHandle(if (local) NativeProfile.localOpen(runtime.format, runtime.bytes,
                    runtime.dnsEnabled, 0, runtime.selections.data) else NativeProfile.open(InstrumentVpnService(),
                    runtime.bytes, runtime.vpnMtu, runtime.selections.data), runtime)
                fun snapshot() = (if (local) NativeProfile.localSnapshot(handle) else NativeProfile.snapshot(handle))
                    .contract(2, "live_runtime")
                val live = snapshot()
                session.verifyStartup(runtime, live)
                Tunnel.publish(session, live, null, "")
                act { manager.connected(session) }
                check(row(1).usable == v1)
                act { model.previewSubscription(row(2), pending) }
                check(manager.review == null && model.profile === approved && row(2).confirmed == null)
                act {
                    reply = CompletableDeferred<ByteArray>().also { it.completeExceptionally(IOException("private-sentinel")) }
                    manager.refresh(row(2))
                }
                check(row(2).problem == SubscriptionProblem.Network && row(2).pending == pending)
                check("private-sentinel" !in manager.message && "private-sentinel" !in index.readText())
                check(Tunnel.session === session && !session.stopping && snapshot().getString("mode") == "rule")
                if (local) {
                    check(NativeProfile.localSelect(handle, "Choice".encodeToByteArray(), "DIRECT".encodeToByteArray()) == 0)
                    preferences.commitSelection(approved, preferences.selections(approved), Command.Select("Choice", "DIRECT")) { snapshot() }
                } else check(live.currentMember("Choice") == "DIRECT")
            } finally { session.closeHandle(); Tunnel.finish(session, "") }
        }
        refresh("allow-lan: true\n$base".encodeToByteArray())
        act { manager.select(row(1)); model.previewSubscription(row(1), checkNotNull(row(1).pending)) }
        check(manager.review == null && manager.message == LAN_WARNING && model.profile === approved && row(1).usable == v1)
        refresh("tun: {auto-route: false}\n$base".encodeToByteArray())
        act { model.previewSubscription(row(1), checkNotNull(row(1).pending)) }
        check(manager.review == null && "tun.auto-route" in manager.message && row(1).confirmed == v1)
        act { model.chooseTakeover(true) }
        val localReview = preview(row(1))
        check(localReview.local && !localReview.invalidChoices)
        act { manager.dismissReview(); model.chooseTakeover(false) }
        act { manager.discard(row(1)) }
        check(row(1).pending == null && row(1).confirmed == v1 && model.profile === approved)
        refresh("proxies: [".encodeToByteArray())
        check(row(1).problem == SubscriptionProblem.Invalid && row(1).confirmed == v1 && model.profile === approved)
        refresh(replacement)
        val changed = preview(row(1))
        val inserted = sourceRangeReading(checkNotNull(changed.diff))
        check("原文有变更 / 4 → 5 行" in inserted && "原范围 / 0 行（插入）" in inserted && "updated" !in inserted)
        preferences.update(approved, preferences.snapshot()) { it.copy(routingMode = "global") }
        apply(changed)
        check(row(1).confirmed == v1 && model.profile === approved && manager.review == null)
        preferences.update(approved, preferences.snapshot()) { it.copy(routingMode = null) }
        apply(preview(row(1)))
        check(model.profile?.bytes?.contentEquals(replacement) == true && row(1).previous == v1 && row(1).usable == v1)
        refresh(base.replace("[REJECT, DIRECT]", "[REJECT]").encodeToByteArray())
        val invalid = preview(row(1))
        check(invalid.invalidChoices)
        apply(invalid)
        check(model.profile?.bytes?.contentEquals(replacement) == true && row(1).pending == invalid.revision)
        act { manager.dismissReview() }
        act { model.beginEdit() }
        act { model.updateDraft("# local\n$base"); model.previewEdit() }
        act { model.resolve(checkNotNull(model.comparison), true) }
        val edited = checkNotNull(model.connectableProfile)
        check(model.canUndoEdit && edited.sourceId == row(1).id)
        apply(preview(row(2)))
        val switched = checkNotNull(model.profile)
        act { model.previewUndoEdit(edited) }
        check(!model.canUndoEdit && model.comparison == null && model.profile === switched)
        check(switched.sourceId == row(2).id && switched.bytes.contentEquals(other))
        check(preferences.selections(switched).members?.isEmpty() == true)
        check(preferences.selections(approved).members == mapOf("Choice" to "DIRECT"))
        val restore = preview(row(1), v1)
        val saved = File(dir, "subscriptions/${first.id}-$v1")
        saved.writeBytes(other)
        apply(restore)
        check(model.profile === switched && row(1).confirmed != v1)
        saved.writeBytes(original)
        apply(preview(row(1), v1))
        check(row(1).confirmed == v1 && model.profile?.bytes?.contentEquals(original) == true)
        val clear = preview(row(1))
        act { model.confirmSubscription(clear, true) }
        check(row(1).confirmed == v1 && preferences.selections(approved).members?.isEmpty() == true)
        apply(preview(row(1)))
        check(row(1).confirmed == clear.revision && row(1).usable == v1)
        act { manager.remove(row(1)) }
        check(!saved.exists() && files.load() == listOf(row(2)) && model.profile?.sourceId == first.id)
        val previousRequests = attempts
        files.save(files.load(), listOf(row(2).copy(sealedAddress = encrypted)))
        act { manager.reload() }
        act { manager.refresh(row(2)) }
        check(attempts == previousRequests && row(2).problem == SubscriptionProblem.Address)
        check(files.version(row(2), pending).bytes.contentEquals(other))
        act { manager.add(second, 0) }
        check(row(2).problem == null && row(2).confirmed == pending && !row(2).automatic)
        check(Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline)
        Log.i("ClashNextVPN", "subscription recovery: isolated versions, throttling, stale review, invalid pins, VPN and local readback verified")
    } finally {
        if (initialized) runOnMainSync { manager.pause() }
        dir.deleteRecursively()
    }
}

// Drive the same foreground controls as the installed app. The test thread owns this
// native handle, so drain the production queue here; never write the UI's state.
private fun Instrumentation.exerciseProbeUi(session: Session, sample: () -> org.json.JSONObject) {
    fun consume(enabled: Boolean) {
        val command = session.commands.poll(5, java.util.concurrent.TimeUnit.SECONDS) as Command.Probes
        check(command.enabled == enabled)
        val note = session.applyNetwork(command)
        val live = sample()
        check(note.isEmpty() && live.capabilities.healthProbes == enabled)
        Tunnel.publish(session, live, null, note, command)
        check(Tunnel.state.value.probes?.enabled == enabled && Tunnel.state.value.probes?.failed == false)
    }
    InspectorWindow(this).use { window ->
        window.click("工具")
        window.click("测试")
        window.click("开启定期测速")
        window.await { it.text?.contains("每轮结束后等待 300 秒") == true }
        window.click("取消测速")
        check(session.commands.isEmpty() && sample().capabilities.healthProbes == false)
        window.click("开启定期测速")
        window.click("授权本次测速")
        consume(true)
        window.await { it.text?.startsWith("本次定期测速已开启") == true }
        window.click("策略")
        window.await { it.contentDescription?.toString() == "路由策略" }
        window.click("自动组测速")
        window.click("停止定期测速")
        consume(false)
        window.await { it.text?.startsWith("本次定期测速未开启") == true }
    }
    Log.i("ClashNextVPN", "automatic groups UI: test consent, cancellation, live readback and policy stop verified")
}

internal fun Instrumentation.exerciseSessionProbes() {
    val dir = File(targetContext.cacheDir, UUID.randomUUID().toString())
    check(dir.mkdir())
    try {
        var previous: Session? = null
        for (local in listOf(true, false)) for (automatic in listOf(true, false)) {
            val kind = if (automatic) "url-test, url: 'http://127.0.0.1:9/check', interval: 60" else "select"
            val mode = if (automatic) "redir-host" else "fake-ip"
            val profile = Profile(0, """
                dns: {enable: true, enhanced-mode: $mode, nameserver: ['127.0.0.1'], direct-nameserver: ['127.0.0.1']}
                sniffer: {enable: $automatic}
                proxies: [{name: edge, type: socks5, server: 127.0.0.1, port: 9}]
                proxy-groups: [{name: Test, type: $kind, proxies: [edge]}]
                rules: ['MATCH,Test']
            """.trimIndent().encodeToByteArray(), org.json.JSONObject())
            val session = checkNotNull(Tunnel.begin(profile, local))
            try {
                val runtime = RuntimePreferences(dir).compose(profile, vpn = !local)
                val handle = session.adoptHandle(if (local) NativeProfile.localOpen(0, runtime.bytes,
                    runtime.dnsEnabled, 0, null) else NativeProfile.open(InstrumentVpnService(), runtime.bytes,
                    runtime.vpnMtu, null), runtime)
                fun readback() = (if (local) NativeProfile.localSnapshot(handle) else NativeProfile.snapshot(handle))
                    .contract(2, "live_runtime")
                fun state() = checkNotNull(Tunnel.state.value.probes)
                val legacy = readback()
                session.verifyStartup(runtime, legacy)
                legacy.getJSONObject("capabilities").remove("health_probes")
                Tunnel.publish(session, legacy, null, "")
                check(Tunnel.state.value.probes == null && !Tunnel.changeProbes(session, true))
                Tunnel.publish(session, readback(), null, "")
                check(!state().enabled && state().pending == null)
                previous?.let { check(!Tunnel.changeProbes(it, true)) }
                val saved = RuntimePreferences(dir).snapshot().value
                val reading = NetworkReadings(Tunnel.state.value, saved, session.startupNetwork)
                check(reading.currentDns == if (automatic) "Redir-Host" else "Fake-IP")
                check(reading.currentSniff == if (automatic) "开启" else "关闭")
                check(!reading.dnsPending && !reading.sniffPending && reading.nextSniff == "跟随订阅")
                val controls = checkNotNull(Tunnel.state.value.network)
                check(controls.guard == KernelGuard.Off && !controls.probes)
                // Another authorized client wins the race after review. The queued command
                // must be refused even though the desired end state now appears in the snapshot.
                check(Tunnel.changeGuard(session, controls))
                check(!Tunnel.changeProbes(session, true) && !Tunnel.changeCapture(session, true))
                val stale = session.commands.remove() as Command.Guard
                val armed = checkNotNull(NetworkControls.read(handle, local, Command.Guard(controls)))
                check(armed.guard == KernelGuard.Armed)
                val refused = session.applyNetwork(stale)
                check(refused.isNotEmpty())
                Tunnel.publish(session, readback(), null, refused, stale)
                val conflict = Tunnel.state.value
                check(conflict.guardFailed && connectionStatus(conflict).guard == KernelGuard.Armed)
                check(!Tunnel.changeGuard(session, controls) && !Tunnel.changeProbes(session, true, controls))
                check(Tunnel.changeGuard(session, checkNotNull(conflict.network)))
                val disarm = session.commands.remove() as Command.Guard
                val note = session.applyNetwork(disarm)
                check(note.isEmpty())
                Tunnel.publish(session, readback(), null, note, disarm)
                check(!Tunnel.state.value.guardFailed && connectionStatus(Tunnel.state.value).guard == KernelGuard.Off)
                check(NetworkControls.read(handle, local, Command.Probes(controls, true)) == null)
                check(!state().enabled && readback().capabilities.healthProbes == false)
                // Reproduce the queue handoff with the owner already awake at
                // offer(), before the producer publishes the new guard ticket.
                val before = Tunnel.state.value
                val arm = Command.Guard(checkNotNull(before.network))
                val dequeued = java.util.concurrent.CountDownLatch(1)
                val applied = java.util.concurrent.FutureTask<String> {
                    val next = session.commands.remove() as Command.Guard
                    dequeued.countDown()
                    session.applyNetwork(next)
                }
                synchronized(Tunnel) {
                    check(session.commands.offer(arm))
                    val owner = Thread(applied)
                    owner.start()
                    check(dequeued.await(2, java.util.concurrent.TimeUnit.SECONDS))
                    val deadline = android.os.SystemClock.elapsedRealtime() + 2000
                    while (owner.state != Thread.State.BLOCKED && !applied.isDone &&
                        android.os.SystemClock.elapsedRealtime() < deadline) Thread.yield()
                    check(owner.state == Thread.State.BLOCKED && !applied.isDone)
                    Tunnel.state.value = before.copy(guardPending = arm)
                }
                val receipt = applied.get(2, java.util.concurrent.TimeUnit.SECONDS)
                check(receipt.isEmpty())
                Tunnel.publish(session, readback(), null, receipt, arm)
                val active = Tunnel.state.value
                check(!active.guardFailed && connectionStatus(active).guard == KernelGuard.Armed)
                check(Tunnel.changeGuard(session, checkNotNull(active.network)))
                val restore = session.commands.remove() as Command.Guard
                val restored = session.applyNetwork(restore)
                check(restored.isEmpty())
                Tunnel.publish(session, readback(), null, restored, restore)
                check(!Tunnel.state.value.guardFailed && connectionStatus(Tunnel.state.value).guard == KernelGuard.Off)
                if (automatic && !local) exerciseProbeUi(session, ::readback)
                fun change(enabled: Boolean) {
                    val stale = readback()
                    check(Tunnel.changeProbes(session, enabled))
                    check(!Tunnel.changeProbes(session, enabled) && !Tunnel.changeCapture(session, true))
                    val command = session.commands.remove() as Command.Probes
                    val note = session.applyNetwork(command)
                    Tunnel.publish(session, stale, null, "")
                    check(state().pending === command)
                    val actual = readback()
                    check(actual.capabilities.healthProbes == (automatic && enabled))
                    Tunnel.publish(session, actual, null, note, command)
                    check(state().pending == null && state().enabled == (automatic && enabled))
                    check(state().failed == !automatic && note.isEmpty() == automatic)
                }
                change(true)
                if (automatic) { change(false); change(true) }
                Tunnel.stop(session)
                check(Tunnel.state.value.probes == null && !Tunnel.changeProbes(session, false))
                previous = session
            } finally { session.closeHandle(); Tunnel.finish(session, "") }
        }
        Log.i("ClashNextVPN", "session probes: loopback and TUN opt-in, refusal, readback, stop and new session verified")
        Log.i("ClashNextVPN", "network controls JNI: DNS modes, sniffing, guard conflict, early consumer, disarm and stale probe rejection verified")
    } finally { dir.deleteRecursively() }
}
// Only the disposable emulator receives these synthetic candidates. No implicit grant,
// selected profile, plaintext URL or network hook is passed into the installed app.
internal fun Instrumentation.publishSubscriptionCandidates(payload: ByteArray) {
    val files = SubscriptionFiles(targetContext.noBackupFilesDir)
    check(files.load().isEmpty())
    for (number in 1..2) {
        val address = "https://subscriptions.example/$number"
        val id = subscriptionId(0, address)
        val source = SubscriptionSource(id, number, 0, checkNotNull(SubscriptionKeys.seal(id, address)))
        val version = subscriptionVersion(source, if (number == 1) payload else "mode: global\n".encodeToByteArray() + payload)
        val rows = files.load()
        files.save(rows, rows + source.downloaded(version.revision, System.currentTimeMillis()), version)
    }
}
