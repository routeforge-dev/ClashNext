package zone.routeforge.clashnext.android

import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.InterruptedIOException
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal class SubscriptionReview(
    val source: SubscriptionSource, val revision: String, val baseline: Profile?, val local: Boolean,
    val selections: SelectionSnapshot, val settings: SettingsSnapshot, val mode: String?, val diff: JSONObject?,
) {
    val profile get() = selections.profile
    val invalidChoices get() = mode == null
}

/** All publication and identity checks are serialized on Main. Downloads never own the
 * inspector's active profile, consent request or tunnel; only an offline review can apply. */
internal class Subscriptions(
    private val scope: CoroutineScope, private val files: SubscriptionFiles, private val preferences: RuntimePreferences,
    private val download: suspend (String) -> ByteArray = ::downloadSubscription,
) {
    var sources by mutableStateOf<List<SubscriptionSource>>(emptyList())
        private set
    var selected by mutableStateOf<String?>(null)
        private set
    var active by mutableStateOf(false)
        private set
    var ready by mutableStateOf(false)
        private set
    var busy by mutableStateOf(false)
        private set
    var fetching by mutableStateOf<String?>(null)
        private set
    var message by mutableStateOf("")
        private set
    var review by mutableStateOf<SubscriptionReview?>(null)
        private set
    var addressInput by mutableStateOf("")
    private var epoch = 0L
    private var previewGeneration = 0L
    private val sessionAddresses = mutableMapOf<String, String>()
    private val lastAttempt = mutableMapOf<String, Long>()
    private var timer: Job? = null
    private var transfer: Job? = null
    private var toCheckpoint: Profile? = null
    val editable get() = active && ready && !busy && review == null
    fun hasAddress(source: SubscriptionSource) = source.sealedAddress != null || source.id in sessionAddresses

    fun resume() {
        if (active) return
        active = true
        if (!ready && !busy) reload() else schedule()
    }

    fun pause() {
        active = false
        epoch++
        timer?.cancel()
        transfer?.cancel()
        sessionAddresses.clear()
        addressInput = ""
        review = null
    }

    fun select(source: SubscriptionSource) {
        if (busy && fetching == null || sources.none { it === source }) return
        if (selected != source.id) {
            selected = source.id
            review = null
            message = ""
            schedule()
        }
    }

    fun dismissReview() {
        previewGeneration++
        review = null
        schedule()
    }

    fun reload() {
        if (busy || review != null) return
        scope.launch {
            operation {
                sources = withContext(Dispatchers.IO) { files.load() }
                ready = true
                if (sources.none { it.id == selected }) selected = sources.firstOrNull()?.id
                message = ""
            }
        }
    }

    private suspend fun operation(source: SubscriptionSource? = null, block: suspend () -> Unit) {
        if (busy || !active || source != null && sources.none { it === source }) return
        timer?.cancel()
        busy = true
        try { block() }
        catch (e: CancellationException) { throw e }
        catch (_: SettingsConflict) { message = "订阅、配置或选择已变化，请重新读取并审阅。" }
        catch (e: SubscriptionFailure) { message = e.problem.message }
        catch (_: LinkageError) { message = "运行库不可用，未应用订阅。" }
        catch (_: Exception) { message = SubscriptionProblem.Storage.message }
        finally {
            busy = false
            fetching = null
            schedule()
        }
    }

    private suspend fun save(after: List<SubscriptionSource>, version: SubscriptionVersion? = null) {
        val before = sources
        withContext(Dispatchers.IO) { files.save(before, after, version) }
        sources = after
    }

    private suspend fun replace(source: SubscriptionSource, next: SubscriptionSource, version: SubscriptionVersion? = null) {
        check(source.id == next.id && sources.any { it === source })
        save(sources.map { if (it === source) next else it }, version)
    }

    fun add(input: String, format: Int) {
        if (!editable || format !in profileFormats.indices) return
        val address = try { subscriptionAddress(input) } catch (_: Exception) {
            message = "请输入有效的 HTTPS 域名地址，不含用户名、密码或片段。"
            return
        }
        val id = subscriptionId(format, address)
        val old = sources.find { it.id == id }
        if (old == null && sources.size >= MAX_SUBSCRIPTIONS) {
            message = "最多保存 $MAX_SUBSCRIPTIONS 个订阅。"
            return
        }
        val started = epoch
        scope.launch {
            operation {
                val encrypted = withContext(Dispatchers.IO) { SubscriptionKeys.seal(id, address) }
                if (started != epoch) return@operation
                val next = old?.copy(sealedAddress = encrypted, automatic = false,
                    problem = old.problem?.takeUnless { it == SubscriptionProblem.Address })
                    ?: SubscriptionSource(id, (sources.maxOfOrNull { it.number } ?: 0) + 1, format, encrypted)
                if (old == null) save(sources + next) else replace(old, next)
                if (started == epoch && encrypted == null) sessionAddresses[id] = address else sessionAddresses.remove(id)
                selected = id
                message = if (encrypted == null) "安全存储不可用。地址仅留在本次前台会话，离开后需重新输入。"
                    else if (old == null) "已添加${next.title}，请手动刷新。" else "已更新${old.title}的地址保护，自动更新已关闭。"
            }
        }
    }

    fun remove(source: SubscriptionSource) {
        if (!editable || selected != source.id) return
        scope.launch {
            operation(source) {
                save(sources.filterNot { it === source })
                sessionAddresses.remove(source.id)
                lastAttempt.remove(source.id)
                if (selected == source.id) selected = sources.firstOrNull()?.id
                message = "已移除${source.title}及其订阅副本。当前配置和连接未更改。"
            }
        }
    }

    fun discard(source: SubscriptionSource) {
        if (!editable || selected != source.id || source.pending == null) return
        scope.launch {
            operation(source) {
                replace(source, source.copy(pending = null))
                message = "已放弃${source.title}的候选，当前配置未改变。"
            }
        }
    }
    fun toggleAutomatic(source: SubscriptionSource) {
        if (!editable || selected != source.id || !source.automatic && !hasAddress(source)) return
        scope.launch {
            operation(source) {
                replace(source, source.copy(automatic = !source.automatic))
                message = ""
            }
        }
    }

    private fun schedule() {
        timer?.cancel()
        if (!editable) return
        val live = toCheckpoint
        if (live != null) {
            toCheckpoint = null
            val source = sources.find { it.id == live.sourceId && it.confirmed != null && it.usable != it.confirmed }
            if (source != null) {
                scope.launch {
                    operation(source) {
                        val confirmed = checkNotNull(source.confirmed)
                        if (withContext(Dispatchers.IO) { files.version(source, confirmed).bytes.contentEquals(live.bytes) })
                            replace(source, source.copy(usable = confirmed))
                    }
                }
                return
            }
        }
        val now = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        var wait = Long.MAX_VALUE
        var due: SubscriptionSource? = null
        for (source in sources) {
            if (!source.automatic || source.pending != null || source.problem == SubscriptionProblem.Address || !hasAddress(source)) continue
            val since = lastAttempt[source.id]?.let { elapsed - it } ?: Long.MAX_VALUE
            if (source.due(now) && since >= SUBSCRIPTION_INTERVAL) { due = source; break }
            val age = minOf(since, (now - source.attempted).coerceAtLeast(0))
            wait = minOf(wait, SUBSCRIPTION_INTERVAL - age)
        }
        if (due != null) refresh(due)
        else if (wait != Long.MAX_VALUE) timer = scope.launch { delay(wait.coerceAtLeast(1000L)); schedule() }
    }

    fun connected(session: Session) {
        if (session === Tunnel.session && Tunnel.state.value.phase == Phase.Live && session.startupNetwork != null) {
            toCheckpoint = session.profile
            schedule()
        }
    }

    fun refresh(source: SubscriptionSource) {
        if (!editable || !hasAddress(source) || sources.none { it === source }) return
        val started = epoch
        scope.launch {
            operation(source) {
                fetching = source.id
                message = ""
                val now = System.currentTimeMillis()
                lastAttempt[source.id] = SystemClock.elapsedRealtime()
                val memory = sessionAddresses[source.id]
                val result = try {
                    val address = withContext(Dispatchers.IO) {
                        try {
                            val address = memory ?: SubscriptionKeys.open(source.id, checkNotNull(source.sealedAddress))
                            check(subscriptionId(source.format, address) == source.id)
                            subscriptionAddress(address)
                        } catch (_: Exception) { throw SubscriptionFailure(SubscriptionProblem.Address) }
                    }
                    if (started != epoch) return@operation
                    // Cancel only the HTTP call on pause, never an atomic index commit or
                    // its in-memory publication. A late cancelled result cannot be staged.
                    val bytes = supervisorScope {
                        val request = async { download(address) }
                        transfer = request
                        try { request.await() } finally { transfer = null }
                    }
                    withContext(Dispatchers.Default) { subscriptionVersion(source, bytes) }
                } catch (e: CancellationException) { throw e }
                catch (e: IOException) {
                    val problem = when (e) {
                        is SubscriptionFailure -> e.problem
                        is InterruptedIOException -> SubscriptionProblem.Timeout
                        else -> SubscriptionProblem.Network
                    }
                    if (started == epoch) replace(source, source.copy(attempted = now, problem = problem))
                    return@operation
                }
                if (started == epoch) replace(source, source.downloaded(result.revision, now), result)
            }
        }
    }

    // The null bound-port in the JNI validator prevents opening a listener. No TUN or
    // consent is created. A failed saved selection is never retried without the pins.
    private fun validate(profile: Profile, local: Boolean): RuntimeProfile {
        val runtime = preferences.compose(profile, vpn = !local)
        if (!local && !runtime.dnsEnabled) throw SubscriptionFailure(SubscriptionProblem.Runtime)
        if (!NativeProfile.validateSubscription(runtime.format, runtime.bytes, runtime.dnsEnabled, runtime.selections.data)) {
            if (!runtime.selections.members.isNullOrEmpty()) throw SelectionFailure()
            throw SubscriptionFailure(SubscriptionProblem.Runtime)
        }
        return runtime
    }

    private suspend fun reviewing(source: SubscriptionSource, block: suspend () -> Unit) = operation(source) {
        message = ""
        try { block() }
        catch (e: CancellationException) { throw e }
        catch (_: LanAccessRequired) { rejectRuntime(source, LAN_WARNING) }
        catch (failure: VpnRouteRequired) { rejectRuntime(source, failure.warning) }
        catch (failure: LossyConversion) { rejectRuntime(source, settingsFailureNote(failure)) }
        catch (failure: SubscriptionFailure) {
            replace(source, source.copy(problem = failure.problem))
            message = failure.problem.message
        }
        catch (_: SelectionFailure) {
            replace(source, source.copy(problem = SubscriptionProblem.Choices))
            message = SubscriptionProblem.Choices.message
        }
    }

    private suspend fun rejectRuntime(source: SubscriptionSource, note: String) {
        replace(source, source.copy(problem = SubscriptionProblem.Runtime))
        message = note
    }
    suspend fun preview(source: SubscriptionSource, revision: String, baseline: Profile?, local: Boolean) {
        if (!editable || selected != source.id || revision !in source.revisions) return
        val generation = ++previewGeneration
        val started = epoch
        reviewing(source) {
            val result = withContext(Dispatchers.IO) {
                val next = files.version(source, revision)
                val settings = preferences.snapshot()
                val runtime = try { validate(next, local) } catch (_: SelectionFailure) { null }
                val selections = runtime?.selections ?: preferences.selections(next)
                val diff = baseline?.let { NativeProfile.diff(it.format, it.bytes, next.format, next.bytes).contract(2, "offline_profile") }
                SubscriptionReview(source, revision, baseline, local, selections, settings, runtime?.mode, diff)
            }
            if (started != epoch || generation != previewGeneration || selected != source.id || Tunnel.session != null) return@reviewing
            if (result.invalidChoices && source.problem != SubscriptionProblem.Choices) {
                val marked = source.copy(problem = SubscriptionProblem.Choices)
                replace(source, marked)
                if (started == epoch && generation == previewGeneration) review = SubscriptionReview(marked, revision, baseline, local, result.selections,
                    result.settings, null, result.diff)
            } else review = result
        }
    }

    suspend fun confirm(edit: SubscriptionReview, clear: Boolean, stillOffline: () -> Boolean): Profile? {
        if (edit !== review || selected != edit.source.id || clear != edit.invalidChoices || busy) return null
        val started = epoch
        val source = edit.source
        review = null
        var accepted: Profile? = null
        reviewing(source) {
            val next = edit.profile
            withContext(Dispatchers.IO) {
                if (!files.version(source, edit.revision).bytes.contentEquals(next.bytes) ||
                    !edit.selections.matches(preferences.selections(next)) || preferences.snapshot(edit.settings) !== edit.settings)
                    throw SettingsConflict()
                if (!clear) {
                    val runtime = validate(next, edit.local)
                    if (runtime.mode != edit.mode || !edit.selections.matches(runtime.selections)) throw SettingsConflict()
                }
            }
            if (started != epoch || selected != source.id || !stillOffline()) throw SettingsConflict()
            if (clear) {
                withContext(Dispatchers.IO) {
                    preferences.commitSelection(next, edit.selections, null) {
                        if (Tunnel.session != null || Tunnel.state.value.phase != Phase.Offline) throw SettingsConflict()
                        null
                    }
                }
                replace(source, source.copy(problem = null))
                message = "已清除${source.title}的策略选择，配置未更改。请重新审阅。"
            } else {
                replace(source, source.applying(edit.revision))
                if (!stillOffline()) throw SettingsConflict()
                accepted = next
                message = "已切换至${source.title}，尚未连接。"
            }
        }
        return accepted
    }
}
