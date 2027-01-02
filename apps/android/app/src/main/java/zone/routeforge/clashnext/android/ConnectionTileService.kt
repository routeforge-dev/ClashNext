package zone.routeforge.clashnext.android

import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

internal val VpnState.offlineLabel: String
    get() = prompt?.label ?: if (note.isNotEmpty()) "连接失败" else "未连接"

// Only a live, confirmed takeover can supply these readings. JSONObject.optBoolean also
// accepts strings, which must not turn an unknown safety state into a positive claim.
internal enum class KernelGuard(val reading: String) {
    Disconnected("未连接"), NoSnapshot("无有效快照"), Unknown("状态未确认"),
    Off("未开启"), Armed("已开启，尚未阻断"), Blocked("已阻断"),
}

internal fun kernelGuard(phase: Phase, takeover: org.json.JSONObject?): KernelGuard {
    if (phase == Phase.Offline) return KernelGuard.Disconnected
    if (takeover == null) return KernelGuard.NoSnapshot
    val enabled = takeover.opt("kill_switch") as? Boolean ?: return KernelGuard.Unknown
    val tripped = takeover.opt("kill_switch_tripped") as? Boolean ?: return KernelGuard.Unknown
    return when {
        enabled && tripped -> KernelGuard.Blocked
        enabled -> KernelGuard.Armed
        tripped -> KernelGuard.Unknown
        else -> KernelGuard.Off
    }
}

// A redacted projection shared by all three system surfaces. Never put a profile or raw error on the lock screen.
internal data class ConnectionStatus(
    val phase: Phase, val sessionId: String?, val label: String, val scope: String?, val mode: String,
    val failed: Boolean, val modeNotice: String?, val guard: KernelGuard,
    // Offline has no session ID. Include the idle period in equality even when rapid starts are conflated.
    val commandId: String? = if (phase == Phase.Offline) "${android.os.Process.getStartElapsedRealtime()}:${Tunnel.generation}" else sessionId,
) {
    val blocked: Boolean get() = guard == KernelGuard.Blocked
    val action: String get() = when (phase) {
        Phase.Offline -> if (failed) "重试" else "连接"
        Phase.Starting -> "取消"
        Phase.Live -> "断开"
        Phase.Stopping -> "断开中"
    }
    val policy: String get() = "${scope ?: "路由模式"} · ${modeTitle(mode)}"
    val summary: String get() = when {
        phase != Phase.Live -> label
        blocked -> "内核已阻断 · 含直连"
        scope == null -> "未确认 · ${modeTitle(mode)}"
        modeNotice != null -> "$modeNotice · ${modeTitle(mode)}"
        else -> policy
    }
    val tileState: Int get() = when {
        phase == Phase.Stopping -> Tile.STATE_UNAVAILABLE
        phase == Phase.Live && scope != null && !blocked -> Tile.STATE_ACTIVE
        else -> Tile.STATE_INACTIVE
    }
    val description: String get() = if (phase == Phase.Live && scope != null && !blocked) "$label，$summary" else summary
}

internal val VpnState.activeTakeover: org.json.JSONObject?
    get() = snapshot?.takeIf { phase == Phase.Live && it.opt("origin") == "live_runtime" &&
        it.opt("status") == "ok" && (it.countValue("schema_version") ?: 0L) in 2L..3L }?.optJSONObject("takeover")
        ?.takeIf { it.opt("tun_active") == true || it.opt("proxy_listening") == true }

internal fun connectionStatus(state: VpnState): ConnectionStatus {
    val takeover = state.activeTakeover
    val scope = when {
        takeover?.opt("tun_active") == true -> ENHANCED_TITLE
        takeover?.opt("proxy_listening") == true -> LOCAL_PORT_TITLE
        else -> null
    }
    val guard = kernelGuard(state.phase, if (scope != null) takeover else null)
    val label = when (state.phase) {
        Phase.Offline -> state.offlineLabel
        Phase.Starting -> "正在连接"
        Phase.Live -> when {
            guard == KernelGuard.Blocked -> "内核已阻断"
            scope == null -> "未确认"
            else -> "已连接"
        }
        Phase.Stopping -> "正在断开"
    }
    val modeNotice = if (scope == null) null else when (state.note) {
        MODE_REJECTED -> "切换失败"
        MODE_UNCONFIRMED -> "切换未确认"
        else -> null
    }
    val mode = if (scope != null) state.liveMode else null
    return ConnectionStatus(state.phase, state.sessionId, label, scope, mode ?: "未采样",
        state.phase == Phase.Offline && state.note.isNotEmpty(), modeNotice, guard)
}

// SystemUI owns the tile shape, theme and icon tint. Supply text and a confirmed toggle state only.
internal fun Tile.showConnection(status: ConnectionStatus) {
    label = "ClashNext"
    subtitle = status.summary
    contentDescription = "ClashNext，${status.description}，${status.action}"
    if (Build.VERSION.SDK_INT >= 30) stateDescription = status.label
    state = status.tileState
}

/** Quick Settings tile: shows the real connection phase and toggles it. */
class ConnectionTileService : TileService() {
    private val scope = MainScope()
    private var listening: Job? = null
    private var displayed: ConnectionStatus? = null

    override fun onStartListening() {
        super.onStartListening()
        Tunnel.expireSnapshot()
        listening?.cancel()
        listening = scope.launch {
            Tunnel.state.map(::connectionStatus).distinctUntilChanged().collect { status ->
                val tile = qsTile ?: return@collect
                tile.showConnection(status)
                tile.updateTile()
                displayed = status
            }
        }
    }

    override fun onStopListening() {
        listening?.cancel()
        listening = null
        displayed = null
        super.onStopListening()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val expected = displayed ?: return
        if (expected.phase == Phase.Stopping) return
        if (isLocked) unlockAndRun { activate(expected) } else activate(expected)
    }

    @Suppress("DEPRECATION")
    private fun activate(expected: ConnectionStatus) {
        val current = Tunnel.state.value
        if (current.phase != expected.phase || current.sessionId != expected.sessionId) return
        val intent = connectionActionIntent(this, expected) ?: return
        if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(connectionAction(this, intent))
        else startActivityAndCollapse(intent)
    }
}
