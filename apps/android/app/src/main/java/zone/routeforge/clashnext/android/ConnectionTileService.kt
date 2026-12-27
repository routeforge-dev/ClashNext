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

// A redacted projection shared by all three system surfaces. Never put a profile or raw error on the lock screen.
internal data class ConnectionStatus(
    val phase: Phase, val sessionId: String?, val label: String, val scope: String?, val mode: String,
    val failed: Boolean, val modeNotice: String?,
    // Offline has no session ID. Include the idle period in equality even when rapid starts are conflated.
    val commandId: String? = if (phase == Phase.Offline) "${android.os.Process.getStartElapsedRealtime()}:${Tunnel.generation}" else sessionId,
) {
    val action: String get() = when (phase) {
        Phase.Offline -> if (failed) "重试" else "连接"
        Phase.Starting -> "取消"
        Phase.Live -> "断开"
        Phase.Stopping -> "断开中"
    }
    val policy: String get() = "${scope ?: "路由模式"} · ${modeTitle(mode)}"
    val summary: String get() = when {
        phase != Phase.Live -> label
        modeNotice != null -> "$modeNotice · ${modeTitle(mode)}"
        scope == null -> "未确认 · ${modeTitle(mode)}"
        else -> policy
    }
    val tileState: Int get() = when {
        phase == Phase.Stopping -> Tile.STATE_UNAVAILABLE
        phase == Phase.Live && scope != null -> Tile.STATE_ACTIVE
        else -> Tile.STATE_INACTIVE
    }
    val description: String get() = if (phase == Phase.Live && scope != null) "$label，$summary" else summary
}

internal fun connectionStatus(state: VpnState): ConnectionStatus {
    val takeover = if (state.phase == Phase.Live) state.snapshot?.optJSONObject("takeover") else null
    val scope = when {
        takeover?.opt("tun_active") == true -> ENHANCED_TITLE
        takeover?.opt("proxy_listening") == true -> LOCAL_PORT_TITLE
        else -> null
    }
    val label = when (state.phase) {
        Phase.Offline -> state.offlineLabel
        Phase.Starting -> "正在连接"
        Phase.Live -> if (scope == null) "未确认" else "已连接"
        Phase.Stopping -> "正在断开"
    }
    val modeNotice = if (state.phase != Phase.Live) null else when (state.note) {
        MODE_REJECTED -> "切换失败"
        MODE_UNCONFIRMED -> "切换未确认"
        else -> null
    }
    return ConnectionStatus(state.phase, state.sessionId, label, scope, state.liveMode ?: "未采样",
        state.phase == Phase.Offline && state.note.isNotEmpty(), modeNotice)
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
