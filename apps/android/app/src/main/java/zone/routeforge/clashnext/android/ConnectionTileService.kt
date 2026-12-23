package zone.routeforge.clashnext.android

import android.app.PendingIntent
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
    val failed: Boolean, val modeRejected: Boolean,
) {
    val action: String get() = when (phase) {
        Phase.Offline -> if (failed) "重试" else "连接"
        Phase.Starting -> "取消"
        Phase.Live -> "断开"
        Phase.Stopping -> "断开中"
    }
    val policy: String get() = "${scope ?: "出站模式"} / $mode"
    val summary: String get() = when {
        phase != Phase.Live -> label
        modeRejected -> "切换失败 / $mode"
        scope == null -> "未确认 / $mode"
        else -> policy
    }
}

internal fun connectionStatus(state: VpnState): ConnectionStatus {
    val takeover = if (state.phase == Phase.Live) state.snapshot?.optJSONObject("takeover") else null
    val scope = when {
        takeover?.opt("tun_active") == true -> "增强模式"
        takeover?.opt("proxy_listening") == true -> "本地端口"
        else -> null
    }
    val label = when (state.phase) {
        Phase.Offline -> state.offlineLabel
        Phase.Starting -> "正在连接"
        Phase.Live -> if (scope == null) "未确认" else "已连接"
        Phase.Stopping -> "正在断开"
    }
    return ConnectionStatus(state.phase, state.sessionId, label, scope, state.liveMode ?: "未采样",
        state.phase == Phase.Offline && state.note.isNotEmpty(),
        state.phase == Phase.Live && (state.note == MODE_REJECTED || state.note == MODE_UNCONFIRMED))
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
                val summary = status.summary
                tile.label = "ClashNext"
                tile.subtitle = summary
                tile.contentDescription = "ClashNext，$summary，${status.action}"
                if (Build.VERSION.SDK_INT >= 30) tile.stateDescription = status.label
                tile.state = when {
                    status.phase == Phase.Stopping -> Tile.STATE_UNAVAILABLE
                    status.phase == Phase.Live && status.scope != null -> Tile.STATE_ACTIVE
                    else -> Tile.STATE_INACTIVE
                }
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
        fun connect() {
            scope.launch { requestConnection(this@ConnectionTileService, expected.phase, expected.sessionId, ::showApp) }
        }
        if (isLocked) unlockAndRun { connect() } else connect()
    }

    @Suppress("DEPRECATION")
    private fun showApp() {
        val open = mainScreen(this)
        if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(this, 71, open,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            startActivityAndCollapse(pending)
        } else {
            startActivityAndCollapse(open)
        }
    }
}
