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

internal fun tileLabel(phase: Phase): String = when (phase) {
    Phase.Offline -> "未连接"
    Phase.Starting -> "正在连接"
    Phase.Live -> "已连接"
    Phase.Stopping -> "正在断开"
}

internal fun tileStatus(state: VpnState): String {
    if (state.phase != Phase.Live) return tileLabel(state.phase)
    val takeover = state.snapshot?.optJSONObject("takeover")
    val scope = when {
        takeover?.optBoolean("tun_active") == true -> "增强模式"
        takeover?.optBoolean("proxy_listening") == true -> "本地端口"
        else -> tileLabel(state.phase)
    }
    return "$scope / ${state.liveMode ?: "未采样"}"
}

/** Quick Settings tile: shows the real connection phase and toggles it. */
class ConnectionTileService : TileService() {
    private val scope = MainScope()
    private var listening: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        listening?.cancel()
        listening = scope.launch {
            Tunnel.state.map { it.phase to tileStatus(it) }.distinctUntilChanged().collect { (phase, status) ->
                val tile = qsTile ?: return@collect
                tile.label = "ClashNext"
                if (Build.VERSION.SDK_INT >= 29) tile.subtitle = status
                tile.contentDescription = "ClashNext，$status"
                if (Build.VERSION.SDK_INT >= 30) tile.stateDescription = status
                tile.state = when (phase) {
                    Phase.Live -> Tile.STATE_ACTIVE
                    Phase.Offline -> Tile.STATE_INACTIVE
                    Phase.Starting, Phase.Stopping -> Tile.STATE_UNAVAILABLE
                }
                tile.updateTile()
            }
        }
    }

    override fun onStopListening() {
        listening?.cancel()
        listening = null
        super.onStopListening()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val expected = Tunnel.state.value.phase
        fun connect() {
            scope.launch { requestConnection(this@ConnectionTileService, expected, ::showApp) }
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
