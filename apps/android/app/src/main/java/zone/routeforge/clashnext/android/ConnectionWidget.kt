package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.KeyguardManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.InetAddresses
import android.os.Bundle
import android.util.Log
import android.widget.RemoteViews
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.json.JSONObject

private const val MISSING = "未采样"
private const val CONNECT = "zone.routeforge.clashnext.android.widget.CONNECT"
private const val DISCONNECT = "zone.routeforge.clashnext.android.widget.DISCONNECT"

internal data class WidgetReading(val phase: Phase, val mode: String, val exit: String, val scope: String? = null)

// One current connection's observed exit is a sample, not a global route.
private fun observedExit(snapshot: JSONObject): String? {
    val connections = snapshot.optJSONArray("connections") ?: return null
    val nodes = snapshot.optJSONObject("nodes") ?: return null
    for (i in 0 until connections.length()) {
        val node = connections.optJSONObject(i)?.optJSONArray("chains")?.opt(0) as? String ?: continue
        val observation = nodes.optJSONObject(node)?.optJSONObject("exit_observation") ?: continue
        val ip = (observation.opt("exit_ip") as? String)?.trim() ?: continue
        if (observation.optLong("observed_unix_ms", 0L) > 0L && InetAddresses.isNumericAddress(ip)) return ip
    }
    return null
}

internal fun widgetReading(state: VpnState): WidgetReading {
    val snapshot = state.snapshot?.takeIf { state.phase == Phase.Live }
    val mode = state.liveMode
    val takeover = snapshot?.optJSONObject("takeover")
    val scope = when {
        takeover?.optBoolean("tun_active") == true -> "增强模式"
        takeover?.optBoolean("proxy_listening") == true -> "本地端口"
        else -> null
    }
    return WidgetReading(state.phase, mode ?: MISSING, snapshot?.let(::observedExit) ?: MISSING, scope)
}

/** Home-screen widget: real phase, routing mode and one observed exit sample. */
class ConnectionWidget : AppWidgetProvider() {
    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        render(context, widgetReading(Tunnel.state.value), appWidgetIds)
    }

    companion object {
        internal fun render(context: Context, reading: WidgetReading, ids: IntArray? = null) {
            try {
                val manager = context.getSystemService(AppWidgetManager::class.java) ?: return
                val targets = ids ?: manager.getAppWidgetIds(ComponentName(context, ConnectionWidget::class.java))
                if (targets.isEmpty()) return
                val live = reading.phase == Phase.Live
                val enabled = live || reading.phase == Phase.Offline
                val label = when (reading.phase) {
                    Phase.Live -> "断开"
                    Phase.Offline -> "连接"
                    Phase.Starting -> "连接中"
                    Phase.Stopping -> "断开中"
                }
                val click = Intent(context, ConnectionWidgetActivity::class.java)
                    .setAction(if (!enabled) null else if (live) DISCONNECT else CONNECT)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                val action = PendingIntent.getActivity(context, 72, click,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                val views = RemoteViews(context.packageName, R.layout.widget_connection).apply {
                    setTextViewText(R.id.widget_state, tileLabel(reading.phase))
                    val scope = reading.scope ?: "出站模式"
                    setTextViewText(R.id.widget_policy, "$scope / ${reading.mode}")
                    setContentDescription(R.id.widget_policy, "$scope / ${reading.mode}，打开路由模式")
                    setOnClickPendingIntent(R.id.widget_policy, openRouting(context))
                    setTextViewText(R.id.widget_exit, "出口样本  ${reading.exit}")
                    setTextViewText(R.id.widget_action, label)
                    setBoolean(R.id.widget_action, "setEnabled", enabled)
                    setOnClickPendingIntent(R.id.widget_action, action)
                }
                manager.updateAppWidget(targets, views)
            } catch (_: RuntimeException) {
                // A failed launcher update must not interrupt the tunnel or the collector.
                Log.w("ConnectionWidget", "Widget update unavailable")
            }
        }
    }
}

/** Transparent trampoline so a widget click can check the lock state and VPN permission. */
class ConnectionWidgetActivity : Activity() {
    private var handled = false
    private val scope = MainScope()

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            handled = true
            finish()
        }
    }

    override fun onPostResume() {
        super.onPostResume()
        if (handled) return
        handled = true
        scope.launch { handleClick() }
    }

    private suspend fun handleClick() {
        try {
            val expected = when (intent.action) {
                CONNECT -> Phase.Offline
                DISCONNECT -> Phase.Live
                else -> return
            }
            if (getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false) {
                startActivity(mainScreen(this))
            } else {
                requestConnection(this, expected) { startActivity(mainScreen(this)) }
            }
        } finally {
            ConnectionWidget.render(applicationContext, widgetReading(Tunnel.state.value))
            finish()
        }
    }
}
