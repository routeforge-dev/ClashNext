package zone.routeforge.clashnext.android

import android.app.Activity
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
private const val CANCEL = "zone.routeforge.clashnext.android.widget.CANCEL"

internal data class WidgetReading(val status: ConnectionStatus, val exit: String)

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
    val status = connectionStatus(state)
    val exit = if (status.scope != null) state.snapshot?.let(::observedExit) else null
    return WidgetReading(status, exit ?: MISSING)
}

internal fun connectionWidgetViews(context: Context, reading: WidgetReading): RemoteViews {
    val status = reading.status
    val action = when (status.phase) {
        Phase.Offline -> CONNECT
        Phase.Starting -> CANCEL
        Phase.Live -> DISCONNECT
        Phase.Stopping -> null
    }
    val click = action?.let {
        val intent = Intent(context, ConnectionWidgetActivity::class.java).setAction(it)
            .setIdentifier(status.sessionId).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        PendingIntent.getActivity(context, 72, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }
    val detail = when {
        status.failed -> "请打开应用查看原因"
        status.modeRejected -> "模式切换未生效"
        else -> "出口样本  ${reading.exit}"
    }
    return RemoteViews(context.packageName, R.layout.widget_connection).apply {
        setTextViewText(R.id.widget_state, status.label)
        setTextViewText(R.id.widget_policy, status.policy)
        setTextViewText(R.id.widget_exit, detail)
        setContentDescription(R.id.widget_details, "${status.policy}，$detail，打开路由模式")
        setOnClickPendingIntent(R.id.widget_details, openRouting(context))
        setTextViewText(R.id.widget_action, status.action)
        setContentDescription(R.id.widget_action, "ClashNext，${status.label}，${status.action}")
        setBoolean(R.id.widget_action, "setEnabled", click != null)
        setOnClickPendingIntent(R.id.widget_action, click)
    }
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
                manager.updateAppWidget(targets, connectionWidgetViews(context, reading))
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
                CANCEL -> Phase.Starting
                DISCONNECT -> Phase.Live
                else -> return
            }
            requestConnection(this, expected, intent.identifier) { startActivity(mainScreen(this)) }
        } finally {
            ConnectionWidget.render(applicationContext, widgetReading(Tunnel.state.value))
            finish()
        }
    }
}
