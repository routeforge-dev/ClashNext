package zone.routeforge.clashnext.android

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.InetAddresses
import android.os.Bundle
import android.util.Log
import android.view.View
import android.widget.RemoteViews
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import org.json.JSONObject

private const val MISSING = "未采样"
private const val CONNECT = "zone.routeforge.clashnext.android.widget.CONNECT"
private const val DISCONNECT = "zone.routeforge.clashnext.android.widget.DISCONNECT"
private const val CANCEL = "zone.routeforge.clashnext.android.widget.CANCEL"

internal data class WidgetReading(val status: ConnectionStatus, val exit: String, val up: Long?, val down: Long?)

// One current connection's observed exit is a sample, not a global route.
private fun observedExit(snapshot: JSONObject): String? {
    val connections = snapshot.optJSONArray("connections") ?: return null
    for (i in 0 until connections.length()) {
        val observation = connections.optJSONObject(i)?.optJSONObject("exit_observation") ?: continue
        val ip = (observation.opt("exit_ip") as? String)?.trim() ?: continue
        if ((observation.countValue("observed_unix_ms") ?: 0L) == 0L || !InetAddresses.isNumericAddress(ip)) continue
        // RemoteViews and their accessibility text are cached by the launcher. Never send it the IP.
        val country = observation.opt("country_code") as? String
        if (country != null && country.length == 2 && country.all { it in 'A'..'Z' }) return country
        return if (':' in ip) "IPv6" else "IPv4"
    }
    return null
}

internal fun widgetReading(state: VpnState): WidgetReading {
    val status = connectionStatus(state)
    val snapshot = if (status.scope != null && !status.blocked) state.snapshot else null
    val traffic = snapshot?.optJSONObject("traffic")
    return WidgetReading(status, snapshot?.let(::observedExit) ?: MISSING,
        traffic?.countValue("up_bps"), traffic?.countValue("down_bps"))
}

// The only command destination is a private activity. The action and session are part of the
// PendingIntent's identity, so a stale cancel cannot become a disconnect after a new snapshot.
internal fun connectionActionIntent(context: Context, status: ConnectionStatus): Intent? {
    val action = when (status.phase) {
        Phase.Offline -> CONNECT
        Phase.Starting -> CANCEL
        Phase.Live -> DISCONNECT
        Phase.Stopping -> return null
    }
    return Intent(context, ConnectionWidgetActivity::class.java).setAction(action)
        .setIdentifier(status.commandId).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
}

internal fun connectionAction(context: Context, intent: Intent): PendingIntent =
    PendingIntent.getActivity(context, 72, intent, PendingIntent.FLAG_IMMUTABLE)

internal fun connectionWidgetViews(context: Context, reading: WidgetReading): RemoteViews {
    val status = reading.status
    val click = connectionActionIntent(context, status)?.let { connectionAction(context, it) }
    val detail = when {
        status.failed -> "打开首页查看原因"
        status.blocked -> "排障后手动重置"
        status.modeNotice != null -> "模式${status.modeNotice}"
        else -> "出口样本  ${reading.exit}"
    }
    val up = reading.up?.let { "${byteLabel(it)}/s" } ?: MISSING
    val down = reading.down?.let { "${byteLabel(it)}/s" } ?: MISSING
    return RemoteViews(context.packageName, R.layout.widget_connection).apply {
        setTextViewText(R.id.widget_state, status.label)
        setContentDescription(R.id.widget_home, "ClashNext，${status.label}，打开首页")
        setOnClickPendingIntent(R.id.widget_home, openConnection(context))
        setTextViewText(R.id.widget_policy, status.policy)
        setTextViewText(R.id.widget_exit, detail)
        setTextViewText(R.id.widget_up, "↑ $up")
        setTextViewText(R.id.widget_down, "↓ $down")
        setTextColor(R.id.widget_policy, context.getColor(if (status.mode == MISSING) R.color.widget_ink else R.color.widget_policy_ink))
        setTextColor(R.id.widget_exit, context.getColor(if (reading.exit == MISSING || status.modeNotice != null)
            R.color.widget_quiet else R.color.widget_trace_ink))
        setTextColor(R.id.widget_up, context.getColor(if (reading.up == null) R.color.widget_quiet else R.color.widget_upload))
        setTextColor(R.id.widget_down, context.getColor(if (reading.down == null) R.color.widget_quiet else R.color.widget_download))
        setViewVisibility(R.id.widget_up_key, if (reading.up == null) View.INVISIBLE else View.VISIBLE)
        setViewVisibility(R.id.widget_down_key, if (reading.down == null) View.INVISIBLE else View.VISIBLE)
        setContentDescription(R.id.widget_details, "${status.policy}，$detail，上传 $up，下载 $down，打开路由模式")
        setOnClickPendingIntent(R.id.widget_details, openRouting(context))
        setTextViewText(R.id.widget_action, status.action)
        setContentDescription(R.id.widget_action, "ClashNext，${status.label}，${status.action}")
        setBoolean(R.id.widget_action, "setEnabled", click != null)
        setOnClickPendingIntent(R.id.widget_action, click)
    }
}

/** Home-screen widget: real phase, routing mode and one observed exit sample. */
class ConnectionWidget : AppWidgetProvider() {
    override fun onEnabled(context: Context) {
        (context.applicationContext as ConnectionApp).watchWidgets(true)
    }

    override fun onDisabled(context: Context) {
        (context.applicationContext as ConnectionApp).watchWidgets(false)
    }

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        (context.applicationContext as ConnectionApp).watchWidgets(true)
        Tunnel.expireSnapshot()
        render(context, widgetReading(Tunnel.state.value), appWidgetIds)
    }

    companion object {
        internal fun installed(context: Context): Boolean = try {
            val manager = context.getSystemService(AppWidgetManager::class.java)
            manager != null && manager.getAppWidgetIds(ComponentName(context, ConnectionWidget::class.java)).isNotEmpty()
        } catch (_: RuntimeException) {
            Log.w("ConnectionWidget", "Launcher unavailable")
            false
        }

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

/** Private, translucent host for session-bound widget, notification and tile commands. */
class ConnectionWidgetActivity : ComponentActivity() {
    private var handled = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Never replay a connection command on restoration.
        if (savedInstanceState != null) {
            handled = true
            finish()
        }
    }

    override fun onPostResume() {
        super.onPostResume()
        if (handled) return
        handled = true
        when (intent.action) {
            OPEN_CONNECTION, OPEN_ROUTING -> {
                startActivity(mainScreen(this).setAction(intent.action))
                finish()
            }
            CONNECT -> perform(Phase.Offline)
            CANCEL -> perform(Phase.Starting)
            DISCONNECT -> confirmDisconnect()
            else -> finish()
        }
    }

    private fun confirmDisconnect() {
        val id = intent.identifier ?: return finish()
        val current = Tunnel.session ?: return finish()
        fun stale(state: VpnState) = state.phase != Phase.Live || state.sessionId != id
        if (current.id != id || stale(Tunnel.state.value)) return finish()
        val local = current.local
        val theme = getSharedPreferences("appearance", MODE_PRIVATE).getString("theme", "跟随系统")
        setContent {
            // Rate samples must not rebuild an in-progress press. A phase or
            // session change still dismisses the dialog; perform rechecks both.
            LaunchedEffect(id) {
                Tunnel.state.first { stale(it) }
                finish()
            }
            EndfieldTheme(theme == "深色" || (theme == "跟随系统" && isSystemInDarkTheme())) {
                DisconnectConfirmation(local, dismiss = { finish() }) { perform(Phase.Live) }
            }
        }
    }

    private fun perform(expected: Phase) {
        lifecycleScope.launch {
            try {
                val current = connectionStatus(Tunnel.state.value)
                if (current.phase != expected) return@launch
                if (current.commandId != intent.identifier) {
                    // A launcher may restore an old widget after process death. Navigate, never replay it.
                    if (expected == Phase.Offline) startActivity(mainScreen(this@ConnectionWidgetActivity))
                    return@launch
                }
                requestConnection(this@ConnectionWidgetActivity, expected, current.sessionId) {
                    startActivity(mainScreen(this@ConnectionWidgetActivity))
                }
            } finally {
                ConnectionWidget.render(applicationContext, widgetReading(Tunnel.state.value))
                finish()
            }
        }
    }
}
