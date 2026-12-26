package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.lifecycle.ViewModelProvider
import java.lang.ref.WeakReference
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/** Tracks the live MainActivity so the tile and widget can reuse its in-memory profile. */
class ConnectionApp : Application(), Application.ActivityLifecycleCallbacks {
    private val widgetScope = MainScope()
    private var widgetUpdates: Job? = null
    private var current: WeakReference<MainActivity>? = null

    override fun onCreate() {
        super.onCreate()
        registerActivityLifecycleCallbacks(this)
        widgetScope.launch {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.cancel(CONNECTION_FEEDBACK_ID)
            Tunnel.state.map { it.sessionId }.distinctUntilChanged().collect { session ->
                if (session != null) manager?.cancel(CONNECTION_FEEDBACK_ID)
            }
        }
        // Also restore observation after the system recreates the process without an APPWIDGET_UPDATE.
        if (ConnectionWidget.installed(this)) watchWidgets(true)
    }

    internal fun watchWidgets(enabled: Boolean) {
        if (!enabled) {
            widgetUpdates?.cancel()
            widgetUpdates = null
        } else if (widgetUpdates == null) {
            widgetUpdates = widgetScope.launch {
                Tunnel.state.map(::widgetReading).distinctUntilChanged().collect { reading ->
                    ConnectionWidget.render(this@ConnectionApp, reading)
                }
            }
        }
    }

    // Main thread only; same owner and default key as `by viewModels()` in MainActivity.
    internal suspend fun selectedProfile(): Profile? {
        val activity = current?.get() ?: return null
        if (activity.isFinishing || activity.isDestroyed || activity.isChangingConfigurations) return null
        val inspector = ViewModelProvider(activity)[ProfileInspector::class.java]
        val profile = inspector.preflightVpn() ?: return null
        return profile.takeIf { it.bytes.isNotEmpty() && current?.get() === activity &&
            !activity.isFinishing && !activity.isDestroyed && !activity.isChangingConfigurations }
    }

    override fun onActivityResumed(activity: Activity) {
        if (activity is MainActivity) current = WeakReference(activity)
    }

    override fun onActivityDestroyed(activity: Activity) {
        if (current?.get() === activity) current = null
    }

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
    override fun onActivityStarted(activity: Activity) = Unit
    override fun onActivityPaused(activity: Activity) = Unit
    override fun onActivityStopped(activity: Activity) = Unit
    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
}

// The tile's settings action and our immutable shortcuts only navigate. No mode or consent extras.
internal const val OPEN_ROUTING = "android.service.quicksettings.action.QS_TILE_PREFERENCES"
internal const val OPEN_CONNECTION = "zone.routeforge.clashnext.android.OPEN_CONNECTION"

internal fun mainScreen(context: Context): Intent =
    Intent.makeMainActivity(ComponentName(context, MainActivity::class.java))
        .setAction(OPEN_CONNECTION)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or
            Intent.FLAG_ACTIVITY_CLEAR_TOP)

internal fun openConnection(context: Context): PendingIntent = PendingIntent.getActivity(context, 0,
    mainScreen(context), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

internal fun openRouting(context: Context): PendingIntent = PendingIntent.getActivity(context, 73,
    mainScreen(context).setAction(OPEN_ROUTING), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

/**
 * Connect or disconnect from a tile or widget. A stale click (phase changed since the UI was
 * drawn) does nothing. Without VPN permission or an in-memory profile, open the app instead.
 */
internal suspend fun requestConnection(context: Context, expected: Phase, sessionId: String?, openApp: () -> Unit) {
    val current = Tunnel.state.value
    if (current.phase != expected || current.sessionId != sessionId) return
    if (context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false) return openApp()
    when (expected) {
        Phase.Live, Phase.Starting -> Tunnel.stopFromShortcut(expected, sessionId)
        Phase.Offline -> {
            val generation = Tunnel.generation
            val profile = (context.applicationContext as ConnectionApp).selectedProfile()
            // Another session can start and finish while preflight is off the main thread.
            if (Tunnel.generation != generation || Tunnel.state.value.phase != Phase.Offline) return
            if (profile == null) {
                // Keep a more specific preflight rejection, if any.
                if (Tunnel.state.value.note.isEmpty()) Tunnel.prompt(ConnectionPrompt.Review)
                return openApp()
            }
            // The device may have locked during the off-main profile check.
            if (context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false) return openApp()
            val approved = try { VpnService.prepare(context) == null } catch (_: RuntimeException) {
                Tunnel.reject("无法检查 VPN 授权，请在应用中重试。")
                return openApp()
            }
            if (!approved) {
                Tunnel.prompt(ConnectionPrompt.Permission)
                return openApp()
            }
            if (!startVpn(context, profile)) openApp()
        }
        Phase.Stopping -> Unit
    }
}

internal fun startVpn(context: Context, profile: Profile): Boolean {
    val session = Tunnel.begin(profile) ?: return false
    val start = Intent(context, InstrumentVpnService::class.java).setAction(InstrumentVpnService.START)
        .setIdentifier(session.id)
    val sent = try { context.startForegroundService(start) != null } catch (_: RuntimeException) { false }
    if (!sent) Tunnel.finish(session, "无法启动 VPN 服务，请在应用中重试。")
    return sent
}
