package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.lifecycle.ViewModelProvider
import java.lang.ref.WeakReference
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/** Tracks the live MainActivity so the tile and widget can reuse its in-memory profile. */
class ConnectionApp : Application(), Application.ActivityLifecycleCallbacks {
    private val widgetScope = MainScope()
    private var current: WeakReference<MainActivity>? = null

    override fun onCreate() {
        super.onCreate()
        registerActivityLifecycleCallbacks(this)
        widgetScope.launch {
            Tunnel.state.map { widgetReading(it) }.distinctUntilChanged().collect { reading ->
                ConnectionWidget.render(this@ConnectionApp, reading)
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

internal fun mainScreen(context: Context): Intent =
    Intent.makeMainActivity(ComponentName(context, MainActivity::class.java))
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or
            Intent.FLAG_ACTIVITY_CLEAR_TOP)

internal fun openRouting(context: Context): PendingIntent = PendingIntent.getActivity(context, 73,
    mainScreen(context).setAction(OPEN_ROUTING), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

/**
 * Connect or disconnect from a tile or widget. A stale click (phase changed since the UI was
 * drawn) does nothing. Without VPN permission or an in-memory profile, open the app instead.
 */
internal suspend fun requestConnection(context: Context, expected: Phase, openApp: () -> Unit) {
    if (Tunnel.state.value.phase != expected) return
    val service = Intent(context, InstrumentVpnService::class.java)
    when (expected) {
        Phase.Live -> {
            val active = Tunnel.session
            if (active != null && active.local) { Tunnel.stop(active); return }
            val sent = try {
                context.startService(service.setAction(InstrumentVpnService.STOP)) != null
            } catch (_: RuntimeException) { false }
            if (!sent) openApp()
        }
        Phase.Offline -> {
            val profile = (context.applicationContext as? ConnectionApp)?.selectedProfile() ?: return openApp()
            // The device may have locked during the off-main profile check.
            if (context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false) return openApp()
            val approved = try { VpnService.prepare(context) == null } catch (_: RuntimeException) { false }
            if (!approved) return openApp()
            val session = Tunnel.begin(profile) ?: return
            val sent = try {
                context.startForegroundService(service.setAction(InstrumentVpnService.START)) != null
            } catch (_: RuntimeException) { false }
            if (!sent) {
                Tunnel.finish(session, "VPN could not start.")
                openApp()
            }
        }
        Phase.Starting, Phase.Stopping -> Unit
    }
}
