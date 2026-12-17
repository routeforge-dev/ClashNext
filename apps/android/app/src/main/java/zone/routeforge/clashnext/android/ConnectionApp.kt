package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Application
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
    internal fun selectedBytes(): ByteArray? {
        val activity = current?.get() ?: return null
        if (activity.isFinishing || activity.isDestroyed || activity.isChangingConfigurations) return null
        val inspector = ViewModelProvider(activity)[ProfileInspector::class.java]
        if (inspector.localOnly) return null
        return inspector.connectableProfile?.bytes
            ?.takeIf { it.isNotEmpty() }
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

internal fun mainScreen(context: Context): Intent =
    Intent.makeMainActivity(ComponentName(context, MainActivity::class.java))
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or
            Intent.FLAG_ACTIVITY_CLEAR_TOP)

/**
 * Connect or disconnect from a tile or widget. A stale click (phase changed since the UI was
 * drawn) does nothing. Without VPN permission or an in-memory profile, open the app instead.
 */
internal fun requestConnection(context: Context, expected: Phase, openApp: () -> Unit) {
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
            val bytes = try {
                if (VpnService.prepare(context) == null) {
                    (context.applicationContext as? ConnectionApp)?.selectedBytes()
                } else null
            } catch (_: RuntimeException) { null }
            if (bytes == null) return openApp()
            val session = Tunnel.begin(bytes) ?: return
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
