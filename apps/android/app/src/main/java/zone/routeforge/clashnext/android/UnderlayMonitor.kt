package zone.routeforge.clashnext.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkCapabilities.*
import android.net.NetworkRequest
import android.os.Build
import java.net.Inet4Address
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

private val transports = mapOf(TRANSPORT_WIFI to "wifi", TRANSPORT_ETHERNET to "wired",
    TRANSPORT_CELLULAR to "cellular")

internal fun underlayKind(hasTransport: (Int) -> Boolean): String? {
    if (hasTransport(TRANSPORT_VPN)) return null
    return transports.keys.singleOrNull(hasTransport)?.let { transports[it] }
}

private fun NetworkCapabilities.physicalKind(): String? =
    if (hasCapability(NET_CAPABILITY_NOT_VPN) && hasCapability(NET_CAPABILITY_INTERNET))
        underlayKind(::hasTransport) else null

@Suppress("DEPRECATION") // Older releases do not expose the VPN's underlying networks.
private fun ConnectivityManager.sampleUnderlay(): String? {
    val active = activeNetwork ?: return null
    val caps = getNetworkCapabilities(active) ?: return null
    val network = if (!caps.hasTransport(TRANSPORT_VPN)) active else {
        val reported = if (Build.VERSION.SDK_INT >= 31) caps.underlyingNetworks else null
        if (reported != null) reported.singleOrNull() ?: return null
        else allNetworks.singleOrNull { candidate ->
            val kind = getNetworkCapabilities(candidate)?.physicalKind()
            kind != null && transports.any { (id, name) -> name == kind && caps.hasTransport(id) }
        } ?: return null
    }
    val kind = getNetworkCapabilities(network)?.physicalKind() ?: return null
    val gateways = getLinkProperties(network)?.routes.orEmpty()
        .filter { it.isDefaultRoute }.mapNotNull { it.gateway }.filterNot { it.isAnyLocalAddress }
    val gateway = gateways.firstOrNull { it is Inet4Address } ?: gateways.firstOrNull()
    if (activeNetwork != active) return null
    // No location permission: do not collect Wi-Fi identifiers or use redacted placeholders.
    return JSONObject().put("kind", kind).put("router", gateway?.hostAddress?.substringBefore('%')).toString()
}

private fun ConnectivityManager.observe(changed: () -> Unit): () -> Unit {
    fun callback() = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = changed()
        override fun onLost(network: Network) = changed()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = changed()
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = changed()
    }
    val physical = callback()
    val default = callback()
    registerNetworkCallback(NetworkRequest.Builder().addCapability(NET_CAPABILITY_INTERNET)
        .addCapability(NET_CAPABILITY_NOT_VPN).build(), physical)
    try {
        registerDefaultNetworkCallback(default)
    } catch (e: RuntimeException) {
        unregisterNetworkCallback(physical)
        throw e
    }
    return { try { unregisterNetworkCallback(default) } finally { unregisterNetworkCallback(physical) } }
}

// Only the session's TUN thread publishes. Late callbacks merely invalidate their own session's sample.
internal class UnderlayMonitor(
    private val register: (() -> Unit) -> (() -> Unit),
    private val sample: () -> String?,
    private val publish: (String?) -> Int
) {
    constructor(context: Context) : this(
        { changed -> checkNotNull(context.getSystemService(ConnectivityManager::class.java)).observe(changed) },
        { context.getSystemService(ConnectivityManager::class.java)?.sampleUnderlay() },
        { NativeProfile.setNetworkContext(it) }
    )

    private val dirty = AtomicBoolean(false)
    private var unregister: (() -> Unit)? = null
    private var nextRefresh = 0L
    private var stopped = false
    private var published = false
    private var previous: String? = null

    fun refresh(now: Long) {
        if (stopped || (now < nextRefresh && (unregister == null || !dirty.getAndSet(false)))) return
        nextRefresh = now + 30_000
        val json = try {
            if (unregister == null) unregister = register { dirty.set(true) }
            sample()
        } catch (_: RuntimeException) {
            // Permission denied or connectivity service unavailable. Retry without restarting the VPN.
            nextRefresh = now + 5_000
            null
        }
        if (published && previous == json) return
        published = publish(json) == 0
        previous = json
        if (!published) {
            if (json != null) publish(null)
            nextRefresh = now + 5_000
        }
    }

    fun stop() {
        if (stopped) return
        stopped = true
        try { unregister?.invoke() } catch (_: RuntimeException) { /* Service already gone. */ }
        unregister = null
        previous = null
        try { publish(null) } catch (_: LinkageError) { /* Native library failed to load. */ }
    }
}
