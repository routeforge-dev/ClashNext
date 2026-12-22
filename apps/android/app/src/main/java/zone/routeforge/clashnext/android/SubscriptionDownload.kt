package zone.routeforge.clashnext.android

import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.URI
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okio.Buffer
import okio.BufferedSource

internal fun subscriptionAddress(input: String): String {
    require(input.length in 1..8192 && input.all { it in '!'..'~' })
    val uri = URI(input)
    val host = requireNotNull(uri.host)
    require(uri.scheme == "https" && uri.rawUserInfo == null && uri.rawFragment == null &&
        (uri.rawAuthority == host || uri.rawAuthority == "$host:443") &&
        host.length <= 253 && httpsHost.matches(host.lowercase()))
    return input
}

// Use the very addresses checked here, not a second lookup after validation. A VPN or
// private resolver may return a local or synthetic address; never retry off that network.
internal fun publicSubscriptionAddress(address: InetAddress): Boolean {
    val bytes = address.address
    fun octet(i: Int) = bytes[i].toInt() and 255
    val a = octet(0)
    val b = octet(1)
    val c = octet(2)
    if (bytes.size == 4) return a in 1..223 && a != 10 && a != 127 &&
        !(a == 100 && b in 64..127 || a == 169 && b == 254 || a == 172 && b in 16..31 ||
          a == 192 && (b == 168 || b == 0 && (c == 0 || c == 2) || b == 88 && c == 99) ||
          a == 198 && (b == 18 || b == 19 || b == 51 && c == 100) || a == 203 && b == 0 && c == 113)
    // Only global unicast, excluding protocol assignments, documentation and 6to4.
    return a in 0x20..0x3f && !(a == 0x20 && (b == 2 || b == 1 && (c < 2 || c == 0x0d && octet(3) == 0xb8))) &&
        !(a == 0x3f && b == 0xff && c < 0x10)
}

private val subscriptionHttp by lazy {
    OkHttpClient.Builder()
        .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
        .cookieJar(CookieJar.NO_COOKIES).proxy(Proxy.NO_PROXY)
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> = Dns.SYSTEM.lookup(hostname).also {
                if (it.isEmpty() || !it.all(::publicSubscriptionAddress)) throw UnknownHostException()
            }
        })
        .callTimeout(20, TimeUnit.SECONDS).connectTimeout(10, TimeUnit.SECONDS).readTimeout(10, TimeUnit.SECONDS)
        .build()
}

internal fun subscriptionBody(status: Int, encoding: String?, length: Long, source: BufferedSource): ByteArray {
    if (status in 300..399) throw SubscriptionFailure(SubscriptionProblem.Redirect)
    if (status != 200 || encoding != null && !encoding.equals("identity", ignoreCase = true))
        throw SubscriptionFailure(SubscriptionProblem.Response)
    if (length > LIMIT) throw SubscriptionFailure(SubscriptionProblem.Size)
    val buffer = Buffer()
    while (buffer.size <= LIMIT) {
        if (source.read(buffer, LIMIT + 1L - buffer.size) < 0) break
    }
    if (buffer.size !in 1L..LIMIT.toLong()) throw SubscriptionFailure(SubscriptionProblem.Size)
    if (length >= 0 && length != buffer.size) throw SubscriptionFailure(SubscriptionProblem.Response)
    return buffer.readByteArray()
}

internal suspend fun downloadSubscription(address: String): ByteArray {
    val request = Request.Builder().url(subscriptionAddress(address)).header("Accept-Encoding", "identity").build()
    val call = subscriptionHttp.newCall(request)
    return suspendCancellableCoroutine { continuation ->
        continuation.invokeOnCancellation { call.cancel() }
        call.enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) = continuation.resumeWithException(e)
            override fun onResponse(call: Call, response: Response) {
                try {
                    continuation.resume(response.use {
                        val body = it.body ?: throw SubscriptionFailure(SubscriptionProblem.Response)
                        subscriptionBody(it.code, it.header("Content-Encoding"), body.contentLength(), body.source())
                    })
                } catch (failure: IOException) { continuation.resumeWithException(failure) }
            }
        })
    }
}
