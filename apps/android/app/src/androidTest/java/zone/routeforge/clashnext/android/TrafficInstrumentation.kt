package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

// Both ends run on emulator loopback. The proxy must carry the request without modification.
internal fun exchangeHttp(proxyPort: Int, waiting: () -> Unit = {}) {
    val loopback = InetAddress.getByName("127.0.0.1")
    ServerSocket(0, 1, loopback).use { origin ->
        origin.soTimeout = 5000
        val host = "127.0.0.1:${origin.localPort}"
        Socket(loopback, proxyPort).use { client ->
            client.soTimeout = 5000
            val request = "GET http://$host/private-sentinel?fixture HTTP/1.1\r\nHost: $host\r\n" +
                "User-Agent: private-sentinel\r\nX-Private: private-sentinel\r\nConnection: close\r\n\r\n"
            client.getOutputStream().write(request.encodeToByteArray())
            origin.accept().use { peer ->
                peer.soTimeout = 5000
                val head = peer.getInputStream().bufferedReader()
                check(head.readLine() == "GET /private-sentinel?fixture HTTP/1.1")
                while (checkNotNull(head.readLine()).isNotEmpty()) Unit
                waiting()
                peer.getOutputStream().write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encodeToByteArray())
            }
            check(client.getInputStream().bufferedReader().readLine() == "HTTP/1.1 400 Bad Request")
        }
    }
}

// Run in the test APK's own process, so the activity and service under test stay alive.
class TrafficInstrumentation : Instrumentation() {
    private var port = 0
    private var request = false
    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        port = requireNotNull(arguments?.getString("port")).toInt()
        request = arguments?.getString("request") == "1"
        start()
    }
    override fun onStart() {
        try {
            if (request) {
                exchangeHttp(port)
                finish(Activity.RESULT_OK, Bundle().apply { putString("traffic", "loopback") })
                return
            }
            Socket().use { socket ->
                socket.soTimeout = 120_000
                socket.connect(InetSocketAddress("10.0.2.2", port), 10_000)
                socket.getOutputStream().write("cn-tun\n".encodeToByteArray())
                val reader = socket.getInputStream().bufferedReader()
                check(reader.readLine() == "cn-tun")
                socket.getOutputStream().write("received\n".encodeToByteArray())
                check(reader.readLine() == "done")
            }
            finish(Activity.RESULT_OK, Bundle().apply { putString("traffic", "roundtrip") })
        } catch (_: Exception) { finish(Activity.RESULT_CANCELED, Bundle()) }
    }
}
