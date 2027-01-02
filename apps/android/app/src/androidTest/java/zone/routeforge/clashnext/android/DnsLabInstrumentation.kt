package zone.routeforge.clashnext.android

import android.app.Instrumentation
import android.content.ContentValues
import android.net.InetAddresses
import android.net.Uri
import android.provider.MediaStore
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import kotlinx.coroutines.runBlocking

// Inspect actual file read-back independently of the UI decoder. Never log the bytes or address.
private fun verifyExchange(file: ByteArray, address: String) {
    val stream = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN)
    check(stream.int == 0xa1b2c3d4.toInt() && stream.short.toInt() == 2 && stream.short.toInt() == 4)
    check(stream.getInt(20) == 101)
    stream.position(24)
    fun packet(): ByteBuffer {
        stream.long // timestamps are not part of the packet
        val size = stream.int
        check(size == stream.int && size in 40..stream.remaining())
        val ip = stream.slice().order(ByteOrder.BIG_ENDIAN)
        ip.limit(size)
        stream.position(stream.position() + size)
        check(ip.get(0).toInt() == 0x45 && ip.get(9).toInt() == 17)
        check(ip.getShort(2).toInt() == size && ip.getShort(24).toInt() == size - 20)
        return ip
    }
    val query = packet()
    val answer = packet()
    check(!stream.hasRemaining())
    check(query.getInt(12) == answer.getInt(16) && query.getInt(16) == answer.getInt(12))
    check(query.getShort(22).toInt() == 53 && answer.getShort(20).toInt() == 53)
    check(query.getShort(20) == answer.getShort(22) && query.getShort(28) == answer.getShort(28))
    check(query.get(30) >= 0 && answer.get(30) < 0 && answer.getShort(34) > 0)
    val expected = ByteBuffer.wrap(InetAddresses.parseNumericAddress(address).address).int
    check((42..answer.limit() - 4).any { answer.getShort(it - 2).toInt() == 4 && answer.getInt(it) == expected })
}

internal fun Instrumentation.exerciseDnsLab() = runBlocking {
    val resolver = targetContext.contentResolver
    val lab = DnsLab(resolver, this)
    val documents = mutableListOf<Uri>()
    fun create(): Uri {
        val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "${UUID.randomUUID()}.pcap")
            put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }))
        documents.add(uri)
        checkNotNull(resolver.openOutputStream(uri, "w")).close()
        return uri
    }
    suspend fun run(mode: LabMode, capture: Boolean): LabReading {
        lab.select(mode)
        val job = checkNotNull(lab.start(capture))
        check(lab.running && lab.reading == null && lab.start(!capture) == null)
        job.join()
        check(!lab.running && lab.message.isEmpty())
        return checkNotNull(lab.reading).also {
            check(it.mode == mode && it.elapsedUs >= 0 && it.packets == (if (capture) 2 else 0))
        }
    }
    try {
        check(Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline)
        val stale = checkNotNull(lab.start(capture = true))
        // Invalidate the queued run before this dispatcher can publish it.
        lab.select(LabMode.FakeIp)
        val plain = run(LabMode.FakeIp, false)
        stale.join()
        check(stale.isCancelled && lab.reading === plain && !lab.approve(plain))
        val fake = run(LabMode.FakeIp, true)
        check(lab.approve(fake))
        lab.save(null)
        val first = create()
        lab.save(first)
        check(checkNotNull(resolver.openFileDescriptor(first, "r")).use { it.statSize == 0L })
        check(lab.approve(fake))
        lab.save(first)
        check("新建并回读" in lab.message)
        val before = BackupDocuments.read(resolver, first)
        verifyExchange(before, fake.address)
        lab.clear()
        check(lab.reading == null && !lab.approve(fake))
        val real = run(LabMode.RedirHost, true)
        check(real.address != fake.address && !lab.approve(fake))
        check(lab.approve(real))
        lab.save(first)
        check("无法确认" in lab.message && BackupDocuments.read(resolver, first).contentEquals(before))
        val second = create()
        check(lab.approve(real))
        lab.save(second)
        check("新建并回读" in lab.message)
        verifyExchange(BackupDocuments.read(resolver, second), real.address)
        val cancelled = create()
        check(lab.approve(real))
        lab.close()
        lab.save(cancelled)
        check(checkNotNull(resolver.openFileDescriptor(cancelled, "r")).use { it.statSize == 0L })
        check(Tunnel.session == null && Tunnel.state.value.phase == Phase.Offline)
        android.util.Log.i("ClashNextVPN", "DNS lab JNI: offline, both modes, RAW DNS pair readback, stale cancellation and exclusive save passed")
    } finally {
        lab.close()
        for (uri in documents) resolver.delete(uri, null, null)
    }
}
