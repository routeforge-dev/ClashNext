package zone.routeforge.clashnext.android

import android.app.Instrumentation
import android.content.ContentValues
import android.net.Uri
import android.provider.MediaStore
import android.util.Base64
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.json.JSONObject

private const val PRIVATE_NODE = "http://member:private-sentinel@west.example:8080#West"

// Exercise the real JNI and a local file descriptor, without opening a profile or a connection.
internal fun Instrumentation.exerciseNodeLists() = runBlocking {
    val resolver = targetContext.contentResolver
    val files = mutableListOf<Uri>()
    fun file(bytes: ByteArray? = null): Uri {
        val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "${UUID.randomUUID()}.txt")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/")
            put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }))
        files.add(uri)
        // A pending MediaStore row has no backing file until the first writable open.
        checkNotNull(resolver.openOutputStream(uri, "w")).use { if (bytes != null) it.write(bytes) }
        return uri
    }
    fun read(uri: Uri) = BackupDocuments.read(resolver, uri).decodeToString()
    fun empty(uri: Uri) = checkNotNull(resolver.openFileDescriptor(uri, "r")).use { it.statSize == 0L }
    fun redacted(text: String) {
        check(listOf("private-sentinel", "member", ".example", "West", "document", "revision").none { it in text })
        check(!Regex("[a-f0-9]{64}").containsMatchIn(text))
    }
    val lists = NodeLists(resolver)
    suspend fun review(): NodeCounts {
        lists.prepare()
        redacted(lists.message)
        return checkNotNull(lists.preview).also { redacted(it.summary) }
    }
    try {
        val raw = """{"from":"uri-list","to":"clash","inputs":["$PRIVATE_NODE"]}"""
        val reply = JSONObject(checkNotNull(NativeProfile.nodeList(raw.encodeToByteArray(), null)).decodeToString())
        val revision = reply.getString("revision").encodeToByteArray()
        reply.remove("revision")
        redacted(reply.toString())
        val changed = raw.replace("private-sentinel", "different").encodeToByteArray()
        val conflict = JSONObject(checkNotNull(NativeProfile.nodeList(changed, revision)).decodeToString())
        check(conflict.getString("status") == "conflict" && !conflict.has("document"))
        check(NativeProfile.nodeList(changed, ByteArray(63)) == null)

        val first = file(PRIVATE_NODE.encodeToByteArray())
        val rest = "$PRIVATE_NODE\nhttp://east.example:8080#East\nhttp://skip.example:80#Skip\nhttp://other.example:80#Other"
        val second = file(Base64.encode(rest.encodeToByteArray(), Base64.NO_WRAP))
        val destination = file()
        val options = NodeOptions(to = NodeFormat.SingBox, filter = "^(West|East|Skip)$", exclude = "Skip",
            sort = true, deduplicate = true)
        lists.configure(options)
        lists.append(first)
        lists.append(second)
        val initial = review()
        check(initial == NodeCounts(2, 2, 2, 1, initial.bytes))
        lists.save(destination)
        check(empty(destination))
        for (edit in listOf(options.copy(from = NodeFormat.Clash), options.copy(to = NodeFormat.Clash),
            options.copy(filter = ""), options.copy(exclude = ""), options.copy(sort = false),
            options.copy(deduplicate = false))) {
            val stale = checkNotNull(lists.preview)
            lists.configure(edit)
            check(lists.preview == null && !lists.approve(stale))
            lists.configure(options)
            check(review() == stale && !lists.approve(stale))
        }
        lists.moveUp(1)
        check(lists.preview == null && lists.sizeAt(1) == PRIVATE_NODE.length)
        lists.remove(0)
        check(review().nodes == 1)
        lists.append(second)
        check(lists.preview == null)
        check(lists.approve(review()))
        lists.configure(options.copy(sort = false))
        lists.save(destination)
        check(empty(destination) && !lists.saving)
        lists.configure(options)
        check(lists.approve(review()))
        lists.save(null)
        lists.save(destination)
        check(empty(destination) && !lists.saving && lists.preview == null)
        check(lists.approve(review()))
        lists.save(first)
        check("不能覆盖" in lists.message && read(first) == PRIVATE_NODE)
        val occupied = file("previous contents".encodeToByteArray())
        check(lists.approve(review()))
        lists.save(occupied)
        check("无法确认" in lists.message && read(occupied) == "previous contents")
        val approved = review()
        check(lists.approve(approved))
        lists.save(destination)
        check("新建并回读" in lists.message && lists.preview == null)
        redacted(lists.message)
        val output = read(destination)
        check(output.encodeToByteArray().size == approved.bytes)
        val nodes = JSONObject(output).getJSONArray("outbounds")
        check(nodes.length() == 2 && nodes.getJSONObject(0).getString("tag") == "East")
        check(nodes.getJSONObject(1).getString("password") == "private-sentinel" && read(first) == PRIVATE_NODE)

        lists.clearInputs()
        lists.configure(NodeOptions(from = NodeFormat.SingBox))
        lists.append(destination)
        check(review().nodes == 2)
        check(lists.approve(checkNotNull(lists.preview)))
        val clash = file()
        lists.save(clash)
        check("proxies:" in read(clash) && "private-sentinel" in read(clash))
        lists.clearInputs()
        lists.configure(NodeOptions(from = NodeFormat.Clash))
        lists.append(clash)
        check(review().nodes == 2)
        lists.clearInputs()
        check(lists.count == 0 && lists.preview == null)
        lists.configure(NodeOptions(from = NodeFormat.Surge))
        lists.append(file("East=http,east.example,8080".encodeToByteArray()))
        check(review().nodes == 1)
        lists.append(first)
        lists.configure(NodeOptions(from = NodeFormat.Auto))
        check(review().nodes == 2)
        lists.cancel()
        check(lists.preview == null)

        lists.clearInputs()
        lists.configure(NodeOptions())
        lists.append(file(byteArrayOf(0xc3.toByte())))
        check(lists.count == 0 && "UTF-8" in lists.message)
        lists.append(file("\n$PRIVATE_NODE\nhttp://private-sentinel@west.example/path".encodeToByteArray()))
        lists.prepare()
        check(lists.preview == null && "第 3 行" in lists.message)
        redacted(lists.message)
        lists.configure(NodeOptions(filter = "[private-sentinel"))
        lists.prepare()
        check(lists.preview == null && "正则" in lists.message)
        redacted(lists.message)

        lists.clearInputs()
        lists.configure(NodeOptions())
        lists.append(first)
        // An external change after preview must not change the private request being rendered.
        val frozen = file()
        check(lists.approve(review()))
        checkNotNull(resolver.openOutputStream(first, "wt")).use { it.write(changed) }
        lists.save(frozen)
        check("private-sentinel" in read(frozen) && "different" in read(first))
        val cancelled = file()
        check(lists.approve(review()))
        lists.close()
        lists.save(cancelled)
        check(empty(cancelled) && lists.count == 0)
        android.util.Log.i("ClashNextVPN", "node lists: JNI, redacted preview, stale approval, confirmed bytes, exclusive save and cancellation passed")
    } finally {
        lists.close()
        for (uri in files) resolver.delete(uri, null, null)
    }
}
