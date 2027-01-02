package zone.routeforge.clashnext.android

import android.app.Instrumentation
import android.content.ContentValues
import android.net.Uri
import android.provider.MediaStore
import android.util.Base64
import java.io.File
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
    val recipeRoot = File(targetContext.noBackupFilesDir, UUID.randomUUID().toString())
    check(recipeRoot.mkdir())
    val lists = NodeLists(resolver, recipeRoot)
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
        val source = file(("http://member:private-sentinel@two.test:8080#Two\n" +
            "http://one.test:8080#One\nhttp://skip.test:8080#Skip").encodeToByteArray())
        lists.append(source)
        val automatic = NodeOptions(from = NodeFormat.Auto, to = NodeFormat.SingBox, sort = true)
        lists.configure(automatic)
        check(!lists.putStep(0, NodeStep(NodeOperation.Keep)))
        check(!lists.putStep(0, NodeStep(NodeOperation.Keep, minPort = "443", maxPort = "80")))
        check(!lists.putStep(0, NodeStep(NodeOperation.Keep, source = "0")))
        check(!lists.putStep(0, NodeStep(NodeOperation.Keep, protocols = "HTTP,,SS")))
        check(!lists.putStep(0, NodeStep(NodeOperation.Set, udp = true)))
        check(!lists.putStep(0, NodeStep(NodeOperation.Priority, priority = "one\n\ntwo")))
        check(!lists.putStep(0, NodeStep(NodeOperation.Prefix, text = "界".repeat(86))))
        check(lists.steps.isEmpty() && !lists.recipeEnabled)
        val chain = listOf(
            NodeStep(NodeOperation.Keep, protocols = "HTTP, SOCKS5", minPort = "8080", maxPort = "8080",
                source = "1", tls = false, ipv6 = false),
            NodeStep(NodeOperation.Set, pattern = "^Skip$", setUdp = true, setTfo = true),
            NodeStep(NodeOperation.Remove, pattern = "^Skip$", udp = true),
            NodeStep(NodeOperation.Prefix, text = "lane-"),
            NodeStep(NodeOperation.Suffix, text = "-end"),
            NodeStep(NodeOperation.Rename, pattern = "Two", text = "Z\$1"),
            NodeStep(NodeOperation.Sort, by = NodeSortKey.Source, descending = true),
            NodeStep(NodeOperation.Priority, priority = "Z\nOne")
        )
        chain.forEachIndexed { index, step -> check(lists.putStep(index, step)) }
        val ordered = review()
        check(ordered.nodes == 2 && ordered.filtered == 1 && ordered.steps.map { it.op } == chain.map { it.op })
        check(ordered.steps[2] == NodeStepCounts(3, NodeOperation.Remove, 3, 1, 0, 2))
        check(ordered.steps.map { it.changed } == listOf(0, 1, 0, 2, 2, 1, 2, 2))
        ordered.steps.forEach {
            redacted(it.summary)
            check(listOf(".test", "lane-", "Skip", "One", "Two", "Z\$1").none { token -> token in it.summary })
        }
        lists.moveStep(7, 6)
        check(lists.preview == null && !lists.approve(ordered))
        check(review().steps.last().op == NodeOperation.Sort)
        lists.moveStep(6, 7)
        check(lists.approve(review()))
        check(lists.putStep(5, chain[5].copy(pattern = "(Two)"))) // same output, different operation
        val staleTarget = file()
        lists.save(staleTarget)
        check(empty(staleTarget) && !lists.saving)
        check(lists.putStep(5, chain[5].copy(pattern = "[private-sentinel")))
        lists.prepare()
        check(lists.preview == null && "第 6 步" in lists.message && "正则" in lists.message)
        redacted(lists.message)
        check(lists.putStep(5, chain[5]))
        check(lists.putStep(8, NodeStep(NodeOperation.Remove, pattern = ".*")))
        lists.prepare()
        check(lists.preview == null && "第 9 步" in lists.message && "未选中" in lists.message)
        lists.removeStep(8)
        lists.saveRecipe("../refuse")
        check("名称" in lists.message)
        lists.saveRecipe("离线_1")
        check("新建并回读" in lists.message)
        lists.enableRecipe(false)
        check(review().steps.isEmpty() && checkNotNull(lists.preview).nodes == 3)
        lists.enableRecipe(true)
        check(lists.preview == null && review() == ordered)
        lists.removeStep(7)
        lists.saveRecipe("离线_1")
        check("已存在" in lists.message)
        lists.clearRecipe()
        check(!lists.recipeEnabled && lists.steps.isEmpty())
        val replay = NodeLists(resolver, recipeRoot)
        try {
            replay.listRecipes()
            check(replay.savedNames == listOf("离线_1") && replay.steps.isEmpty() && !replay.recipeEnabled)
            replay.configure(automatic)
            replay.append(source)
            replay.prepare()
            val beforeLoad = checkNotNull(replay.preview)
            check(replay.approve(beforeLoad))
            check(replay.loadRecipe("离线_1") && replay.recipeEnabled && replay.steps == chain)
            replay.save(staleTarget)
            check(empty(staleTarget) && !replay.approve(beforeLoad) && replay.preview == null)
            replay.prepare()
            val loaded = checkNotNull(replay.preview)
            check(loaded == ordered && replay.approve(loaded))
            val rendered = file()
            replay.save(rendered)
            val result = JSONObject(read(rendered)).getJSONArray("outbounds")
            check(result.length() == 2 && result.getJSONObject(0).getString("tag") == "lane-Z\$1-end")
            check(result.getJSONObject(1).getString("tag") == "lane-One-end")
            check(result.getJSONObject(0).getString("password") == "private-sentinel")
            check(!replay.loadRecipe("../refuse") && replay.steps == chain)
            val invalid = File(recipeRoot, "node-recipes/invalid.json")
            invalid.writeText("""{"version":1,"steps":[{"op":"sort","by":"name","descending":false,"script":"private-sentinel"}]}""")
            replay.prepare()
            val stale = checkNotNull(replay.preview)
            check(!replay.loadRecipe("invalid") && replay.steps == chain && !replay.approve(stale))
            redacted(replay.message)
            invalid.writeBytes(ByteArray(65537))
            check(!replay.loadRecipe("invalid") && replay.steps == chain)
            redacted(replay.message)
        } finally { replay.close() }
        check(replay.steps.isEmpty() && replay.savedNames.isEmpty() && !replay.recipeEnabled && replay.count == 0)
        repeat(32) { check(lists.putStep(it, NodeStep(NodeOperation.Sort))) }
        check(!lists.putStep(32, NodeStep(NodeOperation.Sort)) && lists.steps.size == 32)
        lists.clearRecipe()
        val large = NodeStep(NodeOperation.Priority, priority = List(16) { "x".repeat(1024) }.joinToString("\n"))
        repeat(3) { check(lists.putStep(it, large)) }
        check(!lists.putStep(3, large) && "64 KiB" in lists.message && lists.steps.size == 3)
        lists.clearRecipe()
        android.util.Log.i("ClashNextVPN", "node recipes: ordered JNI receipts, stale approval, exclusive local save and replay passed")
        exerciseNodeFilters(recipeRoot, ::file)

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
        recipeRoot.deleteRecursively()
        for (uri in files) resolver.delete(uri, null, null)
    }
}

private suspend fun Instrumentation.exerciseNodeFilters(root: File, file: (ByteArray?) -> Uri) {
    val resolver = targetContext.contentResolver
    val lists = NodeLists(resolver, root)
    val replay = NodeLists(resolver, root)
    val qx = file(("http=edge.test:8080,username=member,password=private-sentinel,tag=HK01\n" +
        "http=edge.test:8080,username=member,password=other-sentinel,tag=JP02\n" +
        "http=bridge.test:8080,tag=HK-JP\nhttp=0.0.0.0:8080,tag=HK03").encodeToByteArray())
    val loon = file(("HK05=http,edge.test,8080,member,\"private-sentinel\"\n" +
        "SG04=shadowsocks,extra.test,443,aes-128-gcm,\"ss-sentinel\"").encodeToByteArray())
    val mixed = NodeOptions(from = NodeFormat.Auto, to = NodeFormat.SingBox)
    fun redacted(text: String) {
        check(listOf(".test", "0.0.0.0", "sentinel", "member", "HK01", "JP02", "HK05", "SG04", "revision", "document")
            .none { it in text } && !Regex("[a-f0-9]{64}").containsMatchIn(text))
    }
    suspend fun NodeLists.review(): NodeCounts {
        prepare()
        redacted(message)
        return checkNotNull(preview).also { counts ->
            redacted(counts.summary)
            counts.steps.forEach { redacted(it.summary) }
        }
    }
    suspend fun NodeLists.render(counts: NodeCounts): String {
        val target = file(null)
        check(approve(counts))
        save(target)
        redacted(message)
        check("新建并回读" in message && !saving && preview == null)
        return BackupDocuments.read(resolver, target).also { check(it.size == counts.bytes) }.decodeToString()
    }
    try {
        lists.append(qx)
        lists.configure(NodeOptions(from = NodeFormat.Qx, to = NodeFormat.Loon))
        val manual = lists.review()
        check(manual.nodes == 4 && "HK01=http,edge.test,8080,member,\"private-sentinel\"" in lists.render(manual))
        val targets = NodeFormat.primary + NodeFormat.additional
        check(targets.size == 14 && targets.toSet() == NodeFormat.entries.toSet() - NodeFormat.Auto)
        for (target in targets) {
            lists.configure(NodeOptions(from = NodeFormat.Qx, to = target, filter = "^HK01$"))
            val selected = lists.review()
            check(selected.nodes == 1 && selected.filtered == 3 && selected.duplicates == 0)
        }
        lists.configure(NodeOptions(from = NodeFormat.Loon, to = NodeFormat.Qx))
        lists.prepare()
        check(lists.preview == null && "第 1 行" in lists.message)
        redacted(lists.message)
        lists.clearInputs()
        lists.append(loon)
        val positional = lists.review()
        check(positional.nodes == 2 && "shadowsocks=extra.test:443,method=aes-128-gcm,password=ss-sentinel,tag=SG04" in
            lists.render(positional))
        lists.append(qx)
        lists.moveUp(1)
        lists.configure(mixed)
        val combined = lists.review()
        check(combined.sources == 2 && combined.nodes == 6)
        for (bad in listOf("UK", "HK,,JP", "US,", "HK，ZZ", "HK,".repeat(32) + "JP")) {
            check(!lists.putStep(0, NodeStep(NodeOperation.Keep, regions = bad, endpointValid = true)))
            check("地区代码" in lists.message && lists.steps.isEmpty() && !lists.approve(combined))
        }
        val operations = listOf(
            NodeStep(NodeOperation.Remove, endpointValid = false),
            NodeStep(NodeOperation.Keep, regions = "hk, JP", endpointValid = true),
            NodeStep(NodeOperation.Deduplicate, keepLast = true),
            NodeStep(NodeOperation.Flag), NodeStep(NodeOperation.Flag), NodeStep(NodeOperation.Flag, remove = true)
        )
        operations.forEachIndexed { i, step -> check(lists.putStep(i, step)) }
        val reviewed = lists.review()
        check(reviewed == NodeCounts(2, 2, 3, 1, reviewed.bytes, listOf(
            NodeStepCounts(1, NodeOperation.Remove, 6, 1, 0, 5),
            NodeStepCounts(2, NodeOperation.Keep, 5, 2, 0, 3),
            NodeStepCounts(3, NodeOperation.Deduplicate, 3, 1, 0, 2),
            NodeStepCounts(4, NodeOperation.Flag, 2, 0, 2, 2),
            NodeStepCounts(5, NodeOperation.Flag, 2, 0, 0, 2),
            NodeStepCounts(6, NodeOperation.Flag, 2, 0, 2, 2)
        )))
        lists.saveRecipe("地区_2")
        check("新建并回读" in lists.message)
        val saved = File(root, "node-recipes/地区_2.json").readText()
        redacted(saved)
        val steps = JSONObject(saved).getJSONArray("steps")
        val condition = steps.getJSONObject(1).getJSONObject("when")
        check(condition.getJSONArray("regions").toString() == "[\"hk\",\"JP\"]" && condition.get("endpoint_valid") == true)
        check(steps.getJSONObject(0).getJSONObject("when").get("endpoint_valid") == false)
        check(steps.getJSONObject(2).get("keep_last") == true && steps.getJSONObject(3).get("remove") == false &&
            steps.getJSONObject(5).get("remove") == true)
        val stale = file(null)
        check(lists.approve(reviewed))
        check(lists.putStep(1, operations[1].copy(regions = "HK，jp", endpointValid = null)))
        lists.save(stale)
        check(!lists.saving && lists.preview == null && !lists.approve(reviewed))
        check(checkNotNull(resolver.openFileDescriptor(stale, "r")).use { it.statSize == 0L })
        val sameResult = lists.review()
        check(sameResult == reviewed && !lists.approve(reviewed))
        check(lists.putStep(2, NodeStep(NodeOperation.Deduplicate)))
        check(!lists.approve(sameResult))
        val first = JSONObject(lists.render(lists.review())).getJSONArray("outbounds")
        check(first.length() == 2 && first.getJSONObject(0).getString("tag") == "HK01" &&
            first.getJSONObject(1).getString("tag") == "JP02")
        lists.removeStep(5)
        val flagged = JSONObject(lists.render(lists.review())).getJSONArray("outbounds")
        check(flagged.getJSONObject(0).getString("tag") == "\uD83C\uDDED\uD83C\uDDF0 HK01" &&
            flagged.getJSONObject(1).getString("tag") == "\uD83C\uDDEF\uD83C\uDDF5 JP02")

        replay.configure(mixed)
        replay.append(qx)
        replay.append(loon)
        check(replay.loadRecipe("地区_2") && replay.steps == operations && replay.recipeEnabled)
        val restored = replay.review()
        check(restored == reviewed)
        val last = JSONObject(replay.render(restored)).getJSONArray("outbounds")
        check(last.length() == 2 && last.getJSONObject(0).getString("tag") == "JP02" &&
            last.getJSONObject(1).getString("tag") == "HK05")
        check(last.getJSONObject(0).getString("password") == "other-sentinel" &&
            last.getJSONObject(1).getString("password") == "private-sentinel")
        for (unsupported in listOf(saved.replace("\"regions\":", "\"future\":true,\"regions\":"),
            saved.replace("\"keep_last\":true", "\"keep_last\":\"true\""), saved.replace("\"remove\":true", "\"future\":true"))) {
            File(root, "node-recipes/invalid.json").writeText(unsupported)
            val before = replay.review()
            check(!replay.loadRecipe("invalid") && replay.steps == operations && !replay.approve(before))
            redacted(replay.message)
        }
        android.util.Log.i("ClashNextVPN", "node filters JNI: manual and mixed sources, region and endpoint receipts, flags, credential-safe deduplication, replay and revocation passed")
    } finally {
        lists.close()
        replay.close()
    }
}
