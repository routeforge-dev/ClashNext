package zone.routeforge.clashnext.android

import android.app.Instrumentation
import android.content.ContentValues
import android.net.Uri
import android.provider.MediaStore
import android.util.Log
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.json.JSONObject

private const val RULE_SET = """{"version":1,"artifact":{"kind":"rule-set","behavior":"classical","format":"text","rules":["DOMAIN,review.test"]}}"""
private const val MODULE = """{"version":1,"artifact":{"kind":"module","name":"Local","hosts":{"review.test":"192.0.2.53"},"rules":["DOMAIN,review.test,REJECT"]}}"""
private const val SUBSCRIPTION = """{"version":1,"artifact":{"kind":"subscription","selector":"ReviewGroup","nodes":{"from":"uri-list","to":"clash","inputs":["socks5://reader:private-sentinel@review.test:1080#One"]},"rules":["DOMAIN,review.test,ReviewGroup","MATCH,REJECT"]}}"""
private const val FULL_PROFILE = """proxies: [{name: node, type: socks5, server: review.test, port: 1080}]
proxy-groups: [{name: ReviewGroup, type: select, proxies: [node]}]
rules: ['MATCH,ReviewGroup']
"""

private fun redactedDocument(text: String) {
    check(listOf("review.test", "private-sentinel", "ReviewGroup", "content://", "revision", "document", "Download/").none { it in text })
    check(!Regex("[0-9a-f]{64}").containsMatchIn(text))
}

private fun verifyDocumentBinding(request: String, changed: String, call: (ByteArray, ByteArray?) -> ByteArray?) {
    val preview = JSONObject(checkNotNull(call(request.encodeToByteArray(), null)).decodeToString())
    check(preview.getString("status") == "preview" && !preview.has("document"))
    val revision = preview.getString("revision").encodeToByteArray()
    preview.remove("revision")
    redactedDocument(preview.toString())
    val other = changed.encodeToByteArray()
    val conflict = JSONObject(checkNotNull(call(other, revision)).decodeToString())
    check(conflict.getString("status") == "conflict" && !conflict.has("document"))
    check(call(other, ByteArray(63)) == null)
}

internal fun Instrumentation.exerciseReviewedDocuments() = runBlocking {
    val resolver = targetContext.contentResolver
    val temporary = mutableListOf<Uri>()
    fun file(text: String = "", name: String? = null): Uri {
        val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name ?: "${UUID.randomUUID()}.txt")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/")
            put(MediaStore.MediaColumns.MIME_TYPE, if (name?.endsWith(".json") == true) "application/json" else "text/plain")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }))
        temporary.add(uri)
        checkNotNull(resolver.openOutputStream(uri, "w")).use { it.write(text.encodeToByteArray()) }
        if (name != null) {
            check(resolver.update(uri, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null) == 1)
            temporary.remove(uri)
        }
        return uri
    }
    fun read(uri: Uri) = BackupDocuments.read(resolver, uri).decodeToString()
    fun empty(uri: Uri) = checkNotNull(resolver.openFileDescriptor(uri, "r")).use { it.statSize == 0L }
    var clock = 1L
    val templates = ReviewedDocuments(DocumentTool.Artifact, resolver) { clock }
    val profiles = ReviewedDocuments(DocumentTool.Conversion, resolver) { clock }
    suspend fun ReviewedDocuments.preview(source: Uri): DocumentReview {
        choose()
        complete(checkNotNull(picker), source)
        redactedDocument(message)
        return checkNotNull(review).also { redactedDocument(it.counts.toString() + it.counts.summary) }
    }
    suspend fun ReviewedDocuments.export(source: Uri): String {
        val shown = preview(source)
        approve(shown)
        val pick = checkNotNull(picker)
        val target = file()
        complete(pick, target)
        check(review == null && picker == null && "新建并回读" in message)
        redactedDocument(message)
        return read(target).also { check(it.encodeToByteArray().size == shown.counts.bytes) }
    }
    try {
        verifyDocumentBinding(" $RULE_SET\n", RULE_SET, NativeProfile::subArtifact)
        fun profileRequest(text: String) = JSONObject().put("from", "clash").put("to", "clash").put("profile", text).toString()
        verifyDocumentBinding(profileRequest(FULL_PROFILE), profileRequest("# changed\n$FULL_PROFILE"), NativeProfile::profileConversion)
        val rules = file(" $RULE_SET\n")
        val module = file(MODULE)
        val subscription = file(SUBSCRIPTION)
        val full = file(FULL_PROFILE.replace("port: 1080}", "port: 1080, username: reader, password: private-sentinel}"))
        val occupied = file("previous contents")
        val untouched = file()
        templates.choose()
        val abandoned = checkNotNull(templates.picker)
        templates.cancel()
        templates.choose()
        val replacement = checkNotNull(templates.picker)
        templates.complete(abandoned, module)
        check(templates.picker === replacement && templates.review == null)
        templates.complete(replacement, null)
        val first = templates.preview(rules)
        check(first.counts.type == "规则集" && first.counts.rules == 1 && first.counts.groups == null)
        templates.cancel()
        val second = templates.preview(rules)
        check(second.counts == first.counts)
        templates.approve(first)
        check(templates.picker == null)
        templates.approve(second)
        val old = checkNotNull(templates.picker)
        templates.complete(old, null)
        check(templates.review == null && "取消导出" in templates.message)
        templates.approve(templates.preview(module))
        val current = checkNotNull(templates.picker)
        templates.complete(old, untouched)
        check(templates.picker === current && empty(untouched))
        templates.complete(current, occupied)
        check(read(occupied) == "previous contents" && "无法确认" in templates.message)
        templates.approve(templates.preview(subscription))
        templates.complete(checkNotNull(templates.picker), subscription)
        check("不能覆盖" in templates.message && read(subscription) == SUBSCRIPTION)
        check(templates.export(rules) == "DOMAIN,review.test\n")
        val moduleText = templates.export(module)
        check("[Host]" in moduleText && "[Rule]" in moduleText && "review.test" in moduleText)
        val subscriptionText = templates.export(subscription)
        check("private-sentinel" in subscriptionText && "proxy-groups:" in subscriptionText && "MATCH,REJECT" in subscriptionText)
        templates.choose()
        templates.complete(checkNotNull(templates.picker), file(MODULE.replace("\"version\":1", "\"version\":2")))
        check(templates.review == null && "模板无效" in templates.message)
        redactedDocument(templates.message)

        profiles.configure(ProfileSyntax.Surge, ProfileSyntax.Clash)
        val surge = "[Rule]\nDOMAIN,review.test,DIRECT\nFINAL,REJECT\n"
        profiles.choose()
        profiles.complete(checkNotNull(profiles.picker), file("[General]\nunknown-option = private-sentinel\n$surge"))
        check(profiles.review == null && "来源选项" in profiles.message)
        redactedDocument(profiles.message)
        check("review.test" in profiles.export(file(surge)))
        profiles.configure(ProfileSyntax.Clash, ProfileSyntax.SingBox)
        val converted = profiles.preview(full)
        check(converted.counts.groups == 1 && converted.counts.rules == 1 && converted.counts.type == "Clash → sing-box")
        profiles.approve(converted)
        val edited = checkNotNull(profiles.picker)
        profiles.configure(ProfileSyntax.Clash, ProfileSyntax.Clash)
        profiles.complete(edited, untouched)
        check(profiles.review == null && empty(untouched))
        profiles.approve(profiles.preview(full))
        profiles.complete(checkNotNull(profiles.picker), occupied)
        check(read(occupied) == "previous contents" && "无法确认" in profiles.message)
        profiles.approve(profiles.preview(full))
        clock += 120_001L
        profiles.complete(checkNotNull(profiles.picker), untouched)
        check("失效" in profiles.message && profiles.review == null && empty(untouched))
        profiles.configure(ProfileSyntax.Clash, ProfileSyntax.SingBox)
        val convertedJson = profiles.export(full)
        check(JSONObject(convertedJson).getJSONObject("route").getString("final") == "ReviewGroup")
        profiles.configure(ProfileSyntax.SingBox, ProfileSyntax.Clash)
        val yaml = profiles.export(file(convertedJson))
        check("proxy-groups:" in yaml && "review.test" in yaml && "ReviewGroup" in yaml && "rules:" in yaml && "private-sentinel" in yaml)
        profiles.configure(ProfileSyntax.Clash, ProfileSyntax.Clash)
        for ((tool, source) in listOf(templates to rules, profiles to full)) {
            tool.approve(tool.preview(source))
            val before = read(source)
            checkNotNull(resolver.openOutputStream(source, "wt")).use { it.write("$before\n".encodeToByteArray()) }
            tool.complete(checkNotNull(tool.picker), untouched)
            check("已更改" in tool.message && empty(untouched))
            tool.approve(tool.preview(source))
            val pending = checkNotNull(tool.picker)
            tool.close()
            tool.complete(pending, untouched)
            check(empty(untouched) && tool.review == null && tool.picker == null)
        }
        // Only credential-free synthetic inputs are published for the real system picker.
        file(RULE_SET, "review.json")
        file(FULL_PROFILE, "whole.txt")
        Log.i("ClashNextVPN", "reviewed documents: three artifacts, full profiles, loss refusal, stale grants and exclusive writes passed")
    } finally {
        templates.close()
        profiles.close()
        for (uri in temporary) resolver.delete(uri, null, null)
    }
}
