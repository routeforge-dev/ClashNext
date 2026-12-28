package zone.routeforge.clashnext.android

import android.app.Instrumentation
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Rect
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inspector.WindowInspector
import java.time.Instant
import java.time.ZoneId
import org.json.JSONArray
import org.json.JSONObject

internal fun exerciseDayBoundaries(snapshot: JSONObject, daily: JSONObject) {
    val zone = ZoneId.of("America/New_York")
    fun read() = checkNotNull(DailyTraffic.read(snapshot, zone))
    fun sample(date: String, start: String?, end: String?): DailyTraffic {
        daily.put("date", date).put("from_unix_ms", start?.let { Instant.parse(it).toEpochMilli() })
        snapshot.put("sampled_unix_ms", end?.let { Instant.parse(it).toEpochMilli() })
        return read()
    }
    fun DailyTraffic.at(hour: Int) = sampling.observation(hour, hourly[hour])
    val start = "2026-03-08T06:59:59.999Z"
    val end = "2026-03-08T07:00:00Z"
    val spring = sample("2026-03-08", start, end)
    check(spring.window.endsWith("01:59:59–03:00:00"))
    check(spring.at(0) == Observation.Missing && spring.at(1) == Observation.Sampled)
    check(spring.at(2) == Observation.Missing && spring.at(3) == Observation.Sampled)
    check(spring.at(4) == Observation.Future && spring.at(8) == Observation.Sampled)
    check(spring.days.isEmpty())
    daily.put("observed_hours", (1 shl 1) or (1 shl 5))
    val resumed = sample("2026-03-08", start, "2026-03-08T09:30:00Z")
    check(resumed.at(1) == Observation.Sampled && resumed.at(5) == Observation.Sampled)
    check(resumed.at(3) == Observation.Missing && resumed.at(4) == Observation.Missing)
    check(resumed.at(8) == Observation.Sampled)
    daily.remove("observed_hours")
    val fall = sample("2026-11-01", "2026-11-01T05:59:59Z", "2026-11-01T06:00:00Z")
    check(fall.at(0) == Observation.Missing && fall.at(1) == Observation.Sampled && fall.at(2) == Observation.Future)
    val rolled = sample("2026-03-08", "2026-03-08T07:00:00.001Z", end)
    check(rolled.sampling.current == null && rolled.at(3) == Observation.Missing && rolled.at(8) == Observation.Sampled)
    val noStart = sample("2026-03-08", null, end)
    check(noStart.at(3) == Observation.Missing && noStart.at(4) == Observation.Future)
    val noEnd = sample("2026-03-08", start, null)
    check(noEnd.sampling.current == null && noEnd.at(1) == Observation.Missing && noEnd.at(8) == Observation.Sampled)
    val previous = sample("2026-03-08", "2026-03-08T04:59:59Z", end)
    check(previous.at(0) == Observation.Missing && previous.at(3) == Observation.Missing)
    val next = sample("2026-03-08", start, "2026-03-09T04:00:00Z")
    check(next.sampling.current == null && next.at(1) == Observation.Missing && next.at(8) == Observation.Sampled)
    daily.put("days", JSONArray())
    check(read().days.isEmpty())
    val week = JSONArray("""[{"date":"2026-03-08","uploaded":4,"downloaded":12},
        {"date":"2026-03-01","uploaded":10,"downloaded":11},{"date":"2026-03-02","uploaded":0,"downloaded":0}]""")
    daily.put("days", week)
    check(read().days.map { it.bytes.total } == listOf(0L, 16L))
}

// Only the disposable inspector's foreground loopback session is running. Drive the installed
// activity through its actual accessibility tree, not a second composition or a preview.
internal fun Instrumentation.exerciseDailyChart(day: DailyTraffic) {
    // Install accessibility before the first composition. The previous flow
    // leaves the activity on Import; use the normal launcher shortcut to Home.
    val automation = checkNotNull(uiAutomation)
    val activity = startActivitySync(mainScreen(targetContext))
    val metrics = activity.resources.displayMetrics
    val minimum = (48 * metrics.density).toInt()
    check(metrics.widthPixels / metrics.density == 360f && activity.resources.configuration.fontScale >= 1.5f)
    fun pointer(down: Long, action: Int, x: Float, y: Float) {
        val event = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action, x, y, 0)
        event.source = InputDevice.SOURCE_TOUCHSCREEN
        try { check(automation.injectInputEvent(event, true)) } finally { event.recycle() }
    }
    // Scroll in short strokes, avoiding the controls at the edges and the
    // horizontal bar scroller. Stop before lifting so the page does not fling.
    fun scroll(forward: Boolean) {
        val down = SystemClock.uptimeMillis()
        val x = metrics.widthPixels * 0.5f
        val y = metrics.heightPixels * (if (forward) 0.64f else 0.34f)
        val step = metrics.heightPixels * (if (forward) -0.024f else 0.024f)
        pointer(down, MotionEvent.ACTION_DOWN, x, y)
        for (i in 1..10) {
            SystemClock.sleep(20)
            pointer(down, MotionEvent.ACTION_MOVE, x, y + i * step)
        }
        SystemClock.sleep(150)
        pointer(down, MotionEvent.ACTION_UP, x, y + 10 * step)
        automation.waitForIdle(200, 3000)
    }
    fun find(node: AccessibilityNodeInfo?, prefix: String, exact: Boolean = false): AccessibilityNodeInfo? {
        if (node == null) return null
        fun matches(value: CharSequence?) = value != null && if (exact) value.toString() == prefix else value.startsWith(prefix)
        if (node.isVisibleToUser && (matches(node.contentDescription) || matches(node.text))) return node
        for (i in 0 until node.childCount) find(node.getChild(i), prefix, exact)?.let { return it }
        return null
    }
    fun await(prefix: String, exact: Boolean = false, forward: Boolean? = null): AccessibilityNodeInfo {
        val deadline = SystemClock.uptimeMillis() + 10000
        var nextScroll = SystemClock.uptimeMillis() + 1000
        var strokes = 0
        do {
            // Recomposition can reuse the window and root IDs when a legend expands.
            if (android.os.Build.VERSION.SDK_INT >= 34) automation.clearCache()
            val root = automation.rootInActiveWindow
            if (root?.packageName == targetContext.packageName) {
                find(root, prefix, exact)?.let { return it }
                if (forward != null && strokes < 4 && SystemClock.uptimeMillis() >= nextScroll) {
                    scroll(forward)
                    strokes++
                    nextScroll = SystemClock.uptimeMillis() + 500
                }
            }
            SystemClock.sleep(80)
        } while (SystemClock.uptimeMillis() < deadline)
        // Only test-owned labels, never the contents of an accessibility tree.
        error("Missing daily chart control: $prefix")
    }
    fun activate(label: String, exact: Boolean = true, touch: Boolean = false, forward: Boolean = true) {
        // Resolve the bounds after the window transition, not on the first
        // accessibility event (which can arrive under the launch screen).
        automation.waitForIdle(200, 3000)
        fun target() = generateSequence(await(label, exact, forward)) { it.parent }.first { it.isClickable }
        var button = target()
        val bounds = Rect().also(button::getBoundsInScreen)
        if (bounds.height() < minimum) {
            scroll(bounds.centerY() > metrics.heightPixels / 2)
            button = target()
            button.getBoundsInScreen(bounds)
        }
        check(button.isEnabled && bounds.width() >= minimum && bounds.height() >= minimum) {
            "Missing daily chart control: $label / target $bounds / minimum $minimum"
        }
        if (!touch) {
            check(button.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                "Missing daily chart control: $label / accessibility click refused"
            }
            return
        }
        val down = SystemClock.uptimeMillis()
        pointer(down, MotionEvent.ACTION_DOWN, bounds.exactCenterX(), bounds.exactCenterY())
        SystemClock.sleep(65)
        pointer(down, MotionEvent.ACTION_UP, bounds.exactCenterX(), bounds.exactCenterY())
    }
    fun capture(name: String) {
        // Draw the actual dialog decor in the test process; leave FLAG_SECURE in place for screen capture.
        lateinit var bitmap: Bitmap
        runOnMainSync {
            val view = WindowInspector.getGlobalWindowViews().single { it.hasWindowFocus() }
            val params = view.layoutParams as WindowManager.LayoutParams
            check(params.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
            bitmap = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
            view.draw(Canvas(bitmap))
        }
        try {
            java.io.File(targetContext.cacheDir, "$name.png").outputStream().use {
                check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it))
            }
        } finally { bitmap.recycle() }
    }
    fun select(label: String, volume: Volume, name: String) {
        val reading = "$label / 合计 ${volume.total} B / 上传 ${volume.up} B / 下载 ${volume.down} B"
        activate(reading, exact = false, touch = true)
        await("已选 $reading", forward = true)
        val bar = await(reading)
        check(bar.isChecked || bar.isSelected)
        capture(name)
    }
    try {
        await("流量 / ${byteLabel(day.bytes.total)} / 今日，按字节")
        check(await("今日策略流量", forward = true).stateDescription == "已收起")
        activate("今日策略流量", exact = false)
        await("${day.window} │ 分母 ${day.bytes.total} B", forward = true)
        check(await("今日策略流量", forward = false).stateDescription == "已展开")
        activate("流量详情")
        await("关闭流量详情")
        await("每小时 / 最高")
        val hour = day.hourly.indexOfFirst { it.total > 0 }
        select(hour.toString().padStart(2, '0') + " 时", day.hourly[hour], "traffic-hour-large")
        activate("近 7 天", touch = true, forward = false)
        await("每天 / 合计 ${byteLabel(day.days.sumOf { it.bytes.total })}", exact = true)
        val recorded = await("已记录 ${day.days.size} 天", exact = true)
        val countBounds = Rect().also(recorded::getBoundsInScreen)
        check(countBounds.width() > countBounds.height() * 2 && countBounds.height() > 0) {
            "The recorded-day count must fit on one line: $countBounds"
        }
        check(find(automation.rootInActiveWindow, "已选 ") == null)
        select(day.date.toString(), day.days.single { it.date == day.date }.bytes, "traffic-week-large")
        activate("今日", touch = true, forward = false)
        await("每小时 / 最高")
        check(find(automation.rootInActiveWindow, "已选 ") == null)
        activate("关闭流量详情")
    } finally { runOnMainSync { activity.finish() } }
}
