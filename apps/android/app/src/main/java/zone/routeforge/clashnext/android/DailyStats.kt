package zone.routeforge.clashnext.android

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import org.json.JSONObject

private val timeFormat = DateTimeFormatter.ofPattern("HH:mm", Locale.ROOT)
internal fun localTime(ms: Long) = Instant.ofEpochMilli(ms).atZone(ZoneId.systemDefault())
internal fun clock(ms: Long) = timeFormat.format(localTime(ms))
internal fun percent(n: Long, total: Long) = String.format(Locale.ROOT, "%.1f%%", 100.0 * n / total)

internal fun regionSeries(country: String?) = when (country?.uppercase(Locale.ROOT)) {
    "HK" -> Series.Orange; "JP" -> Series.Violet; "SG" -> Series.Mint
    "TW" -> Series.Teal; "US" -> Series.Steel; "KR" -> Series.Magenta
    "CN" -> Series.Sand
    else -> Series.Slate
}

internal fun policySeries(name: String?) = when (name) {
    "流媒体", "Streaming" -> Series.Teal
    "节点选择", "代理", "Proxy", "PROXY", "GLOBAL" -> Series.Steel
    "直连", "DIRECT", "Direct" -> Series.Sand
    "AI 服务", "AI" -> Series.Magenta
    "漏网之鱼", "Final" -> Series.Orange
    "自动选择", "Auto" -> Series.Violet
    null -> Series.Slate
    "Apple", "REJECT", "REJECT-DROP", "", "其他", "其他策略", "策略未记录", "策略未确认" -> Series.Slate
    else -> {
        // Fold UTF-16 units before overflow; the last palette slot is reserved for unconfirmed data.
        var slot = 0
        for (unit in name) slot = (31 * slot + unit.code) % 7
        Series.entries[slot]
    }
}

// Both live and anonymous chains are leaf first. A rejected leaf overrides the outer group.
internal fun routeSeries(leaf: String?, outer: String?) = when (leaf) {
    "REJECT", "REJECT-DROP" -> Series.Slate
    else -> policySeries(outer)
}

internal fun protocolLabel(slug: String) = when (slug) {
    "tcp" -> "TCP"; "udp" -> "UDP"; "http" -> "HTTP"; "https" -> "HTTPS";
    "ssh" -> "SSH"; "ss" -> "SS"; "ssr" -> "SSR"; "socks4" -> "SOCKS4";
    "socks4a" -> "SOCKS4a"; "socks5" -> "SOCKS5"; "vmess" -> "VMess"; "vless" -> "VLESS";
    "trojan" -> "Trojan"; "snell" -> "Snell"; "tuic" -> "TUIC"; "hysteria" -> "Hysteria";
    "hysteria2" -> "Hysteria2"; "anytls" -> "AnyTLS"; "shadowtls" -> "ShadowTLS"; "naive" -> "NaïveProxy";
    "mieru" -> "Mieru"; "juicity" -> "Juicity"; "masque" -> "MASQUE"; "wireguard" -> "WireGuard";
    "amnezia-wg" -> "AmneziaWG"; "tailscale" -> "Tailscale"; "direct" -> "DIRECT"; "reject" -> "REJECT";
    "reject-drop" -> "REJECT-DROP";
    else -> slug
}

internal fun protocolSeries(protocol: String) = when (protocol.lowercase(Locale.ROOT)) {
    "ss", "ss2022", "shadowsocks", "shadowsocks 2022", "shadowsocks-2022" -> Series.Teal
    "trojan" -> Series.Steel
    "vless", "vless reality", "vless-reality" -> Series.Violet
    "hy2", "hysteria2" -> Series.Orange
    else -> Series.Slate
}

internal data class Share(val label: String, val value: Long, val series: Series, val unconfirmed: Boolean = false)
internal data class Volume(val up: Long, val down: Long) {
    val total = up + down
    companion object {
        fun read(row: JSONObject?): Volume? {
            val up = row?.countValue("uploaded") ?: return null
            val down = row.countValue("downloaded") ?: return null
            return if (up <= Long.MAX_VALUE - down) Volume(up, down) else null
        }
    }
}

internal data class DayVolume(val date: LocalDate, val bytes: Volume)
internal enum class Observation { Sampled, Missing, Future }

private val sampleTime = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT)
internal class DailyWindow(date: LocalDate, from: Long?, until: Long?, zone: ZoneId, observed: Int?) {
    val label: String
    val current: Int?
    private val covered: Int

    init {
        fun endpoint(ms: Long?) = ms?.let { Instant.ofEpochMilli(it).atZone(zone) }?.takeIf { it.toLocalDate() == date }
        val first = endpoint(from)
        val last = endpoint(until?.takeIf { from == null || it >= from })
        current = last?.hour
        label = "今日 $date ${first?.format(sampleTime) ?: "未采样"}–${last?.format(sampleTime) ?: "未采样"}"
        // Split at actual offset transitions. A skipped civil hour is absent; a repeated one shares a bucket.
        var mask = observed ?: 0
        if (observed == null && first != null && last != null) {
            fun include(start: Int, end: Int) { mask = mask or ((2 shl end) - (1 shl start)) }
            if (first.offset == last.offset) include(first.hour, last.hour)
            else {
                val transition = zone.rules.nextTransition(first.toInstant())!!
                include(first.hour, transition.dateTimeBefore.minusNanos(1).hour)
                include(transition.dateTimeAfter.hour, last.hour)
            }
        }
        covered = mask
    }

    fun observation(hour: Int, volume: Volume) = when {
        volume.total > 0 || covered and (1 shl hour) != 0 -> Observation.Sampled
        current != null && hour > current -> Observation.Future
        else -> Observation.Missing
    }
}

internal class DailyTraffic private constructor(
    val date: LocalDate, val sampling: DailyWindow, persisted: Boolean,
    val bytes: Volume, val hourly: List<Volume>, val days: List<DayVolume>,
    val policies: List<Share>, val nodes: List<Share>, val exits: List<Share>,
) {
    val window = if (persisted) sampling.label else "${sampling.label} │ 最新统计未保存"
    companion object {
        private fun readDate(row: JSONObject): LocalDate? {
            val value = row.opt("date") as? String ?: return null
            return try { LocalDate.parse(value) } catch (_: java.time.format.DateTimeParseException) { null }
        }

        fun read(snapshot: JSONObject?, zone: ZoneId = ZoneId.systemDefault()): DailyTraffic? {
            val row = snapshot?.optJSONObject("traffic")?.optJSONObject("daily") ?: return null
            val date = readDate(row) ?: return null
            val from = row.countValue("from_unix_ms")
            val until = snapshot.countValue("sampled_unix_ms")
            val amount = Volume.read(row) ?: return null
            val hours = row.optJSONArray("hourly") ?: return null
            if (hours.length() != 24) return null
            val hourly = List(24) { Volume.read(hours.optJSONObject(it)) ?: return null }
            val week = row.optJSONArray("days")
            val days = buildList<DayVolume> {
                var sum = 0L
                if (week == null) return@buildList
                val oldest = date.minusDays(6)
                for (i in 0 until week.length()) {
                    val day = week.optJSONObject(i) ?: return null
                    val dayDate = readDate(day) ?: return null
                    if (dayDate > date || dayDate < oldest) continue
                    val bytes = Volume.read(day) ?: return null
                    if (any { it.date == dayDate }) return null
                    if (bytes.total > Long.MAX_VALUE - sum) return null
                    sum += bytes.total
                    add(DayVolume(dayDate, bytes))
                }
                for (i in 1 until size) if (get(i - 1).date > get(i).date) {
                    sortBy { it.date }
                    break
                }
            }
            val routes = row.optJSONArray("routes") ?: return null
            val policies = mutableMapOf<String?, Long>()
            val nodes = mutableMapOf<String?, Long>()
            val exits = mutableMapOf<String?, Long>()
            var remaining = amount.total
            for (i in 0 until routes.length()) {
                val route = routes.optJSONObject(i) ?: return null
                val value = Volume.read(route)?.total ?: return null
                if (value == 0L) continue
                if (value > remaining) return null
                remaining -= value
                fun add(map: MutableMap<String?, Long>, key: String?) { map[key] = (map[key] ?: 0L) + value }
                add(policies, (route.opt("policy") as? String)?.takeIf { it.isNotEmpty() })
                add(nodes, (route.opt("node") as? String)?.takeIf { it.isNotBlank() })
                // Never resolve a historical route against a node's current name or observation.
                val code = (route.opt("country_code") as? String)?.uppercase(Locale.ROOT)
                add(exits, code?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } })
            }
            if (remaining != 0L) return null
            val observed = row.countValue("observed_hours")?.toInt()
            return DailyTraffic(date, DailyWindow(date, from, until, zone, observed), row.opt("persisted") != false,
                amount, hourly, days,
                policies.map { (label, n) -> Share(label ?: "其他策略", n, policySeries(label)) }.sortedByDescending { it.value },
                nodes.map { (label, n) -> Share(label ?: "节点未确认", n, if (label == "DIRECT") Series.Sand else regionSeries(nominalRegion(label))) }.sortedByDescending { it.value },
                exits.map { (code, n) ->
                    val label = when (code) {
                        null -> "出口未确认"
                        "HK" -> "香港"
                        "TW" -> "台湾"
                        else -> Locale("", code).getDisplayCountry(Locale.SIMPLIFIED_CHINESE)
                    }
                    Share(label, n, regionSeries(code), code == null)
                }.sortedByDescending { it.value })
        }
    }
}

internal enum class DnsRoute(val key: String, val label: String, val series: Series) {
    Proxy("proxy", "代理", Series.Magenta), Direct("direct", "直连", Series.Sand), Tailnet("tailnet", "Tailnet", Series.Mint)
}
internal enum class DnsResult(val key: String, val label: String, val series: Series) {
    Fake("fake_ip", "Fake IP", Series.Magenta), Cache("cache", "缓存", Series.Teal),
    Local("local", "本地", Series.Steel), Upstream("upstream", "上游", Series.Sand),
    Blocked("blocked", "规则拦截", Series.Slate), Failed("failed", "失败", Series.Orange)
}

internal class DnsToday private constructor(private val rows: Array<Array<Long?>>, val total: Long) {
    operator fun get(route: DnsRoute, result: DnsResult) = rows[route.ordinal][result.ordinal]
    fun routeTotal(route: DnsRoute) = rows[route.ordinal].filterNotNull().reduceOrNull(Long::plus)
    fun resultTotal(result: DnsResult) = rows.mapNotNull { it[result.ordinal] }.reduceOrNull(Long::plus)
    val results = DnsResult.entries.mapNotNull { result ->
        resultTotal(result)?.takeIf { it > 0 }?.let { Share(result.label, it, result.series) }
    }
    companion object {
        fun read(snapshot: JSONObject?): DnsToday? {
            val matrix = snapshot?.optJSONObject("dns_today") ?: return null
            var total = 0L
            val rows = Array(DnsRoute.entries.size) { r ->
                val row = matrix.optJSONObject(DnsRoute.entries[r].key)
                Array(DnsResult.entries.size) { c ->
                    val key = DnsResult.entries[c].key
                    if (row == null || row.isNull(key)) null else {
                        val n = row.countValue(key) ?: return null
                        if (n > Long.MAX_VALUE - total) return null
                        total += n
                        n
                    }
                }
            }
            return DnsToday(rows, total)
        }
    }
}
