package zone.routeforge.clashnext.android

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawOutline
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal val Signal: Color @Composable get() = MaterialTheme.colorScheme.tertiaryContainer
internal val CommandInk = Color(0xFF161616)
internal val CommandText = Color(0xFFECEDEF)
internal val Cut = CutCornerShape(bottomEnd = 5.dp)
private val Frame = Color(0xFF121212)
private val Mute = Color(0xFF42454D)

@OptIn(androidx.compose.ui.text.ExperimentalTextApi::class)
private fun saira(weight: Int, width: Float) = FontFamily(Font(R.font.saira,
    weight = FontWeight(weight),
    variationSettings = FontVariation.Settings(FontVariation.weight(weight), FontVariation.width(width))))

internal val LabelFace = saira(600, 125f)
internal val NumberFace = saira(800, 112f)
private val BrandFace = saira(800, 125f)
internal val EyebrowStyle = TextStyle(fontFamily = LabelFace, fontWeight = FontWeight.SemiBold,
    fontSize = 11.sp, lineHeight = 15.sp, letterSpacing = 1.1.sp, fontFeatureSettings = "tnum")
internal val FigureStyle = TextStyle(fontFamily = NumberFace, fontWeight = FontWeight.ExtraBold,
    fontSize = 18.sp, lineHeight = 22.sp, fontFeatureSettings = "tnum")

// Foreground contrast on paper and panels, independent of the chart and underline palette.
internal enum class TitleInk(private val light: Color, private val dark: Color) {
    Policies(Color(0xFF2256AE), Color(0xFF90B5FF)), Requests(Color(0xFF006C71), Color(0xFF56D5D8)),
    Rules(Color(0xFF954409), Color(0xFFFFAA65)), Dns(Color(0xFF9E2058), Color(0xFFFF85B7)),
    Nodes(Color(0xFF176843), Color(0xFF78DEAD)), Subscriptions(Color(0xFF633DA9), Color(0xFFBEA3FF)),
    Trace(Color(0xFF795818), Color(0xFFE0BE82)), Diagnostics(Color(0xFF445668), Color(0xFFB0C0D0));

    val color: Color @Composable get() = if (MaterialTheme.colorScheme.onSurface == CommandText) dark else light
}

@Composable internal fun PairedLabel(prefix: String, title: String, ink: TitleInk, suffix: String = "") {
    val latin = EyebrowStyle.toSpanStyle()
    Text(buildAnnotatedString {
        withStyle(latin) { append("$prefix / ") }
        append(title)
        if (suffix.isNotEmpty()) withStyle(latin) { append(suffix) }
    }, color = ink.color, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
}

@Composable internal fun directionalReading(up: String, down: String, prefix: String = "", separator: String = "   "): androidx.compose.ui.text.AnnotatedString {
    val upload = TitleInk.Rules.color
    val download = TitleInk.Requests.color
    return buildAnnotatedString {
        append(prefix)
        withStyle(SpanStyle(color = upload, fontFamily = NumberFace, fontWeight = FontWeight.ExtraBold)) { append("↑ $up") }
        append(separator)
        withStyle(SpanStyle(color = download, fontFamily = NumberFace, fontWeight = FontWeight.ExtraBold)) { append("↓ $down") }
    }
}

internal enum class Series(private val light: Color, private val dark: Color) {
    Teal(Color(0xFF1A9A9F), Color(0xFF2EC4C9)), Magenta(Color(0xFFD2367A), Color(0xFFE64A8C)),
    Orange(Color(0xFFD9701A), Color(0xFFFF8A2A)), Steel(Color(0xFF3E7BFA), Color(0xFF5A8CFF)),
    Mint(Color(0xFF2E9E68), Color(0xFF5BD69A)), Violet(Color(0xFF8457F0), Color(0xFF9B6BFF)),
    Sand(Color(0xFFA88540), Color(0xFFC9A86A)), Slate(Color(0xFF6E7A88), Color(0xFF7D8A99));

    val color: Color @Composable get() = if (MaterialTheme.colorScheme.onSurface == CommandText) dark else light
}

@Composable internal fun SeriesTag(series: Series, label: String, modifier: Modifier = Modifier) {
    Row(modifier.background(MaterialTheme.colorScheme.surfaceVariant).padding(horizontal = 6.dp, vertical = 2.dp),
        horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
        Spacer(Modifier.size(7.dp).background(series.color))
        Text(label, fontSize = 12.sp, lineHeight = 17.sp, fontWeight = FontWeight.SemiBold)
    }
}

// The 24-unit mobilePaths used by both the navigation and the home shortcuts.
internal enum class MobileIcon(data: String) {
    Home("M3 10 12 3l9 7v10H3z M9 20v-7h6v7"),
    Policies("M3 4h6v6H3z M15 14h6v6h-6z M6 10v7h9 M13 7h7m-3-3 3 3-3 3"),
    Requests("M3 7h17l-4-4 M21 17H4l4 4 M3 12h18"),
    Enhance("M14 2 4 14h7l-1 8 10-13h-7z"),
    Profiles("M5 2h9l5 5v15H5z M13 2v6h6 M8 12h8 M8 16h6"),
    Rules("M2 6l2 2 4-5 M11 6h11 M2 16l2 2 4-5 M11 16h11"),
    Dns("M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0 M2 12h20 M12 2Q3 12 12 22Q21 12 12 2"),
    Nodes("M9 2h6v6H9z M2 16h6v6H2z M16 16h6v6h-6z M5 16v-4h14v4 M12 8v4"),
    Subscriptions("M3 18h4v4H3z M3 11q10 0 10 11 M3 4q17 0 17 18"),
    Settings("M2 6h6m4 0h10 M2 17h12m4 0h4 M8 3h4v6H8z M14 14h4v6h-4z"),
    Tools("M3 20V9 M10 20V4 M17 20v-7 M1 20h22");

    val path = PathParser().parsePathString(data).toPath()
    val english = name.uppercase()
    val ink: TitleInk get() = when (this) {
        Home, Requests -> TitleInk.Requests
        Policies -> TitleInk.Policies
        Rules, Enhance -> TitleInk.Rules
        Dns -> TitleInk.Dns
        Nodes -> TitleInk.Nodes
        Subscriptions, Profiles -> TitleInk.Subscriptions
        Settings, Tools -> TitleInk.Diagnostics
    }
}

@Composable internal fun Glyph(icon: MobileIcon, color: Color = MaterialTheme.colorScheme.onSurface) {
    Canvas(Modifier.size(20.dp)) {
        scale(size.width / 24f, pivot = Offset.Zero) {
            drawPath(icon.path, color, style = Stroke(1.8f, join = StrokeJoin.Round))
        }
    }
}

private val contours = PathParser().parsePathString(
    "M120 -4 C150 14 176 10 200 26 S236 60 248 58 M136 -4 C162 10 186 8 206 22 S238 50 248 46 " +
        "M104 -4 C138 18 166 18 192 32 S230 72 248 72 M92 2 C128 26 160 28 186 40 S222 84 240 86 " +
        "M152 -4 C176 6 196 6 214 18 S240 40 248 36").toPath()

@Composable internal fun Modifier.signalPlate(shape: Shape = Cut): Modifier {
    val signal = Signal
    val drop = if (MaterialTheme.colorScheme.onSurface == CommandText) Color.Black.copy(alpha = .85f) else Frame.copy(alpha = .9f)
    return drawWithCache {
        val outline = shape.createOutline(size, layoutDirection, this)
        val shift = 2.dp.toPx()
        onDrawBehind { translate(shift, shift) { drawOutline(outline, drop) } }
    }.clip(shape).background(signal).drawBehind {
        val unit = size.height / 80f
        translate(size.width - 240f * unit, 0f) {
            scale(unit, pivot = Offset.Zero) { drawPath(contours, Frame.copy(alpha = .16f), style = Stroke(1f)) }
        }
    }.border(1.5.dp, Frame, shape)
}

internal fun Modifier.hatch(ink: Color) = drawBehind {
    clipRect {
        var x = -size.height
        while (x < size.width) {
            drawLine(ink, Offset(x, size.height), Offset(x + size.height, 0f), 1.dp.toPx())
            x += 8.dp.toPx()
        }
    }
}

@Composable internal fun Pill(label: String, modifier: Modifier = Modifier, enabled: Boolean = true,
                              primary: Boolean = false, small: Boolean = false, description: String? = null,
                              destructive: Boolean = false, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    val pressed by interaction.collectIsPressedAsState()
    val text = when { primary -> CommandInk; !enabled -> colors.onSurfaceVariant; else -> Color.White }
    val plate = when {
        primary && !enabled -> Modifier.alpha(.52f).signalPlate(CircleShape)
        !enabled -> Modifier.background(colors.surfaceVariant, CircleShape)
        primary -> Modifier.signalPlate(CircleShape)
        destructive -> Modifier.background(Color(0xFFB3261E), CircleShape)
        else -> Modifier.clip(CircleShape).background(Mute).hatch(CommandText.copy(alpha = .1f))
            .border(1.dp, Color.White.copy(alpha = .78f), CircleShape)
    }
    val iconSize = if (small) 15.dp else 19.dp
    Row(modifier.width(IntrinsicSize.Max).heightIn(min = 48.dp)
        .clickable(interaction, indication = null, enabled = enabled, role = Role.Button, onClick = onClick)
        .then(if (description != null) Modifier.clearAndSetSemantics { contentDescription = description } else Modifier)
        .padding(vertical = if (small) 6.dp else 2.dp)
        .then(plate).then(if (pressed) Modifier.background(text.copy(alpha = .12f), CircleShape) else Modifier)
        .then(if (focused) Modifier.border(3.dp, text, CircleShape) else Modifier)
        .padding(horizontal = if (small) 9.dp else 11.dp, vertical = 6.dp)
        .drawBehind {
            val stroke = 2.dp.toPx()
            val radius = iconSize.toPx() / 2
            val dot = Offset(this.size.width - radius, center.y)
            drawCircle(text, radius = radius - stroke / 2, center = dot, style = Stroke(stroke))
            drawCircle(text, radius = radius * .44f, center = dot)
        }.padding(end = iconSize + 6.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Spacer(Modifier.weight(1f).width(12.dp).height(1.dp).background(text.copy(alpha = .32f)))
        Text(label, color = text, fontSize = if (small) 12.sp else 14.sp, lineHeight = if (small) 16.sp else 19.sp,
            textAlign = TextAlign.Center, fontWeight = if (primary) FontWeight.ExtraBold else FontWeight.SemiBold)
    }
}

@Composable internal fun Segments(labels: List<String>, index: Int, enabled: Boolean = true,
                                  modifier: Modifier = Modifier, labelPrefix: String = "",
                                  fitLongLabels: Boolean = false, onSelect: (Int) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(modifier.fillMaxWidth().height(IntrinsicSize.Min).border(1.dp, colors.onSurface).selectableGroup()) {
        labels.forEachIndexed { i, label ->
            val active = index == i
            val ink = if (active) colors.background else colors.onSurface
            val source = remember { MutableInteractionSource() }
            val focus by source.collectIsFocusedAsState()
            val pressed by source.collectIsPressedAsState()
            val weight = if (fitLongLabels) label.length.coerceAtLeast(3).toFloat() else 1f
            Box(Modifier.weight(weight).fillMaxHeight().heightIn(min = 48.dp)
                .background(if (active) colors.onSurface else if (pressed) colors.surfaceVariant else Color.Transparent)
                .selectable(active, source, indication = null, enabled = enabled, role = Role.RadioButton) { onSelect(i) }
                .then(if (labelPrefix.isEmpty()) Modifier else Modifier.clearAndSetSemantics { contentDescription = labelPrefix + label })
                .padding(3.dp).then(if (focus) Modifier.border(2.dp, ink) else Modifier).padding(vertical = 7.dp),
                contentAlignment = Alignment.Center) {
                Text(label, color = ink, fontWeight = FontWeight.Bold, fontSize = 14.sp, lineHeight = 20.sp,
                    textAlign = TextAlign.Center)
            }
        }
    }
}

@Composable internal fun BrandBar(network: () -> Unit, tools: () -> Unit, settings: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth().background(colors.inverseSurface)) {
        BoxWithConstraints(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
            .fillMaxWidth().padding(start = 16.dp, end = 12.dp)) {
            val showName = maxWidth >= 468.dp
            Row(Modifier.fillMaxWidth().heightIn(min = 52.dp), horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(29.dp).signalPlate().clearAndSetSemantics { if (!showName) contentDescription = "ClashNext" },
                    contentAlignment = Alignment.Center) {
                    Text("C", color = CommandInk, style = FigureStyle.copy(fontSize = with(LocalDensity.current) { 15.dp.toSp() }))
                }
                if (showName) Text("CLASHNEXT", Modifier.weight(1f).clearAndSetSemantics { contentDescription = "ClashNext" },
                    color = CommandText, fontFamily = BrandFace, fontWeight = FontWeight.ExtraBold,
                    fontSize = with(LocalDensity.current) { 14.dp.toSp() }, letterSpacing = 1.sp)
                Pill("网络增强", if (showName) Modifier.width(124.dp) else Modifier.weight(1.4f), small = true, onClick = network)
                val shortcut = if (showName) Modifier.width(84.dp) else Modifier.weight(1f)
                Pill("工具", shortcut, small = true, onClick = tools)
                Pill("设置", shortcut, small = true, onClick = settings)
            }
        }
        Row(Modifier.fillMaxWidth().height(3.dp)) {
            Spacer(Modifier.weight(1f).fillMaxHeight().background(Color(0xFFFF00F0)))
            Spacer(Modifier.weight(1f).fillMaxHeight().background(Signal))
            Spacer(Modifier.weight(1f).fillMaxHeight().background(Color(0xFF00FFA2)))
        }
    }
}

@Composable internal fun PageHeader(icon: MobileIcon, title: String, description: String, trailing: @Composable RowScope.() -> Unit) {
    val colors = MaterialTheme.colorScheme
    val ink = icon.ink.color
    Column(Modifier.fillMaxWidth().background(colors.background)) {
        BoxWithConstraints(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
            .fillMaxWidth().heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 7.dp), contentAlignment = Alignment.CenterStart) {
            val titleBlock: @Composable () -> Unit = {
                Column(Modifier.clearAndSetSemantics { heading(); contentDescription = description }) {
                    Text("// ${icon.english}", style = EyebrowStyle, color = ink)
                    Text(title, color = ink, fontSize = 18.sp, lineHeight = 25.sp, fontWeight = FontWeight.Bold)
                }
            }
            if (maxWidth < 100.dp + 190.dp * LocalDensity.current.fontScale) {
                Column {
                    titleBlock()
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, content = trailing)
                }
            } else Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                titleBlock()
                Spacer(Modifier.weight(1f))
                trailing()
            }
        }
        HorizontalDivider(color = colors.outlineVariant)
    }
}
