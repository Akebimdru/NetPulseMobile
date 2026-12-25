package com.netpulse.mobile.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.netpulse.mobile.ui.state.TrafficSample
import com.netpulse.mobile.ui.theme.*
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun TrafficFlowChart(samples: List<TrafficSample>, modifier: Modifier = Modifier) {
    val visible = samples.takeLast(90)
    val maxPps = visible.maxOfOrNull { maxOf(it.wifiPacketsPerSec, it.cellularPacketsPerSec, it.otherPacketsPerSec) }?.coerceAtLeast(1) ?: 1
    val grid = MaterialTheme.colorScheme.outline.copy(alpha = .2f)
    val other = MaterialTheme.colorScheme.onSurfaceVariant
    Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("실시간 패킷 흐름", style = MaterialTheme.typography.titleMedium)
            Text("${visible.lastOrNull()?.totalBytesPerSec?.div(1024.0)?.let { String.format(Locale.US, "%.1f", it) } ?: "0"} KB/s", style = MonoTextStyle)
        }
        Text("0–$maxPps pps · 최근 ${visible.size}개 측정", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Canvas(Modifier.fillMaxWidth().height(156.dp).semantics { contentDescription = "Wi-Fi, Cellular, 기타 네트워크 패킷 수 추이. 최대 초당 ${maxPps}개. 전환 ${visible.count { it.handoverMarkerLabel != null }}회" }) {
            repeat(4) { index -> val y = size.height * index / 3; drawLine(grid, Offset(0f, y), Offset(size.width, y)) }
            if (visible.isNotEmpty()) {
                val firstTime = visible.first().timestampMillis
                val span = (visible.last().timestampMillis - firstTime).coerceAtLeast(1)
                fun x(index: Int) = if (visible.size == 1) size.width else (visible[index].timestampMillis - firstTime).toFloat() / span * size.width
                fun series(color: Color, value: (TrafficSample) -> Int) {
                    val path = Path()
                    visible.forEachIndexed { index, sample ->
                        val y = size.height * (1f - value(sample).coerceAtLeast(0).toFloat() / maxPps)
                        if (index == 0) path.moveTo(x(index), y) else path.lineTo(x(index), y)
                        drawCircle(color, 2.dp.toPx(), Offset(x(index), y))
                    }
                    drawPath(path, color, style = Stroke(width = 2.dp.toPx()))
                }
                series(WifiColor) { it.wifiPacketsPerSec }; series(CellularColor) { it.cellularPacketsPerSec }; series(other) { it.otherPacketsPerSec }
                visible.forEachIndexed { index, sample -> if (sample.handoverMarkerLabel != null) drawLine(OutboundColor, Offset(x(index), 0f), Offset(x(index), size.height), 1.dp.toPx(), pathEffect = androidx.compose.ui.graphics.PathEffect.dashPathEffect(floatArrayOf(6f, 6f))) }
            }
        }
        if (visible.isEmpty()) Text("캡처를 시작하면 트래픽이 표시됩니다.", style = MaterialTheme.typography.bodySmall)
        Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            Text("● Wi-Fi", color = WifiColor, style = MaterialTheme.typography.labelSmall)
            Text("● Cellular", color = CellularColor, style = MaterialTheme.typography.labelSmall)
            Text("● 기타", color = other, style = MaterialTheme.typography.labelSmall)
        }
        if (visible.isNotEmpty()) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(chartTime(visible.first().timestampMillis), style = MonoTextStyle)
            Text(chartTime(visible.last().timestampMillis), style = MonoTextStyle)
        }
        visible.filter { it.handoverMarkerLabel != null }.takeLast(3).forEach { Text("┊ ${chartTime(it.timestampMillis)} ${it.handoverMarkerLabel}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
}

private fun chartTime(millis: Long) = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(millis))
