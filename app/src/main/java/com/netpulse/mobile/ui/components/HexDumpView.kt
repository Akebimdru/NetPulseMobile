package com.netpulse.mobile.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import com.netpulse.core.*
import com.netpulse.mobile.ui.theme.*

@Composable
fun HexDumpView(packet: CapturedPacket, modifier: Modifier = Modifier) {
    val rows = remember(packet.id, packet.rawBytes, packet.layerRanges) { HexDumpFormatter.format(packet) }
    val foreground = MaterialTheme.colorScheme.onSurface
    Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OsiLayer.entries.forEach { BadgeText(it.name, layerColor(it)) }
            Text("미분류 ·", style = MaterialTheme.typography.labelSmall)
        }
        Text("OFFSET    HEX                                                 ASCII", style = MonoTextStyle, maxLines = 1)
        if (rows.isEmpty()) Text("원시 바이트가 없습니다.", style = MaterialTheme.typography.bodySmall)
        else Box(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())) {
            LazyColumn(Modifier.width(720.dp).heightIn(max = 360.dp).background(MaterialTheme.colorScheme.background), contentPadding = PaddingValues(8.dp)) {
                items(rows, key = { it.offsetHex }) { row ->
                    val line = buildAnnotatedString {
                        append(row.offsetHex.padStart(8, '0')); append("  ")
                        row.cells.forEach { cell ->
                            withStyle(SpanStyle(color = foreground, background = cell.layer?.let { layerColor(it).copy(alpha = .25f) } ?: androidx.compose.ui.graphics.Color.Transparent)) { append(cell.hex) }
                            append(" ")
                        }
                        repeat(16 - row.cells.size) { append("   ") }; append(" │ ")
                        row.cells.forEach { cell -> withStyle(SpanStyle(color = foreground, background = cell.layer?.let { layerColor(it).copy(alpha = .25f) } ?: androidx.compose.ui.graphics.Color.Transparent)) { append(cell.asciiChar) } }
                    }
                    androidx.compose.foundation.text.selection.SelectionContainer { Text(line, style = MonoTextStyle, softWrap = false) }
                }
            }
        }
        Text("가로로 밀어 ASCII를 확인하세요. 색상은 각 바이트의 헤더 계층을 나타냅니다.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
