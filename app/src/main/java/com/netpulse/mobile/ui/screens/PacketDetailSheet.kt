package com.netpulse.mobile.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.netpulse.core.*
import com.netpulse.mobile.ui.components.HexDumpView
import com.netpulse.mobile.ui.theme.*

@Composable
fun PacketDetailSheet(packet: CapturedPacket, selectedLayers: Set<OsiLayer>, onToggleLayer: (OsiLayer) -> Unit, modifier: Modifier = Modifier) {
    var showHex by rememberSaveable(packet.id) { mutableStateOf(true) }
    val tables = remember(packet, selectedLayers) { packet.summaryForLayers(selectedLayers) }
    val tcpHeader = packet.transportHeader as? TcpHeader
    LazyColumn(modifier.fillMaxWidth(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 32.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        item {
            Text("${packet.primaryProtocol} 패킷 검사", style = MaterialTheme.typography.headlineSmall)
            Text("${displayTime(packet.timestampMillis)} · ${packet.totalLength} B · ${packet.direction.symbol} ${transportLabel(packet.transport)}", style = MonoTextStyle)
            Text("${packet.captureSource.label} · ${packet.interfaceName}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OsiLayer.entries.forEach { layer -> FilterChip(selected = layer in selectedLayers, onClick = { onToggleLayer(layer) }, label = { Text(layer.name) }, leadingIcon = { Text("●", color = layerColor(layer)) }) }
                FilterChip(selected = showHex, onClick = { showHex = !showHex }, label = { Text("Hex/ASCII") })
            }
        }
        OsiLayer.entries.filter { it in selectedLayers }.forEach { layer ->
            item(key = layer) {
                SectionCard("${layer.name} · ${layer.label}") {
                    val rows = tables[layer]
                    if (rows.isNullOrEmpty()) {
                        Text(if (layer == OsiLayer.L2 && packet.captureSource == CaptureSource.LIVE_VPN) "VPN(L3+) 미포함 · Android 비루팅 VpnService TUN은 IP부터 수집하므로 Ethernet MAC·ARP 헤더가 없습니다. 시뮬레이션 또는 Ethernet PCAP에서 L2를 확인하세요." else "이 패킷에는 ${layer.name} 헤더가 없습니다.", style = MaterialTheme.typography.bodyMedium)
                    } else {
                        rows.forEach { (label, value) ->
                            if (layer == OsiLayer.L4 && label == "Flags" && tcpHeader != null) {
                                Text("TCP Flags", style = MaterialTheme.typography.labelSmall)
                                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("SYN", "ACK", "PSH", "FIN", "RST", "URG", "ECE", "CWR").forEach { flag ->
                                        val active = flag in tcpHeader.flags
                                        Surface(color = if (active) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.small) {
                                            Text("${if (active) "● " else ""}$flag", Modifier.padding(6.dp), style = MaterialTheme.typography.labelSmall)
                                        }
                                    }
                                }
                            } else DetailRow(label, value)
                        }
                        // The shared compact summary limits HTTP fields; detail inspection shows every header.
                        if (layer == OsiLayer.L7) (packet.appHeader as? HttpHeader)?.let { http ->
                            HorizontalDivider()
                            Text("전체 HTTP Headers", style = MaterialTheme.typography.labelLarge)
                            http.headers.forEach { (name, value) -> DetailRow(name, value) }
                        }
                    }
                }
            }
        }
        if (selectedLayers.isEmpty()) item { Text("헤더 계층을 선택하면 구조화된 필드가 표시됩니다.", style = MaterialTheme.typography.bodyMedium) }
        packet.note?.let { note -> item { Text(note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) } }
        if (showHex) item { SectionCard("Raw payload · Hex / ASCII") { HexDumpView(packet) } }
    }
}
