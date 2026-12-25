package com.netpulse.mobile.ui.screens

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.netpulse.core.*
import com.netpulse.mobile.ui.components.*
import com.netpulse.mobile.ui.state.*

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun PacketFlowScreen(state: MainUiState, actions: CaptureActions, modifier: Modifier = Modifier) {
    LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        stickyHeader {
            Surface(shadowElevation = 4.dp) {
                LayerSelectorBar(state.filter.selectedLayers, actions::onToggleLayer, actions::onSelectAllLayers, Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface).padding(horizontal = 16.dp, vertical = 8.dp))
            }
        }
        item {
            Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                OutlinedTextField(value = state.filter.searchQuery, onValueChange = actions::onSetSearchQuery, label = { Text("IP, MAC, Port, Host / SNI 검색") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                FilterRow {
                    listOf(null to "전체 방향", PacketDirection.INBOUND to "수신 ↓", PacketDirection.OUTBOUND to "송신 ↑", PacketDirection.LOCAL to "로컬").forEach { (value, label) -> FilterChip(selected = state.filter.directionFilter == value, onClick = { actions.onSetDirectionFilter(value) }, label = { Text(label) }) }
                }
                FilterRow {
                    listOf(null to "전체 네트워크", NetworkTransport.WIFI to "Wi-Fi", NetworkTransport.CELLULAR to "Cellular", NetworkTransport.VPN to "VPN").forEach { (value, label) -> FilterChip(selected = state.filter.transportFilter == value, onClick = { actions.onSetTransportFilter(value) }, label = { Text(label) }) }
                }
                FilterRow {
                    (listOf<String?>(null) + listOf("TCP", "UDP", "DNS", "HTTP", "TLS", "ICMP", "ARP")).forEach { value -> FilterChip(selected = state.filter.protocolFilter == value, onClick = { actions.onSetProtocolFilter(value) }, label = { Text(value ?: "전체 프로토콜") }) }
                }
                FilterRow {
                    TextButton(onClick = actions::onClearPackets) { Text("기록 지우기") }
                    TextButton(onClick = actions::onImportPcapClick) { Text("PCAP 가져오기") }
                    TextButton(onClick = actions::onExportPcapClick) { Text("PCAP 내보내기") }
                }
                Text("${state.filteredPackets.size}개 표시 / 전체 ${state.totalPacketsCount}개", style = MaterialTheme.typography.labelSmall)
                if (state.filter.selectedLayers.isEmpty()) Text("선택한 계층이 없습니다. 패킷 요약만 표시합니다.", style = MaterialTheme.typography.bodySmall)
            }
        }
        if (state.filteredPackets.isEmpty()) item {
            SectionCard("표시할 패킷이 없습니다", Modifier.padding(16.dp)) {
                Text("캡처를 시작하거나 PCAP을 가져오세요. 캡처 중이라면 검색어와 필터를 확인하세요.")
                if (!state.isCapturing) Button(onClick = actions::onToggleCapture) { Text("캡처 시작") }
                OutlinedButton(onClick = actions::onImportPcapClick) { Text("PCAP 가져오기") }
            }
        }
        items(state.filteredPackets, key = { it.id }, contentType = { "packet" }) { packet ->
            PacketCard(packet, state.filter.selectedLayers, { actions.onSelectPacket(packet) }, Modifier.padding(horizontal = 16.dp))
        }
    }
}

@Composable
private fun FilterRow(content: @Composable RowScope.() -> Unit) {
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp), content = content)
}
