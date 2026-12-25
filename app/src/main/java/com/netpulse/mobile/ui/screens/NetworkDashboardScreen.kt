package com.netpulse.mobile.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import com.netpulse.mobile.ui.components.TrafficFlowChart
import com.netpulse.mobile.ui.state.*
import com.netpulse.mobile.ui.theme.*

@Composable
fun NetworkDashboardScreen(state: MainUiState, actions: CaptureActions, modifier: Modifier = Modifier) {
    LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        item {
            SectionCard("현재 내 IP 주소") {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("LOCAL / PUBLIC", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    IconButton(onClick = actions::onRefreshNetworkAndPublicIp, enabled = !state.publicIp.isLoading) {
                        Icon(Icons.Outlined.Refresh, "네트워크와 공인 IP 새로고침")
                    }
                }
                IpRow("기본 로컬 IPv4", state.primaryLocalIpv4, true)
                IpRow("로컬 IPv6", state.primaryLocalIpv6)
                HorizontalDivider()
                IpRow("공인 IPv4", state.publicIp.ipv4)
                IpRow("공인 IPv6", state.publicIp.ipv6)
                if (state.publicIp.isLoading) LinearProgressIndicator(Modifier.fillMaxWidth())
                state.publicIp.errorMessage?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                state.publicIp.lastUpdatedMillis?.let { Text("최근 갱신 ${displayTime(it)}", style = MaterialTheme.typography.labelSmall) }
                Text("공인 IP는 외부 조회 서비스를 통해 확인합니다. IPv6가 없는 연결에서는 표시되지 않습니다.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("활성 네트워크", style = MaterialTheme.typography.titleMedium)
                if (state.activeNetworks.isEmpty()) Text("연결된 네트워크가 없습니다.", style = MaterialTheme.typography.bodyMedium)
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    state.activeNetworks.forEach { network ->
                        SectionCard(transportLabel(network.transport), Modifier.width(280.dp)) {
                            Text(if (network.isDefault) "● 기본 경로" else "대기 / 병렬 연결", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge)
                            Text(if (network.isValidated) "인터넷 연결 확인됨" else "인터넷 연결 미확인", style = MaterialTheme.typography.bodySmall)
                            network.ssid?.let { DetailRow("SSID", it) }
                            network.bssid?.let { DetailRow("BSSID · AP MAC", it) }
                            network.cellularNetworkType?.let { DetailRow("모바일 네트워크", it) }
                            network.signalDbm?.let { Text("RSSI $it dBm · ${network.frequencyMhz?.let { mhz -> "$mhz MHz" } ?: "주파수 미확인"}", style = MonoTextStyle) }
                            DetailRow("링크 추정치 ↓ / ↑", "${network.linkDownKbps} / ${network.linkUpKbps} Kbps")
                            DetailRow(network.interfaceName ?: "인터페이스", network.localIpv4 ?: network.localIpv6)
                        }
                    }
                }
                if (state.captureMode == CaptureMode.SIMULATION) OutlinedButton(onClick = actions::onTriggerSimulatedHandover) { Text("Wi-Fi ↔ 5G 전환 시뮬레이션") }
            }
        }
        item { SectionCard("TRAFFIC MONITOR") { TrafficFlowChart(state.trafficHistory) } }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Kpi("전체 패킷", state.totalPacketsCount.toString(), Modifier.weight(1f))
                Kpi("수신 ↓", state.inboundCount.toString(), Modifier.weight(1f))
            }
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Kpi("송신 ↑", state.outboundCount.toString(), Modifier.weight(1f))
                Kpi("전체 바이트", byteSize(state.totalBytes), Modifier.weight(1f))
            }
        }
        item { Text("네트워크 인터페이스", style = MaterialTheme.typography.titleMedium) }
        if (state.interfaces.isEmpty()) item { Text("인터페이스 정보를 불러오는 중입니다.", style = MaterialTheme.typography.bodySmall) }
        items(state.interfaces, key = { it.interfaceName }) { info ->
            var expanded by rememberSaveable(info.interfaceName) { mutableStateOf(false) }
            Card(onClick = { expanded = !expanded }) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("${info.interfaceName} · ${if (info.isUp) "UP" else "DOWN"} ${if (expanded) "−" else "+"}", style = MonoTextStyle)
                    Text(info.displayName, style = MaterialTheme.typography.bodySmall)
                    if (expanded) {
                        DetailRow("IPv4", info.ipv4Addresses.joinToString("\n"))
                        DetailRow("IPv6", info.ipv6Addresses.joinToString("\n"))
                        DetailRow("MTU", info.mtu.toString())
                        DetailRow("MAC", info.macAddress ?: info.macUnavailableReason ?: "Android에서 제공하지 않음")
                    }
                }
            }
        }
        item { Text("네트워크 전환 기록", style = MaterialTheme.typography.titleMedium) }
        if (state.transitions.isEmpty()) item { Text("네트워크 전환과 IP 변경이 여기에 기록됩니다.", style = MaterialTheme.typography.bodySmall) }
        items(state.transitions.sortedByDescending { it.timestampMillis }, key = { it.id }) { event ->
            SectionCard(event.title) {
                Text(displayTime(event.timestampMillis), style = MonoTextStyle, color = MaterialTheme.colorScheme.primary)
                Text("${event.fromTransport?.let(::transportLabel) ?: "연결 없음"} → ${event.toTransport?.let(::transportLabel) ?: "연결 없음"}", style = MaterialTheme.typography.labelLarge)
                Text(event.detail, style = MaterialTheme.typography.bodySmall)
                event.newLocalIp?.let { DetailRow("변경된 IP", it) }
            }
        }
    }
}

@Composable
private fun IpRow(label: String, value: String?, hero: Boolean = false) {
    val clipboard = LocalClipboardManager.current
    Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value ?: "확인되지 않음", style = if (hero && value != null) MonoHeadlineStyle else MonoTextStyle)
        }
        IconButton(onClick = { value?.let { clipboard.setText(AnnotatedString(it)) } }, enabled = value != null) { Icon(Icons.Outlined.ContentCopy, "$label 복사") }
    }
}

@Composable
private fun Kpi(label: String, value: String, modifier: Modifier) {
    SectionCard(label, modifier) { Text(value, style = MonoHeadlineStyle) }
}
