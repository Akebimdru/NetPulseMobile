package com.netpulse.mobile.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.netpulse.mobile.ui.state.*

@Composable
fun PermissionCenterScreen(state: MainUiState, actions: CaptureActions, modifier: Modifier = Modifier) {
    LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        item {
            Text("권한 센터", style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.height(8.dp))
            Text("필요한 기능과 권한을 확인하고 직접 선택하세요. 선택 권한 없이도 기본 IP와 패킷 검사를 사용할 수 있습니다.", style = MaterialTheme.typography.bodyMedium)
        }
        item { Button(onClick = actions::onRequestAllMissingPermissions, enabled = state.missingRequiredPermissionCount > 0, modifier = Modifier.fillMaxWidth()) { Text("필수 권한 모두 요청") } }
        listOf(true, false).forEach { required ->
            item { Text(if (required) "필수 권한" else "상세 네트워크 정보 권한 (선택)", style = MaterialTheme.typography.titleMedium) }
            state.permissions.filter { it.isRequired == required }.forEach { permission ->
                item(key = permission.key) {
                    SectionCard(permissionTitle(permission.key)) {
                        val granted = permission.status == PermissionStatus.GRANTED || permission.status == PermissionStatus.NOT_REQUIRED
                        SuggestionChip(onClick = {}, label = { Text(permission.status.label) })
                        Text(permission.description, style = MaterialTheme.typography.bodyMedium)
                        Text("사용 기능 · ${permission.requiredFor}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (!granted) OutlinedButton(onClick = { if (permission.status == PermissionStatus.PERMANENTLY_DENIED) actions.onOpenAppSettings() else actions.onRequestPermission(permission) }) {
                            Text(if (permission.status == PermissionStatus.PERMANENTLY_DENIED) "앱 설정 열기" else "권한 요청")
                        }
                    }
                }
            }
        }
        item {
            SectionCard("Android 캡처 범위 안내") {
                Text("비루팅 VpnService는 TUN 인터페이스의 L3 IP 패킷부터 수집합니다. 실제 Wi-Fi Ethernet 헤더나 다른 기기의 MAC 주소를 읽는 기능은 제공하지 않습니다.", style = MaterialTheme.typography.bodyMedium)
                Text("L2 MAC·ARP는 L2~L7 시뮬레이션 또는 Ethernet 링크 타입 PCAP에서 확인하세요. TLS 암호문은 복호화하지 않으며 관찰 가능한 ClientHello의 SNI·ALPN만 표시합니다.", style = MaterialTheme.typography.bodySmall)
                Text("VPN 동의는 Android 시스템 화면에서 처리됩니다. 다른 VPN 연결과 함께 사용할 수 없을 수 있습니다.", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

private fun permissionTitle(key: PermissionKey) = when (key) {
    PermissionKey.VPN_CONSENT -> "VPN 캡처 동의"
    PermissionKey.POST_NOTIFICATIONS -> "알림 권한"
    PermissionKey.LOCATION_WIFI -> "위치 · Wi-Fi SSID / BSSID"
    PermissionKey.NEARBY_WIFI_DEVICES -> "기기 주변 Wi-Fi"
    PermissionKey.READ_PHONE_STATE -> "전화 상태 · 5G / LTE 구분"
    PermissionKey.IGNORE_BATTERY_OPT -> "배터리 최적화 제외"
}
