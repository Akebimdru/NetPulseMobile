package com.netpulse.mobile.ui.state

import com.netpulse.core.CapturedPacket
import com.netpulse.core.NetworkTransport
import com.netpulse.core.OsiLayer
import com.netpulse.core.PacketDirection

enum class AppTab(val label: String) {
    DASHBOARD("네트워크"),
    PACKETS("패킷 흐름"),
    PERMISSIONS("권한 센터")
}

enum class CaptureMode(val label: String, val subtitle: String) {
    LIVE_VPN("실기기 VPN 캡처", "비루팅 VpnService (L3 IP ~ L7 실시간 측정)"),
    SIMULATION("L2~L7 시뮬레이션", "Wi-Fi ↔ 5G 전환 & L2 MAC 헤더 포함")
}

enum class PermissionKey {
    VPN_CONSENT,
    POST_NOTIFICATIONS,
    LOCATION_WIFI,
    NEARBY_WIFI_DEVICES,
    READ_PHONE_STATE,
    IGNORE_BATTERY_OPT
}

enum class PermissionStatus(val label: String) {
    GRANTED("허용됨"),
    DENIED("허용 필요"),
    PERMANENTLY_DENIED("설정에서 허용"),
    NOT_REQUIRED("불필요")
}

data class PermissionItem(
    val key: PermissionKey,
    val title: String,
    val androidPermissions: List<String>,
    val description: String,
    val requiredFor: String,
    val isRequired: Boolean,
    val status: PermissionStatus
)

data class InterfaceIpInfo(
    val interfaceName: String,
    val displayName: String,
    val transport: NetworkTransport,
    val ipv4Addresses: List<String>,
    val ipv6Addresses: List<String>,
    val macAddress: String?,
    val macUnavailableReason: String? = null,
    val isUp: Boolean,
    val mtu: Int
)

data class ActiveNetworkInfo(
    val transport: NetworkTransport,
    val interfaceName: String?,
    val isDefault: Boolean,
    val isValidated: Boolean,
    val linkDownKbps: Int,
    val linkUpKbps: Int,
    val ssid: String? = null,
    val bssid: String? = null,
    val signalDbm: Int? = null,
    val frequencyMhz: Int? = null,
    val cellularNetworkType: String? = null,
    val localIpv4: String? = null,
    val localIpv6: String? = null
)

data class NetworkTransitionEvent(
    val id: Long,
    val timestampMillis: Long,
    val title: String,
    val detail: String,
    val fromTransport: NetworkTransport?,
    val toTransport: NetworkTransport?,
    val newLocalIp: String?
)

data class TrafficSample(
    val timestampMillis: Long,
    val wifiPacketsPerSec: Int,
    val cellularPacketsPerSec: Int,
    val otherPacketsPerSec: Int,
    val totalBytesPerSec: Long,
    val handoverMarkerLabel: String? = null
)

data class PublicIpState(
    val ipv4: String? = null,
    val ipv6: String? = null,
    val isLoading: Boolean = false,
    val lastUpdatedMillis: Long? = null,
    val errorMessage: String? = null
)

data class PacketFilterState(
    val selectedLayers: Set<OsiLayer> = setOf(OsiLayer.L2, OsiLayer.L3, OsiLayer.L4, OsiLayer.L7),
    val directionFilter: PacketDirection? = null,
    val transportFilter: NetworkTransport? = null,
    val protocolFilter: String? = null,
    val searchQuery: String = ""
)

data class MainUiState(
    val selectedTab: AppTab = AppTab.DASHBOARD,
    val captureMode: CaptureMode = CaptureMode.SIMULATION,
    val isCapturing: Boolean = false,
    val publicIp: PublicIpState = PublicIpState(),
    val activeNetworks: List<ActiveNetworkInfo> = emptyList(),
    val interfaces: List<InterfaceIpInfo> = emptyList(),
    val transitions: List<NetworkTransitionEvent> = emptyList(),
    val trafficHistory: List<TrafficSample> = emptyList(),
    val filteredPackets: List<CapturedPacket> = emptyList(),
    val totalPacketsCount: Int = 0,
    val inboundCount: Int = 0,
    val outboundCount: Int = 0,
    val totalBytes: Long = 0L,
    val filter: PacketFilterState = PacketFilterState(),
    val selectedPacket: CapturedPacket? = null,
    val detailSelectedLayers: Set<OsiLayer> = setOf(OsiLayer.L2, OsiLayer.L3, OsiLayer.L4, OsiLayer.L7),
    val permissions: List<PermissionItem> = emptyList(),
    val bannerMessage: String? = null,
    val pcapStatusMessage: String? = null
) {
    val primaryLocalIpv4: String?
        get() = activeNetworks.firstOrNull { it.isDefault }?.localIpv4
            ?: activeNetworks.firstOrNull()?.localIpv4
            ?: interfaces.firstOrNull { it.isUp && it.ipv4Addresses.isNotEmpty() }?.ipv4Addresses?.firstOrNull()

    val primaryLocalIpv6: String?
        get() = activeNetworks.firstOrNull { it.isDefault }?.localIpv6
            ?: interfaces.firstOrNull { it.isUp && it.ipv6Addresses.isNotEmpty() }?.ipv6Addresses?.firstOrNull()

    val missingRequiredPermissionCount: Int
        get() = permissions.count { it.isRequired && it.status != PermissionStatus.GRANTED && it.status != PermissionStatus.NOT_REQUIRED }

    val missingOptionalPermissionCount: Int
        get() = permissions.count { !it.isRequired && it.status != PermissionStatus.GRANTED && it.status != PermissionStatus.NOT_REQUIRED }
}
