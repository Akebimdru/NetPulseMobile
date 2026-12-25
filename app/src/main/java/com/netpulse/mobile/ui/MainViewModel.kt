package com.netpulse.mobile.ui

import android.app.Activity
import android.app.Application
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.netpulse.core.CapturedPacket
import com.netpulse.core.DnsHeader
import com.netpulse.core.HttpHeader
import com.netpulse.core.NetworkTransport
import com.netpulse.core.OsiLayer
import com.netpulse.core.PacketDirection
import com.netpulse.core.TlsClientHelloHeader
import com.netpulse.mobile.data.CaptureDataSnapshot
import com.netpulse.mobile.data.CaptureRepository
import com.netpulse.mobile.platform.CaptureBus
import com.netpulse.mobile.platform.NetworkMonitor
import com.netpulse.mobile.platform.NetworkSnapshot
import com.netpulse.mobile.platform.PacketCaptureVpnService
import com.netpulse.mobile.platform.PermissionManager
import com.netpulse.mobile.platform.PublicIpResolver
import com.netpulse.mobile.ui.state.AppTab
import com.netpulse.mobile.ui.state.CaptureActions
import com.netpulse.mobile.ui.state.CaptureMode
import com.netpulse.mobile.ui.state.MainUiState
import com.netpulse.mobile.ui.state.PacketFilterState
import com.netpulse.mobile.ui.state.PermissionItem
import com.netpulse.mobile.ui.state.PermissionKey
import com.netpulse.mobile.ui.state.PermissionStatus
import com.netpulse.mobile.ui.state.PublicIpState
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.InputStream
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

sealed interface MainUiEvent {
    data class RequestRuntimePermissions(val permissions: Array<String>) : MainUiEvent {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is RequestRuntimePermissions) return false
            return permissions.contentEquals(other.permissions)
        }

        override fun hashCode(): Int = permissions.contentHashCode()
    }

    data object RequestVpnConsent : MainUiEvent
    data object RequestIgnoreBatteryOptimization : MainUiEvent
    data object OpenAppSettings : MainUiEvent
    data object LaunchPcapImportPicker : MainUiEvent
    data class LaunchPcapExportPicker(val suggestedFileName: String) : MainUiEvent
}

class MainViewModel(application: Application) : AndroidViewModel(application), CaptureActions {

    val permissionManager = PermissionManager(application)
    private val networkMonitor = NetworkMonitor(application)
    private val publicIpResolver = PublicIpResolver()
    private val captureRepository = CaptureRepository(viewModelScope)

    private val _events = MutableSharedFlow<MainUiEvent>(
        replay = 0,
        extraBufferCapacity = 16,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    val events: SharedFlow<MainUiEvent> = _events.asSharedFlow()

    private val _uiState = MutableStateFlow(
        MainUiState(
            permissions = permissionManager.buildPermissionItems()
        )
    )
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private var latestNetworkSnapshot: NetworkSnapshot = NetworkSnapshot()
    private var latestCaptureSnapshot: CaptureDataSnapshot = CaptureDataSnapshot()
    private var latestVpnRunning: Boolean = false
    private var lastObservedPrimaryTransport: NetworkTransport? = null

    private var pendingLiveVpnStart: Boolean = false
    private var pendingRequestVpnAfterRuntimePerms: Boolean = false
    private var publicIpJob: Job? = null

    init {
        networkMonitor.start()

        viewModelScope.launch {
            networkMonitor.snapshot.collect { snapshot ->
                val prevTransport = lastObservedPrimaryTransport
                if (prevTransport != null && prevTransport != snapshot.primaryTransport) {
                    captureRepository.notifyRealNetworkHandover(
                        "${prevTransport.displayName} → ${snapshot.primaryTransport.displayName}"
                    )
                }
                lastObservedPrimaryTransport = snapshot.primaryTransport

                latestNetworkSnapshot = snapshot
                CaptureBus.updateNetworkMetadata(
                    transport = snapshot.primaryTransport,
                    interfaceName = snapshot.primaryInterfaceName,
                    localIps = snapshot.localIps
                )
                recomputeUiState()
            }
        }

        viewModelScope.launch {
            captureRepository.snapshot.collect { snapshot ->
                latestCaptureSnapshot = snapshot
                recomputeUiState()
            }
        }

        viewModelScope.launch {
            captureRepository.isVpnRunning.collect { running ->
                latestVpnRunning = running
                recomputeUiState()
            }
        }

        viewModelScope.launch {
            CaptureBus.vpnErrors.collect { errorMsg ->
                _uiState.update { it.copy(bannerMessage = errorMsg) }
            }
        }

        refreshPublicIp()
    }

    override fun onCleared() {
        captureRepository.stopSimulation()
        networkMonitor.stop()
        super.onCleared()
    }

    // --- CaptureActions ---

    override fun onSelectTab(tab: AppTab) {
        _uiState.update { it.copy(selectedTab = tab) }
    }

    override fun onSelectCaptureMode(mode: CaptureMode) {
        val current = _uiState.value
        if (current.captureMode == mode) return

        // Stop active capture from the previous mode cleanly
        if (current.captureMode == CaptureMode.SIMULATION && latestCaptureSnapshot.isSimulating) {
            captureRepository.stopSimulation()
        } else if (current.captureMode == CaptureMode.LIVE_VPN && latestVpnRunning) {
            PacketCaptureVpnService.stop(getApplication())
        }

        pendingLiveVpnStart = false
        _uiState.update {
            it.copy(
                captureMode = mode,
                bannerMessage = when (mode) {
                    CaptureMode.LIVE_VPN -> "실기기 VPN 캡처 모드로 전환했습니다. 시작 버튼을 누르면 로컬 TUN 인터페이스로 L3~L7 패킷을 수집합니다."
                    CaptureMode.SIMULATION -> "L2~L7 시뮬레이션 모드로 전환했습니다. 권한 없이 Wi-Fi ↔ 5G 전환 및 L2 MAC 헤더를 확인할 수 있습니다."
                }
            )
        }
        recomputeUiState()
    }

    override fun onToggleCapture() {
        val current = _uiState.value
        when (current.captureMode) {
            CaptureMode.SIMULATION -> {
                if (latestCaptureSnapshot.isSimulating) {
                    captureRepository.stopSimulation()
                } else {
                    if (latestVpnRunning) {
                        PacketCaptureVpnService.stop(getApplication())
                    }
                    captureRepository.startSimulation()
                }
            }

            CaptureMode.LIVE_VPN -> {
                if (latestVpnRunning) {
                    pendingLiveVpnStart = false
                    PacketCaptureVpnService.stop(getApplication())
                } else {
                    if (latestCaptureSnapshot.isSimulating) {
                        captureRepository.stopSimulation()
                    }
                    startLiveVpnWithPermissionChecks()
                }
            }
        }
    }

    override fun onClearPackets() {
        captureRepository.clearPackets()
        _uiState.update {
            it.copy(
                selectedPacket = null,
                pcapStatusMessage = null
            )
        }
    }

    override fun onRefreshNetworkAndPublicIp() {
        networkMonitor.refresh()
        refreshPublicIp()
    }

    override fun onToggleLayer(layer: OsiLayer) {
        _uiState.update { state ->
            val updated = state.filter.selectedLayers.toMutableSet().apply {
                if (!add(layer)) remove(layer)
            }
            val newFilter = state.filter.copy(selectedLayers = updated)
            state.copy(
                filter = newFilter,
                filteredPackets = applyFilters(latestCaptureSnapshot.packets, newFilter)
            )
        }
    }

    override fun onSelectAllLayers() {
        _uiState.update { state ->
            val newFilter = state.filter.copy(
                selectedLayers = OsiLayer.entries.toSet()
            )
            state.copy(
                filter = newFilter,
                filteredPackets = applyFilters(latestCaptureSnapshot.packets, newFilter)
            )
        }
    }

    override fun onSetDirectionFilter(direction: PacketDirection?) {
        updateFilter { it.copy(directionFilter = direction) }
    }

    override fun onSetTransportFilter(transport: NetworkTransport?) {
        updateFilter { it.copy(transportFilter = transport) }
    }

    override fun onSetProtocolFilter(protocol: String?) {
        updateFilter { it.copy(protocolFilter = protocol) }
    }

    override fun onSetSearchQuery(query: String) {
        updateFilter { it.copy(searchQuery = query) }
    }

    override fun onSelectPacket(packet: CapturedPacket?) {
        _uiState.update { it.copy(selectedPacket = packet) }
    }

    override fun onToggleDetailLayer(layer: OsiLayer) {
        _uiState.update { state ->
            val updated = state.detailSelectedLayers.toMutableSet().apply {
                if (!add(layer)) remove(layer)
            }
            state.copy(detailSelectedLayers = updated)
        }
    }

    override fun onRequestPermission(item: PermissionItem) {
        if (item.status == PermissionStatus.PERMANENTLY_DENIED) {
            _events.tryEmit(MainUiEvent.OpenAppSettings)
            return
        }

        when (item.key) {
            PermissionKey.VPN_CONSENT -> {
                _events.tryEmit(MainUiEvent.RequestVpnConsent)
            }

            PermissionKey.IGNORE_BATTERY_OPT -> {
                _events.tryEmit(MainUiEvent.RequestIgnoreBatteryOptimization)
            }

            PermissionKey.POST_NOTIFICATIONS,
            PermissionKey.LOCATION_WIFI,
            PermissionKey.NEARBY_WIFI_DEVICES,
            PermissionKey.READ_PHONE_STATE -> {
                val perms = permissionManager.runtimePermissionsFor(item)
                if (perms.isNotEmpty()) {
                    permissionManager.markRequested(perms.toList())
                    _events.tryEmit(MainUiEvent.RequestRuntimePermissions(perms))
                }
            }
        }
    }

    override fun onRequestAllMissingPermissions() {
        val missingRuntime = permissionManager.allMissingRuntimePermissions()
        val needsVpn = !permissionManager.isVpnConsentGranted()

        when {
            missingRuntime.isNotEmpty() -> {
                pendingRequestVpnAfterRuntimePerms = needsVpn
                permissionManager.markRequested(missingRuntime.toList())
                _events.tryEmit(MainUiEvent.RequestRuntimePermissions(missingRuntime))
            }

            needsVpn -> {
                _events.tryEmit(MainUiEvent.RequestVpnConsent)
            }

            else -> {
                _uiState.update {
                    it.copy(bannerMessage = "필수 및 런타임 권한이 모두 허용되어 있습니다.")
                }
            }
        }
    }

    override fun onOpenAppSettings() {
        _events.tryEmit(MainUiEvent.OpenAppSettings)
    }

    override fun onExportPcapClick() {
        if (latestCaptureSnapshot.packets.isEmpty()) {
            _uiState.update {
                it.copy(bannerMessage = "내보낼 패킷이 없습니다. 먼저 캡처를 시작하거나 PCAP 파일을 불러오세요.")
            }
            return
        }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        _events.tryEmit(MainUiEvent.LaunchPcapExportPicker("netpulse_$stamp.pcap"))
    }

    override fun onImportPcapClick() {
        _events.tryEmit(MainUiEvent.LaunchPcapImportPicker)
    }

    override fun onTriggerSimulatedHandover() {
        captureRepository.triggerSimulatedHandover()
        _uiState.update {
            it.copy(bannerMessage = "시뮬레이션 Wi-Fi ↔ 5G 네트워크 전환 이벤트를 생성했습니다.")
        }
    }

    override fun onDismissBanner() {
        _uiState.update { it.copy(bannerMessage = null, pcapStatusMessage = null) }
    }

    // --- Activity Callbacks ---

    fun onPermissionsResult(results: Map<String, Boolean>, activity: Activity?) {
        if (results.isNotEmpty()) {
            permissionManager.markRequested(results.keys)
        }
        refreshPermissions(activity)
        networkMonitor.refresh()

        if (pendingLiveVpnStart) {
            if (permissionManager.isPostNotificationsGranted()) {
                if (permissionManager.isVpnConsentGranted()) {
                    pendingLiveVpnStart = false
                    PacketCaptureVpnService.start(getApplication())
                    _uiState.update { it.copy(bannerMessage = null) }
                } else {
                    _uiState.update {
                        it.copy(bannerMessage = "알림 권한이 허용되었습니다. 이어서 로컬 VPN 연결 승인을 진행합니다.")
                    }
                    _events.tryEmit(MainUiEvent.RequestVpnConsent)
                }
            } else {
                pendingLiveVpnStart = false
                _uiState.update {
                    it.copy(bannerMessage = "Android 13+ 포그라운드 VPN 캡처를 위해 알림 권한이 필요합니다.")
                }
            }
            return
        }

        if (pendingRequestVpnAfterRuntimePerms) {
            pendingRequestVpnAfterRuntimePerms = false
            if (!permissionManager.isVpnConsentGranted()) {
                _events.tryEmit(MainUiEvent.RequestVpnConsent)
            }
        }
    }

    fun onVpnConsentResult(granted: Boolean) {
        refreshPermissions(activity = null)
        if (granted) {
            val shouldAutoStart = pendingLiveVpnStart || _uiState.value.captureMode == CaptureMode.LIVE_VPN
            pendingLiveVpnStart = false
            if (shouldAutoStart) {
                PacketCaptureVpnService.start(getApplication())
                _uiState.update {
                    it.copy(bannerMessage = "로컬 VPN 캡처를 시작했습니다. 실시간 L3~L7 패킷을 수집 중입니다.")
                }
            } else {
                _uiState.update {
                    it.copy(bannerMessage = "로컬 VPN 캡처 승인이 완료되었습니다.")
                }
            }
        } else {
            pendingLiveVpnStart = false
            _uiState.update {
                it.copy(bannerMessage = "VPN 승인이 취소되었습니다. 실기기 VPN 캡처를 사용하려면 시스템 VPN 동의를 허용해 주세요.")
            }
        }
    }

    fun onResumeRefresh(activity: Activity?) {
        refreshPermissions(activity)
        networkMonitor.refresh()
    }

    fun importPcap(inputStream: InputStream, displayName: String?) {
        viewModelScope.launch {
            try {
                val count = inputStream.use { stream ->
                    captureRepository.importPcap(
                        inputStream = stream,
                        localIps = latestNetworkSnapshot.localIps
                    )
                }
                val label = displayName ?: "선택한 PCAP 파일"
                val message = if (count > 0) {
                    "$label 에서 패킷 ${count}개를 불러왔습니다."
                } else {
                    "$label 에서 유효한 PCAP 패킷을 찾지 못했습니다."
                }
                _uiState.update {
                    it.copy(
                        selectedTab = if (count > 0) AppTab.PACKETS else it.selectedTab,
                        pcapStatusMessage = message,
                        bannerMessage = message
                    )
                }
            } catch (t: Throwable) {
                val err = "PCAP 가져오기 실패: ${t.localizedMessage ?: "파일 형식을 확인하세요."}"
                _uiState.update { it.copy(pcapStatusMessage = err, bannerMessage = err) }
            }
        }
    }

    fun exportPcap(outputStream: OutputStream, displayName: String?) {
        viewModelScope.launch {
            try {
                val count = outputStream.use { stream ->
                    captureRepository.exportPcap(stream)
                }
                val label = displayName ?: "PCAP 파일"
                val message = "$label 로 패킷 ${count}개를 저장했습니다."
                _uiState.update { it.copy(pcapStatusMessage = message, bannerMessage = message) }
            } catch (t: Throwable) {
                val err = "PCAP 내보내기 실패: ${t.localizedMessage ?: "저장 권한을 확인하세요."}"
                _uiState.update { it.copy(pcapStatusMessage = err, bannerMessage = err) }
            }
        }
    }

    // --- Internal Helpers ---

    private fun startLiveVpnWithPermissionChecks() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            !permissionManager.isPostNotificationsGranted()
        ) {
            pendingLiveVpnStart = true
            val notifPerm = arrayOf(android.Manifest.permission.POST_NOTIFICATIONS)
            permissionManager.markRequested(notifPerm.toList())
            _uiState.update {
                it.copy(bannerMessage = "실기기 VPN 포그라운드 서비스 표시를 위해 알림 권한을 먼저 허용해 주세요.")
            }
            _events.tryEmit(MainUiEvent.RequestRuntimePermissions(notifPerm))
            return
        }

        if (!permissionManager.isVpnConsentGranted()) {
            pendingLiveVpnStart = true
            _uiState.update {
                it.copy(bannerMessage = "실기기 패킷 캡처를 시작하려면 Android VPN 연결 승인이 필요합니다.")
            }
            _events.tryEmit(MainUiEvent.RequestVpnConsent)
            return
        }

        pendingLiveVpnStart = false
        PacketCaptureVpnService.start(getApplication())
        _uiState.update { it.copy(bannerMessage = null) }
    }

    private fun refreshPermissions(activity: Activity?) {
        val updatedItems = permissionManager.buildPermissionItems(activity)
        _uiState.update { it.copy(permissions = updatedItems) }
    }

    private fun refreshPublicIp() {
        publicIpJob?.cancel()
        publicIpJob = viewModelScope.launch {
            _uiState.update { state ->
                state.copy(
                    publicIp = state.publicIp.copy(isLoading = true, errorMessage = null)
                )
            }
            val resolved: PublicIpState = publicIpResolver.resolve()
            _uiState.update { state ->
                state.copy(publicIp = resolved)
            }
        }
    }

    private fun updateFilter(transform: (PacketFilterState) -> PacketFilterState) {
        _uiState.update { state ->
            val nextFilter = transform(state.filter)
            state.copy(
                filter = nextFilter,
                filteredPackets = applyFilters(latestCaptureSnapshot.packets, nextFilter)
            )
        }
    }

    private fun recomputeUiState() {
        _uiState.update { state ->
            val isCapturing = when (state.captureMode) {
                CaptureMode.LIVE_VPN -> latestVpnRunning
                CaptureMode.SIMULATION -> latestCaptureSnapshot.isSimulating
            }
            val mergedTransitions = (latestNetworkSnapshot.transitions + latestCaptureSnapshot.simulatedTransitions)
                .sortedByDescending { it.timestampMillis }
                .take(80)

            state.copy(
                isCapturing = isCapturing,
                activeNetworks = latestNetworkSnapshot.activeNetworks,
                interfaces = latestNetworkSnapshot.interfaces,
                transitions = mergedTransitions,
                trafficHistory = latestCaptureSnapshot.trafficHistory,
                filteredPackets = applyFilters(latestCaptureSnapshot.packets, state.filter),
                totalPacketsCount = latestCaptureSnapshot.totalPacketsCount,
                inboundCount = latestCaptureSnapshot.inboundCount,
                outboundCount = latestCaptureSnapshot.outboundCount,
                totalBytes = latestCaptureSnapshot.totalBytes
            )
        }
    }

    private fun applyFilters(
        packets: List<CapturedPacket>,
        filter: PacketFilterState
    ): List<CapturedPacket> {
        val query = filter.searchQuery.trim().lowercase()
        val protoFilter = filter.protocolFilter?.uppercase()

        return packets.filter { packet ->
            if (filter.directionFilter != null && packet.direction != filter.directionFilter) {
                return@filter false
            }

            if (filter.transportFilter != null && packet.transport != filter.transportFilter) {
                return@filter false
            }

            if (protoFilter != null && !matchesProtocol(packet, protoFilter)) {
                return@filter false
            }

            if (query.isNotEmpty() && !matchesSearchQuery(packet, query)) {
                return@filter false
            }

            true
        }
    }

    private fun matchesProtocol(packet: CapturedPacket, protoFilter: String): Boolean {
        if (packet.primaryProtocol.equals(protoFilter, ignoreCase = true)) return true
        val l4Proto = packet.transportHeader?.protocolName
        if (l4Proto != null && l4Proto.equals(protoFilter, ignoreCase = true)) return true
        if (protoFilter == "ICMP" && l4Proto.equals("ICMPv6", ignoreCase = true)) return true
        if (protoFilter == "ARP" && packet.arp != null) return true
        return false
    }

    private fun matchesSearchQuery(packet: CapturedPacket, query: String): Boolean {
        if (packet.primaryProtocol.lowercase().contains(query)) return true
        if (packet.interfaceName.lowercase().contains(query)) return true
        if (packet.sourceEndpoint.lowercase().contains(query)) return true
        if (packet.destinationEndpoint.lowercase().contains(query)) return true
        if (packet.note?.lowercase()?.contains(query) == true) return true

        packet.ethernet?.let { eth ->
            if (eth.sourceMac.lowercase().contains(query)) return true
            if (eth.destinationMac.lowercase().contains(query)) return true
        }

        packet.arp?.let { arp ->
            if (arp.senderIp.lowercase().contains(query)) return true
            if (arp.targetIp.lowercase().contains(query)) return true
            if (arp.senderMac.lowercase().contains(query)) return true
            if (arp.targetMac.lowercase().contains(query)) return true
        }

        packet.ip?.let { ip ->
            if (ip.sourceIp.lowercase().contains(query)) return true
            if (ip.destinationIp.lowercase().contains(query)) return true
        }

        packet.transportHeader?.let { l4 ->
            if (l4.sourcePort?.toString()?.contains(query) == true) return true
            if (l4.destinationPort?.toString()?.contains(query) == true) return true
        }

        when (val app = packet.appHeader) {
            is DnsHeader -> {
                if (app.queries.any { it.lowercase().contains(query) }) return true
                if (app.answers.any { it.lowercase().contains(query) }) return true
            }
            is HttpHeader -> {
                if (app.host?.lowercase()?.contains(query) == true) return true
                if (app.targetOrReason.lowercase().contains(query)) return true
                if (app.methodOrStatus.lowercase().contains(query)) return true
            }
            is TlsClientHelloHeader -> {
                if (app.sniHost?.lowercase()?.contains(query) == true) return true
                if (app.alpnProtocols.any { it.lowercase().contains(query) }) return true
            }
            else -> {
                if (app?.summary?.lowercase()?.contains(query) == true) return true
            }
        }

        return false
    }
}
