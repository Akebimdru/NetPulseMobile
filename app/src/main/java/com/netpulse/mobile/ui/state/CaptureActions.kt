package com.netpulse.mobile.ui.state

import com.netpulse.core.CapturedPacket
import com.netpulse.core.NetworkTransport
import com.netpulse.core.OsiLayer
import com.netpulse.core.PacketDirection

interface CaptureActions {
    fun onSelectTab(tab: AppTab)
    fun onSelectCaptureMode(mode: CaptureMode)
    fun onToggleCapture()
    fun onClearPackets()
    fun onRefreshNetworkAndPublicIp()
    fun onToggleLayer(layer: OsiLayer)
    fun onSelectAllLayers()
    fun onSetDirectionFilter(direction: PacketDirection?)
    fun onSetTransportFilter(transport: NetworkTransport?)
    fun onSetProtocolFilter(protocol: String?)
    fun onSetSearchQuery(query: String)
    fun onSelectPacket(packet: CapturedPacket?)
    fun onToggleDetailLayer(layer: OsiLayer)
    fun onRequestPermission(item: PermissionItem)
    fun onRequestAllMissingPermissions()
    fun onOpenAppSettings()
    fun onExportPcapClick()
    fun onImportPcapClick()
    fun onTriggerSimulatedHandover()
    fun onDismissBanner()
}
