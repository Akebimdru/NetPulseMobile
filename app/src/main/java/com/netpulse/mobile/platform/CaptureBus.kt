package com.netpulse.mobile.platform

import com.netpulse.core.CapturedPacket
import com.netpulse.core.NetworkTransport
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong

object CaptureBus {

    private val packetIdCounter = AtomicLong(1L)

    private val _packets = MutableSharedFlow<CapturedPacket>(
        replay = 0,
        extraBufferCapacity = 512,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    val packets: SharedFlow<CapturedPacket> = _packets.asSharedFlow()

    private val _isVpnRunning = MutableStateFlow(false)
    val isVpnRunning: StateFlow<Boolean> = _isVpnRunning.asStateFlow()

    private val _vpnErrors = MutableSharedFlow<String>(
        replay = 0,
        extraBufferCapacity = 16,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    val vpnErrors: SharedFlow<String> = _vpnErrors.asSharedFlow()

    @Volatile
    var activeTransport: NetworkTransport = NetworkTransport.WIFI
        private set

    @Volatile
    var activeInterfaceName: String = "tun0"
        private set

    @Volatile
    var localIps: Set<String> = setOf(PacketCaptureVpnService.VPN_ADDRESS)
        private set

    fun nextPacketId(): Long = packetIdCounter.getAndIncrement()

    fun updateNetworkMetadata(
        transport: NetworkTransport,
        interfaceName: String,
        localIps: Set<String>
    ) {
        activeTransport = transport
        activeInterfaceName = interfaceName.ifBlank { "tun0" }
        this.localIps = localIps + PacketCaptureVpnService.VPN_ADDRESS
    }

    fun emitPacket(packet: CapturedPacket) {
        _packets.tryEmit(packet)
    }

    fun setVpnRunning(running: Boolean) {
        _isVpnRunning.value = running
    }

    fun emitVpnError(message: String) {
        _vpnErrors.tryEmit(message)
    }
}
