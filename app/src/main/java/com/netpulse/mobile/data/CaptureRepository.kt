package com.netpulse.mobile.data

import com.netpulse.core.CapturedPacket
import com.netpulse.core.MultiNetworkPacketSimulator
import com.netpulse.core.NetworkTransport
import com.netpulse.core.PacketDirection
import com.netpulse.core.PcapCodec
import com.netpulse.core.SimulatedNetworkEvent
import com.netpulse.mobile.platform.CaptureBus
import com.netpulse.mobile.ui.state.NetworkTransitionEvent
import com.netpulse.mobile.ui.state.TrafficSample
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

data class CaptureDataSnapshot(
    val packets: List<CapturedPacket> = emptyList(),
    val totalPacketsCount: Int = 0,
    val inboundCount: Int = 0,
    val outboundCount: Int = 0,
    val totalBytes: Long = 0L,
    val trafficHistory: List<TrafficSample> = emptyList(),
    val simulatedTransitions: List<NetworkTransitionEvent> = emptyList(),
    val isSimulating: Boolean = false
)

class CaptureRepository(
    private val scope: CoroutineScope
) {
    private val lock = Any()
    private val packetBuffer = ArrayDeque<CapturedPacket>(MAX_BUFFERED_PACKETS)
    private val trafficBuffer = ArrayDeque<TrafficSample>(MAX_TRAFFIC_SAMPLES)
    private val simulatedTransitions = ArrayDeque<NetworkTransitionEvent>(MAX_SIM_TRANSITIONS)

    private val simulator = MultiNetworkPacketSimulator()
    private val simTransitionIdGen = AtomicLong(1_000_000L)

    private var totalPacketsCount: Int = 0
    private var inboundCount: Int = 0
    private var outboundCount: Int = 0
    private var totalBytes: Long = 0L

    private var lastSimulatedPrimaryTransport: NetworkTransport? = null

    // Per-second traffic accumulator
    private val secWifiPackets = AtomicInteger(0)
    private val secCellularPackets = AtomicInteger(0)
    private val secOtherPackets = AtomicInteger(0)
    private val secBytes = AtomicLong(0L)
    @Volatile
    private var pendingHandoverMarker: String? = null

    private var simulationJob: Job? = null
    private var isSimulatingFlag: Boolean = false

    private val _snapshot = MutableStateFlow(CaptureDataSnapshot())
    val snapshot: StateFlow<CaptureDataSnapshot> = _snapshot.asStateFlow()

    val isVpnRunning: StateFlow<Boolean> = CaptureBus.isVpnRunning

    init {
        scope.launch {
            CaptureBus.packets.collect { packet ->
                ingestPacket(packet)
            }
        }

        scope.launch {
            while (isActive) {
                delay(1_000L)
                recordTrafficTick()
            }
        }
    }

    fun startSimulation(intervalMillis: Long = 450L) {
        if (simulationJob?.isActive == true) return
        synchronized(lock) {
            isSimulatingFlag = true
        }
        emitSnapshot()

        simulationJob = scope.launch(Dispatchers.Default) {
            while (isActive) {
                val emission = simulator.nextEmission(System.currentTimeMillis())
                val packet = emission.packet.copy(id = CaptureBus.nextPacketId())
                emission.networkEvent?.let { recordSimulatedEvent(it) }
                ingestPacket(packet)
                delay(intervalMillis)
            }
        }
    }

    fun stopSimulation() {
        simulationJob?.cancel()
        simulationJob = null
        synchronized(lock) {
            isSimulatingFlag = false
        }
        emitSnapshot()
    }

    fun triggerSimulatedHandover() {
        scope.launch(Dispatchers.Default) {
            // Advance simulator until the next handover/network event occurs (max 20 steps = 1 full cycle)
            var foundEvent = false
            var steps = 0
            while (!foundEvent && steps < 20) {
                val emission = simulator.nextEmission(System.currentTimeMillis())
                val packet = emission.packet.copy(id = CaptureBus.nextPacketId())
                val netEvent = emission.networkEvent
                if (netEvent != null) {
                    val isActualSwitch = lastSimulatedPrimaryTransport != null &&
                        lastSimulatedPrimaryTransport != netEvent.primaryTransport
                    recordSimulatedEvent(netEvent)
                    if (isActualSwitch || steps >= 10) {
                        foundEvent = true
                    }
                }
                ingestPacket(packet)
                steps++
            }
        }
    }

    fun notifyRealNetworkHandover(label: String) {
        pendingHandoverMarker = label
    }

    fun clearPackets() {
        synchronized(lock) {
            packetBuffer.clear()
            trafficBuffer.clear()
            simulatedTransitions.clear()
            totalPacketsCount = 0
            inboundCount = 0
            outboundCount = 0
            totalBytes = 0L
            lastSimulatedPrimaryTransport = null
        }
        secWifiPackets.set(0)
        secCellularPackets.set(0)
        secOtherPackets.set(0)
        secBytes.set(0L)
        pendingHandoverMarker = null
        emitSnapshot()
    }

    suspend fun importPcap(
        inputStream: InputStream,
        localIps: Set<String>
    ): Int = withContext(Dispatchers.IO) {
        val imported = PcapCodec.readPcap(
            input = inputStream,
            startingId = CaptureBus.nextPacketId(),
            localIps = localIps
        )
        if (imported.isEmpty()) return@withContext 0

        synchronized(lock) {
            for (raw in imported) {
                val packet = raw.copy(id = CaptureBus.nextPacketId())
                addPacketLocked(packet)
            }
        }
        emitSnapshot()
        imported.size
    }

    suspend fun exportPcap(outputStream: OutputStream): Int = withContext(Dispatchers.IO) {
        val chronological = synchronized(lock) {
            packetBuffer.toList().asReversed()
        }
        PcapCodec.writePcap(chronological, outputStream)
        chronological.size
    }

    private fun ingestPacket(packet: CapturedPacket) {
        when (packet.transport) {
            NetworkTransport.WIFI -> secWifiPackets.incrementAndGet()
            NetworkTransport.CELLULAR -> secCellularPackets.incrementAndGet()
            else -> secOtherPackets.incrementAndGet()
        }
        secBytes.addAndGet(packet.totalLength.toLong())

        synchronized(lock) {
            addPacketLocked(packet)
        }
        emitSnapshot()
    }

    private fun addPacketLocked(packet: CapturedPacket) {
        packetBuffer.addFirst(packet)
        while (packetBuffer.size > MAX_BUFFERED_PACKETS) {
            packetBuffer.removeLast()
        }
        totalPacketsCount++
        when (packet.direction) {
            PacketDirection.INBOUND -> inboundCount++
            PacketDirection.OUTBOUND -> outboundCount++
            PacketDirection.LOCAL -> Unit
        }
        totalBytes += packet.totalLength.toLong()
    }

    private fun recordSimulatedEvent(event: SimulatedNetworkEvent) {
        val prev = lastSimulatedPrimaryTransport
        val next = event.primaryTransport
        lastSimulatedPrimaryTransport = next

        val title = when {
            prev == null -> "시뮬레이션 시작 (${transportLabel(next)})"
            prev != next -> "네트워크 전환 (${transportLabel(prev)} → ${transportLabel(next)})"
            event.activeTransports.size > 1 -> "다중 네트워크 병렬 대기 (${event.activeTransports.joinToString(" + ", transform = ::transportLabel)})"
            else -> "시뮬레이션 상태 갱신 (${transportLabel(next)})"
        }

        if (prev != null && prev != next) {
            pendingHandoverMarker = "${transportLabel(prev)} → ${transportLabel(next)}"
        }

        val transition = NetworkTransitionEvent(
            id = simTransitionIdGen.getAndIncrement(),
            timestampMillis = event.timestampMillis,
            title = title,
            detail = event.description,
            fromTransport = prev,
            toTransport = next,
            newLocalIp = event.localIp
        )

        synchronized(lock) {
            simulatedTransitions.addFirst(transition)
            while (simulatedTransitions.size > MAX_SIM_TRANSITIONS) {
                simulatedTransitions.removeLast()
            }
        }
    }

    private fun recordTrafficTick() {
        val wifiPps = secWifiPackets.getAndSet(0)
        val cellularPps = secCellularPackets.getAndSet(0)
        val otherPps = secOtherPackets.getAndSet(0)
        val bytesPerSec = secBytes.getAndSet(0L)
        val marker = pendingHandoverMarker
        pendingHandoverMarker = null

        val active = isSimulatingFlag || CaptureBus.isVpnRunning.value
        val hasTraffic = wifiPps > 0 || cellularPps > 0 || otherPps > 0 || marker != null

        if (!active && !hasTraffic && synchronized(lock) { trafficBuffer.isEmpty() }) {
            return
        }

        val sample = TrafficSample(
            timestampMillis = System.currentTimeMillis(),
            wifiPacketsPerSec = wifiPps,
            cellularPacketsPerSec = cellularPps,
            otherPacketsPerSec = otherPps,
            totalBytesPerSec = bytesPerSec,
            handoverMarkerLabel = marker
        )

        synchronized(lock) {
            trafficBuffer.addLast(sample)
            while (trafficBuffer.size > MAX_TRAFFIC_SAMPLES) {
                trafficBuffer.removeFirst()
            }
        }
        emitSnapshot()
    }

    private fun emitSnapshot() {
        val next = synchronized(lock) {
            CaptureDataSnapshot(
                packets = packetBuffer.toList(),
                totalPacketsCount = totalPacketsCount,
                inboundCount = inboundCount,
                outboundCount = outboundCount,
                totalBytes = totalBytes,
                trafficHistory = trafficBuffer.toList(),
                simulatedTransitions = simulatedTransitions.toList(),
                isSimulating = isSimulatingFlag
            )
        }
        _snapshot.value = next
    }

    private fun transportLabel(transport: NetworkTransport): String = when (transport) {
        NetworkTransport.WIFI -> "Wi-Fi"
        NetworkTransport.CELLULAR -> "5G Cellular"
        NetworkTransport.ETHERNET -> "Ethernet"
        NetworkTransport.VPN -> "VPN"
        NetworkTransport.OTHER -> "기타"
    }

    companion object {
        const val MAX_BUFFERED_PACKETS = 2_000
        const val MAX_TRAFFIC_SAMPLES = 60
        private const val MAX_SIM_TRANSITIONS = 40
    }
}
