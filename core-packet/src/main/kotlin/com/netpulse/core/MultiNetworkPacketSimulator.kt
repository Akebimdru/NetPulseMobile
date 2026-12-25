package com.netpulse.core

import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

data class SimulatedNetworkEvent(
    val timestampMillis: Long,
    val activeTransports: Set<NetworkTransport>,
    val primaryTransport: NetworkTransport,
    val localIp: String,
    val description: String,
)

data class SimulatedEmission(
    val packet: CapturedPacket,
    val networkEvent: SimulatedNetworkEvent? = null,
)

class MultiNetworkPacketSimulator(
    private val startTimeMillis: Long = System.currentTimeMillis(),
) {
    companion object {
        const val WIFI_INTERFACE = "wlan0"
        const val WIFI_LOCAL_IP = "192.168.1.42"
        const val WIFI_GATEWAY_IP = "192.168.1.1"
        const val WIFI_DEVICE_MAC = "A4:5E:60:D2:8B:19"
        const val WIFI_ROUTER_MAC = "F0:9F:C2:11:4A:7C"

        const val CELLULAR_INTERFACE = "rmnet_data0"
        const val CELLULAR_LOCAL_IP = "10.148.23.91"
        const val CELLULAR_DEVICE_MAC = "02:00:00:50:CE:11"
        const val CELLULAR_GATEWAY_MAC = "02:00:00:50:CE:01"

        val LOCAL_IPS: Set<String> = setOf(WIFI_LOCAL_IP, CELLULAR_LOCAL_IP, "2001:db8:42::10")
    }

    private var nextPacketId: Long = 1L
    private var stepIndex: Int = 0
    private var txIdCounter: Int = 0x4100
    private var seqCounter: Long = 1_000_000L
    private var pingSeq: Int = 1

    fun reset(startingId: Long = 1L) {
        nextPacketId = startingId
        stepIndex = 0
        txIdCounter = 0x4100
        seqCounter = 1_000_000L
        pingSeq = 1
    }

    fun nextEmission(timestampMillis: Long = startTimeMillis + stepIndex * 350L): SimulatedEmission {
        val cycleStep = stepIndex % 20
        val id = nextPacketId++
        stepIndex++

        return when (cycleStep) {
            0 -> {
                val event = SimulatedNetworkEvent(
                    timestampMillis = timestampMillis,
                    activeTransports = setOf(NetworkTransport.WIFI),
                    primaryTransport = NetworkTransport.WIFI,
                    localIp = WIFI_LOCAL_IP,
                    description = "Wi-Fi active on $WIFI_INTERFACE ($WIFI_LOCAL_IP)",
                )
                val arpReq = PacketBuilder.buildEthernetFrame(
                    dstMac = "FF:FF:FF:FF:FF:FF",
                    srcMac = WIFI_DEVICE_MAC,
                    etherType = PacketBuilder.ETHER_TYPE_ARP,
                    payload = PacketBuilder.buildArpPayload(
                        opcode = 1,
                        senderMac = WIFI_DEVICE_MAC,
                        senderIp = WIFI_LOCAL_IP,
                        targetMac = "00:00:00:00:00:00",
                        targetIp = WIFI_GATEWAY_IP,
                    ),
                )
                SimulatedEmission(
                    packet = parseWifi(id, arpReq, timestampMillis, "ARP gateway discovery"),
                    networkEvent = event,
                )
            }

            1 -> {
                val arpRep = PacketBuilder.buildEthernetFrame(
                    dstMac = WIFI_DEVICE_MAC,
                    srcMac = WIFI_ROUTER_MAC,
                    etherType = PacketBuilder.ETHER_TYPE_ARP,
                    payload = PacketBuilder.buildArpPayload(
                        opcode = 2,
                        senderMac = WIFI_ROUTER_MAC,
                        senderIp = WIFI_GATEWAY_IP,
                        targetMac = WIFI_DEVICE_MAC,
                        targetIp = WIFI_LOCAL_IP,
                    ),
                )
                SimulatedEmission(parseWifi(id, arpRep, timestampMillis, "ARP gateway reply"))
            }

            2 -> {
                val dnsQ = PacketBuilder.buildDnsQuery(txIdCounter, "api.github.com", qtype = 1)
                val raw = wrapWifiUdp(WIFI_LOCAL_IP, "8.8.8.8", 53120, 53, dnsQ, outbound = true)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "DNS lookup api.github.com"))
            }

            3 -> {
                val dnsA = PacketBuilder.buildDnsResponse(txIdCounter++, "api.github.com", listOf("140.82.121.6"), qtype = 1)
                val raw = wrapWifiUdp("8.8.8.8", WIFI_LOCAL_IP, 53, 53120, dnsA, outbound = false)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "DNS response api.github.com"))
            }

            4 -> {
                val syn = PacketBuilder.buildTcpSegment(54320, 443, seqCounter, 0L, setOf("SYN"))
                val raw = wrapWifiIpv4(WIFI_LOCAL_IP, "140.82.121.6", PacketBuilder.IP_PROTO_TCP, syn, outbound = true)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "TCP handshake SYN -> api.github.com"))
            }

            5 -> {
                val synAck = PacketBuilder.buildTcpSegment(443, 54320, 9_500_000L, seqCounter + 1, setOf("SYN", "ACK"))
                val raw = wrapWifiIpv4("140.82.121.6", WIFI_LOCAL_IP, PacketBuilder.IP_PROTO_TCP, synAck, outbound = false)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "TCP handshake SYN-ACK <- api.github.com"))
            }

            6 -> {
                val ack = PacketBuilder.buildTcpSegment(54320, 443, seqCounter + 1, 9_500_001L, setOf("ACK"))
                val raw = wrapWifiIpv4(WIFI_LOCAL_IP, "140.82.121.6", PacketBuilder.IP_PROTO_TCP, ack, outbound = true)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "TCP handshake ACK"))
            }

            7 -> {
                val hello = PacketBuilder.buildTlsClientHello(sniHost = "api.github.com", alpnProtocols = listOf("h2", "http/1.1"))
                val tcp = PacketBuilder.buildTcpSegment(54320, 443, seqCounter + 1, 9_500_001L, setOf("PSH", "ACK"), hello)
                val raw = wrapWifiIpv4(WIFI_LOCAL_IP, "140.82.121.6", PacketBuilder.IP_PROTO_TCP, tcp, outbound = true)
                seqCounter += hello.size + 1
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "TLS 1.3 ClientHello (api.github.com)"))
            }

            8 -> {
                val httpReq = PacketBuilder.buildHttpRequest(
                    method = "GET",
                    target = "/v1/health?client=netpulse",
                    host = "cdn.cloudflare.net",
                    headers = mapOf("User-Agent" to "NetPulseMobile/1.0", "Accept" to "application/json"),
                )
                val tcp = PacketBuilder.buildTcpSegment(54810, 80, 2_100_000L, 8_400_120L, setOf("PSH", "ACK"), httpReq)
                val raw = wrapWifiIpv4(WIFI_LOCAL_IP, "104.16.132.229", PacketBuilder.IP_PROTO_TCP, tcp, outbound = true)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "HTTP GET cdn.cloudflare.net"))
            }

            9 -> {
                val httpResp = PacketBuilder.buildHttpResponse(
                    statusCode = 200,
                    reason = "OK",
                    headers = mapOf("Content-Type" to "application/json", "Server" to "cloudflare"),
                    body = "{\"status\":\"ok\"}",
                )
                val tcp = PacketBuilder.buildTcpSegment(80, 54810, 8_400_120L, 2_100_120L, setOf("PSH", "ACK"), httpResp)
                val raw = wrapWifiIpv4("104.16.132.229", WIFI_LOCAL_IP, PacketBuilder.IP_PROTO_TCP, tcp, outbound = false)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "HTTP 200 OK <- cdn.cloudflare.net"))
            }

            10 -> {
                val event = SimulatedNetworkEvent(
                    timestampMillis = timestampMillis,
                    activeTransports = setOf(NetworkTransport.WIFI, NetworkTransport.CELLULAR),
                    primaryTransport = NetworkTransport.WIFI,
                    localIp = CELLULAR_LOCAL_IP,
                    description = "5G Cellular standby link brought up on $CELLULAR_INTERFACE ($CELLULAR_LOCAL_IP)",
                )
                val echoReq = PacketBuilder.buildIcmpEcho(isV6 = false, isReply = false, sequence = pingSeq)
                val raw = wrapWifiIpv4(WIFI_LOCAL_IP, "8.8.8.8", PacketBuilder.IP_PROTO_ICMP, echoReq, outbound = true)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "ICMP Echo Request -> dns.google"), event)
            }

            11 -> {
                val echoRep = PacketBuilder.buildIcmpEcho(isV6 = false, isReply = true, sequence = pingSeq++)
                val raw = wrapWifiIpv4("8.8.8.8", WIFI_LOCAL_IP, PacketBuilder.IP_PROTO_ICMP, echoRep, outbound = false)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "ICMP Echo Reply <- dns.google"))
            }

            12 -> {
                val event = SimulatedNetworkEvent(
                    timestampMillis = timestampMillis,
                    activeTransports = setOf(NetworkTransport.CELLULAR),
                    primaryTransport = NetworkTransport.CELLULAR,
                    localIp = CELLULAR_LOCAL_IP,
                    description = "Handover complete: switched from Wi-Fi ($WIFI_INTERFACE) to 5G Cellular ($CELLULAR_INTERFACE)",
                )
                val dnsQ = PacketBuilder.buildDnsQuery(txIdCounter, "play.googleapis.com", qtype = 1)
                val raw = wrapCellularUdp(CELLULAR_LOCAL_IP, "1.1.1.1", 60211, 53, dnsQ, outbound = true)
                SimulatedEmission(parseCellular(id, raw, timestampMillis, "5G DNS lookup play.googleapis.com"), event)
            }

            13 -> {
                val dnsA = PacketBuilder.buildDnsResponse(txIdCounter++, "play.googleapis.com", listOf("142.250.190.74"), qtype = 1)
                val raw = wrapCellularUdp("1.1.1.1", CELLULAR_LOCAL_IP, 53, 60211, dnsA, outbound = false)
                SimulatedEmission(parseCellular(id, raw, timestampMillis, "5G DNS response play.googleapis.com"))
            }

            14 -> {
                val hello = PacketBuilder.buildTlsClientHello(sniHost = "play.googleapis.com", alpnProtocols = listOf("h2"))
                val tcp = PacketBuilder.buildTcpSegment(61004, 443, 3_400_100L, 7_700_001L, setOf("PSH", "ACK"), hello)
                val raw = wrapCellularIpv4(CELLULAR_LOCAL_IP, "142.250.190.74", PacketBuilder.IP_PROTO_TCP, tcp, outbound = true)
                SimulatedEmission(parseCellular(id, raw, timestampMillis, "5G TLS ClientHello (play.googleapis.com)"))
            }

            15 -> {
                val hello = PacketBuilder.buildTlsClientHello(sniHost = "dns.google", alpnProtocols = listOf("h2", "http/1.1"))
                val tcp = PacketBuilder.buildTcpSegment(61250, 443, 4_100_001L, 5_200_001L, setOf("PSH", "ACK"), hello)
                val raw = wrapCellularIpv4(CELLULAR_LOCAL_IP, "8.8.8.8", PacketBuilder.IP_PROTO_TCP, tcp, outbound = true)
                SimulatedEmission(parseCellular(id, raw, timestampMillis, "5G DoH TLS ClientHello (dns.google)"))
            }

            16 -> {
                val hello = PacketBuilder.buildTlsClientHello(sniHost = "cdn.cloudflare.net", alpnProtocols = listOf("h2", "http/1.1"))
                val tcp = PacketBuilder.buildTcpSegment(61400, 443, 5_500_001L, 6_300_001L, setOf("PSH", "ACK"), hello)
                val raw = wrapCellularIpv4(CELLULAR_LOCAL_IP, "104.16.132.229", PacketBuilder.IP_PROTO_TCP, tcp, outbound = true)
                SimulatedEmission(parseCellular(id, raw, timestampMillis, "5G TLS ClientHello (cdn.cloudflare.net)"))
            }

            17 -> {
                val dns6Q = PacketBuilder.buildDnsQuery(txIdCounter++, "dns.google", qtype = 28)
                val udp = PacketBuilder.buildUdpDatagram(62005, 53, dns6Q)
                val ipv6 = PacketBuilder.buildIpv6Packet("2001:db8:42::10", "2001:4860:4860::8888", PacketBuilder.IP_PROTO_UDP, udp)
                val frame = PacketBuilder.buildEthernetFrame(CELLULAR_GATEWAY_MAC, CELLULAR_DEVICE_MAC, PacketBuilder.ETHER_TYPE_IPV6, ipv6)
                SimulatedEmission(parseCellular(id, frame, timestampMillis, "5G IPv6 DNS AAAA query (dns.google)"))
            }

            18 -> {
                val fin = PacketBuilder.buildTcpSegment(61400, 443, 5_500_220L, 6_300_890L, setOf("FIN", "ACK"))
                val raw = wrapCellularIpv4(CELLULAR_LOCAL_IP, "104.16.132.229", PacketBuilder.IP_PROTO_TCP, fin, outbound = true)
                SimulatedEmission(parseCellular(id, raw, timestampMillis, "5G TCP connection teardown FIN-ACK"))
            }

            else -> {
                val event = SimulatedNetworkEvent(
                    timestampMillis = timestampMillis,
                    activeTransports = setOf(NetworkTransport.WIFI),
                    primaryTransport = NetworkTransport.WIFI,
                    localIp = WIFI_LOCAL_IP,
                    description = "Handback complete: restored primary traffic on Wi-Fi ($WIFI_INTERFACE)",
                )
                val httpReq = PacketBuilder.buildHttpRequest(
                    method = "POST",
                    target = "/api/v1/metrics",
                    host = "api.github.com",
                    headers = mapOf("Content-Type" to "application/json"),
                    body = "{\"handover\":\"wifi\"}",
                )
                val tcp = PacketBuilder.buildTcpSegment(55102, 80, 6_100_000L, 1_100_000L, setOf("PSH", "ACK"), httpReq)
                val raw = wrapWifiIpv4(WIFI_LOCAL_IP, "140.82.121.6", PacketBuilder.IP_PROTO_TCP, tcp, outbound = true)
                SimulatedEmission(parseWifi(id, raw, timestampMillis, "Wi-Fi recovered HTTP POST telemetry"), event)
            }
        }
    }

    fun generateBatch(count: Int, stepIntervalMillis: Long = 250L): List<SimulatedEmission> {
        require(count >= 0) { "count must be non-negative" }
        return List(count) {
            nextEmission(startTimeMillis + stepIndex * stepIntervalMillis)
        }
    }

    fun stream(intervalMillis: Long = 600L, maxPackets: Int? = null): Flow<SimulatedEmission> = flow {
        var emitted = 0
        while (maxPackets == null || emitted < maxPackets) {
            emit(nextEmission(System.currentTimeMillis()))
            emitted++
            if (maxPackets == null || emitted < maxPackets) {
                delay(intervalMillis)
            }
        }
    }

    private fun wrapWifiUdp(
        srcIp: String,
        dstIp: String,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        outbound: Boolean,
    ): ByteArray {
        val udp = PacketBuilder.buildUdpDatagram(srcPort, dstPort, payload)
        return wrapWifiIpv4(srcIp, dstIp, PacketBuilder.IP_PROTO_UDP, udp, outbound)
    }

    private fun wrapWifiIpv4(
        srcIp: String,
        dstIp: String,
        protocol: Int,
        payload: ByteArray,
        outbound: Boolean,
    ): ByteArray {
        val ip = PacketBuilder.buildIpv4Packet(srcIp, dstIp, protocol, payload)
        val dstMac = if (outbound) WIFI_ROUTER_MAC else WIFI_DEVICE_MAC
        val srcMac = if (outbound) WIFI_DEVICE_MAC else WIFI_ROUTER_MAC
        return PacketBuilder.buildEthernetFrame(dstMac, srcMac, PacketBuilder.ETHER_TYPE_IPV4, ip)
    }

    private fun wrapCellularUdp(
        srcIp: String,
        dstIp: String,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        outbound: Boolean,
    ): ByteArray {
        val udp = PacketBuilder.buildUdpDatagram(srcPort, dstPort, payload)
        return wrapCellularIpv4(srcIp, dstIp, PacketBuilder.IP_PROTO_UDP, udp, outbound)
    }

    private fun wrapCellularIpv4(
        srcIp: String,
        dstIp: String,
        protocol: Int,
        payload: ByteArray,
        outbound: Boolean,
    ): ByteArray {
        val ip = PacketBuilder.buildIpv4Packet(srcIp, dstIp, protocol, payload)
        val dstMac = if (outbound) CELLULAR_GATEWAY_MAC else CELLULAR_DEVICE_MAC
        val srcMac = if (outbound) CELLULAR_DEVICE_MAC else CELLULAR_GATEWAY_MAC
        return PacketBuilder.buildEthernetFrame(dstMac, srcMac, PacketBuilder.ETHER_TYPE_IPV4, ip)
    }

    private fun parseWifi(id: Long, raw: ByteArray, timestampMillis: Long, note: String): CapturedPacket =
        PacketParser.parse(
            id = id,
            rawBytes = raw,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = timestampMillis,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = WIFI_INTERFACE,
            localIps = LOCAL_IPS,
            note = note,
        )

    private fun parseCellular(id: Long, raw: ByteArray, timestampMillis: Long, note: String): CapturedPacket =
        PacketParser.parse(
            id = id,
            rawBytes = raw,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = timestampMillis,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.CELLULAR,
            interfaceName = CELLULAR_INTERFACE,
            localIps = LOCAL_IPS,
            note = note,
        )
}
