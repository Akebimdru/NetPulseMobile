package com.netpulse.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PacketEngineTest {

    private val localIps = setOf("192.168.1.42", "10.148.23.91", "2001:db8:42::10")

    @Test
    fun parseEthernetVlanIpv4TcpTlsClientHello() {
        val tlsPayload = PacketBuilder.buildTlsClientHello(
            sniHost = "api.github.com",
            alpnProtocols = listOf("h2", "http/1.1"),
            cipherSuites = listOf(0x1301, 0x1302, 0x1303, 0xC02F),
            includeTls13SupportedVersion = true,
        )
        val tcp = PacketBuilder.buildTcpSegment(
            srcPort = 54321,
            dstPort = 443,
            seq = 1000L,
            ack = 2000L,
            flags = setOf("PSH", "ACK"),
            payload = tlsPayload,
        )
        val ipv4 = PacketBuilder.buildIpv4Packet(
            srcIp = "192.168.1.42",
            dstIp = "140.82.121.6",
            protocol = PacketBuilder.IP_PROTO_TCP,
            payload = tcp,
            ttl = 64,
            dscp = 12,
            ecn = 1,
        )
        val frame = PacketBuilder.buildEthernetFrame(
            dstMac = "F0:9F:C2:11:4A:7C",
            srcMac = "A4:5E:60:D2:8B:19",
            etherType = PacketBuilder.ETHER_TYPE_IPV4,
            payload = ipv4,
            vlanId = 100,
        )

        val packet = PacketParser.parse(
            id = 1L,
            rawBytes = frame,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = 1_700_000_000_123L,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = "wlan0",
            localIps = localIps,
        )

        assertEquals(PacketDirection.OUTBOUND, packet.direction)
        assertEquals("TLS", packet.primaryProtocol)
        assertEquals(setOf(OsiLayer.L2, OsiLayer.L3, OsiLayer.L4, OsiLayer.L7), packet.availableLayers)

        val eth = packet.ethernet
        assertNotNull(eth)
        assertEquals("A4:5E:60:D2:8B:19", eth!!.sourceMac)
        assertEquals("F0:9F:C2:11:4A:7C", eth.destinationMac)
        assertEquals(0x0800, eth.etherType)
        assertEquals(100, eth.vlanId)

        val ip = packet.ip as Ipv4Header
        assertEquals(4, ip.version)
        assertEquals(5, ip.ihl)
        assertEquals(12, ip.dscp)
        assertEquals(1, ip.ecn)
        assertEquals(setOf("DF"), ip.flags)
        assertEquals(64, ip.ttlOrHopLimit)
        assertEquals("192.168.1.42", ip.sourceIp)
        assertEquals("140.82.121.6", ip.destinationIp)
        // Verify IPv4 header checksum validates to 0
        assertEquals(0, PacketBuilder.internetChecksum(frame, 18, 20))

        val tcpHdr = packet.transportHeader as TcpHeader
        assertEquals(54321, tcpHdr.sourcePort)
        assertEquals(443, tcpHdr.destinationPort)
        assertEquals(1000L, tcpHdr.sequenceNumber)
        assertEquals(2000L, tcpHdr.acknowledgmentNumber)
        assertEquals(setOf("PSH", "ACK"), tcpHdr.flags)

        val tls = packet.appHeader as TlsClientHelloHeader
        assertEquals("TLS 1.0", tls.recordVersion)
        assertEquals("TLS 1.3", tls.handshakeVersion)
        assertEquals("api.github.com", tls.sniHost)
        assertEquals(4, tls.cipherSuiteCount)
        assertEquals(listOf("h2", "http/1.1"), tls.alpnProtocols)

        val summary = packet.summaryForLayers(setOf(OsiLayer.L2, OsiLayer.L7))
        assertEquals(setOf(OsiLayer.L2, OsiLayer.L7), summary.keys)
        assertTrue(summary[OsiLayer.L7]!!.any { it.first == "SNI Host" && it.second == "api.github.com" })
    }

    @Test
    fun parseEthernetIpv4UdpDnsQueryAndResponse() {
        val dnsQuery = PacketBuilder.buildDnsQuery(0xABCD, "dns.google", qtype = 1)
        val udpQ = PacketBuilder.buildUdpDatagram(53000, 53, dnsQuery)
        val ipv4Q = PacketBuilder.buildIpv4Packet("192.168.1.42", "8.8.8.8", PacketBuilder.IP_PROTO_UDP, udpQ)
        val frameQ = PacketBuilder.buildEthernetFrame("F0:9F:C2:11:4A:7C", "A4:5E:60:D2:8B:19", PacketBuilder.ETHER_TYPE_IPV4, ipv4Q)

        val queryPkt = PacketParser.parse(
            id = 2L,
            rawBytes = frameQ,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = 1_700_000_001_000L,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = "wlan0",
            localIps = localIps,
        )
        assertEquals("DNS", queryPkt.primaryProtocol)
        assertEquals(PacketDirection.OUTBOUND, queryPkt.direction)
        val qHdr = queryPkt.appHeader as DnsHeader
        assertFalse(qHdr.isResponse)
        assertEquals(0xABCD, qHdr.transactionId)
        assertEquals(1, qHdr.questionCount)
        assertEquals(0, qHdr.answerCount)
        assertEquals(listOf("dns.google (A)"), qHdr.queries)

        // Response using DNS compression pointer 0xC00C
        val dnsResp = PacketBuilder.buildDnsResponse(0xABCD, "dns.google", listOf("8.8.8.8", "8.8.4.4"), qtype = 1)
        val udpR = PacketBuilder.buildUdpDatagram(53, 53000, dnsResp)
        val ipv4R = PacketBuilder.buildIpv4Packet("8.8.8.8", "192.168.1.42", PacketBuilder.IP_PROTO_UDP, udpR)
        val frameR = PacketBuilder.buildEthernetFrame("A4:5E:60:D2:8B:19", "F0:9F:C2:11:4A:7C", PacketBuilder.ETHER_TYPE_IPV4, ipv4R)

        val respPkt = PacketParser.parse(
            id = 3L,
            rawBytes = frameR,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = 1_700_000_001_050L,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = "wlan0",
            localIps = localIps,
        )
        assertEquals(PacketDirection.INBOUND, respPkt.direction)
        val rHdr = respPkt.appHeader as DnsHeader
        assertTrue(rHdr.isResponse)
        assertEquals(2, rHdr.answerCount)
        assertEquals(listOf("dns.google -> 8.8.8.8 (A)", "dns.google -> 8.8.4.4 (A)"), rHdr.answers)
    }

    @Test
    fun parseEthernetIpv4TcpHttpRequestAndResponse() {
        val httpReq = PacketBuilder.buildHttpRequest(
            method = "POST",
            target = "/v1/telemetry",
            host = "cdn.cloudflare.net",
            headers = mapOf("Content-Type" to "application/json", "X-Trace" to "np-99"),
            body = "{\"ok\":true}",
        )
        val tcpReq = PacketBuilder.buildTcpSegment(51000, 80, 10L, 20L, setOf("PSH", "ACK"), httpReq)
        val ipReq = PacketBuilder.buildIpv4Packet("192.168.1.42", "104.16.132.229", PacketBuilder.IP_PROTO_TCP, tcpReq)
        val frameReq = PacketBuilder.buildEthernetFrame("F0:9F:C2:11:4A:7C", "A4:5E:60:D2:8B:19", PacketBuilder.ETHER_TYPE_IPV4, ipReq)

        val pktReq = PacketParser.parse(
            id = 4L,
            rawBytes = frameReq,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = 1_700_000_002_000L,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = "wlan0",
            localIps = localIps,
        )
        assertEquals("HTTP", pktReq.primaryProtocol)
        val reqHdr = pktReq.appHeader as HttpHeader
        assertTrue(reqHdr.isRequest)
        assertEquals("POST", reqHdr.methodOrStatus)
        assertEquals("/v1/telemetry", reqHdr.targetOrReason)
        assertEquals("HTTP/1.1", reqHdr.version)
        assertEquals("cdn.cloudflare.net", reqHdr.host)
        assertEquals("np-99", reqHdr.headers["X-Trace"])

        val httpResp = PacketBuilder.buildHttpResponse(
            statusCode = 200,
            reason = "OK",
            headers = mapOf("Content-Type" to "application/json"),
            body = "{\"received\":1}",
        )
        val tcpResp = PacketBuilder.buildTcpSegment(80, 51000, 20L, 120L, setOf("PSH", "ACK"), httpResp)
        val ipResp = PacketBuilder.buildIpv4Packet("104.16.132.229", "192.168.1.42", PacketBuilder.IP_PROTO_TCP, tcpResp)
        val frameResp = PacketBuilder.buildEthernetFrame("A4:5E:60:D2:8B:19", "F0:9F:C2:11:4A:7C", PacketBuilder.ETHER_TYPE_IPV4, ipResp)

        val pktResp = PacketParser.parse(
            id = 5L,
            rawBytes = frameResp,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = 1_700_000_002_040L,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = "wlan0",
            localIps = localIps,
        )
        val respHdr = pktResp.appHeader as HttpHeader
        assertFalse(respHdr.isRequest)
        assertEquals("200", respHdr.methodOrStatus)
        assertEquals("OK", respHdr.targetOrReason)
        assertEquals("HTTP/1.1", respHdr.version)
    }

    @Test
    fun parseEthernetArp() {
        val arp = PacketBuilder.buildArpPayload(
            opcode = 1,
            senderMac = "A4:5E:60:D2:8B:19",
            senderIp = "192.168.1.42",
            targetMac = "00:00:00:00:00:00",
            targetIp = "192.168.1.1",
        )
        val frame = PacketBuilder.buildEthernetFrame(
            dstMac = "FF:FF:FF:FF:FF:FF",
            srcMac = "A4:5E:60:D2:8B:19",
            etherType = PacketBuilder.ETHER_TYPE_ARP,
            payload = arp,
        )

        val pkt = PacketParser.parse(
            id = 6L,
            rawBytes = frame,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = 1_700_000_003_000L,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = "wlan0",
            localIps = localIps,
        )
        assertEquals("ARP", pkt.primaryProtocol)
        assertEquals(setOf(OsiLayer.L2), pkt.availableLayers)
        assertEquals(PacketDirection.OUTBOUND, pkt.direction)
        assertNull(pkt.ip)
        val arpHdr = pkt.arp!!
        assertEquals(1, arpHdr.opcode)
        assertEquals("Request", arpHdr.opcodeName)
        assertEquals("192.168.1.42", arpHdr.senderIp)
        assertEquals("192.168.1.1", arpHdr.targetIp)
        assertEquals("A4:5E:60:D2:8B:19", arpHdr.senderMac)
    }

    @Test
    fun parseRawIpIpv4IcmpAndIpv6Udp() {
        // Raw IPv4 + ICMP Echo Request
        val icmpReq = PacketBuilder.buildIcmpEcho(isV6 = false, isReply = false, identifier = 0x1234, sequence = 7)
        val rawIpv4 = PacketBuilder.buildIpv4Packet("192.168.1.42", "192.168.1.42", PacketBuilder.IP_PROTO_ICMP, icmpReq)
        val icmpPkt = PacketParser.parse(
            id = 7L,
            rawBytes = rawIpv4,
            linkType = PacketParser.LINKTYPE_RAW_IP,
            timestampMillis = 1_700_000_004_000L,
            captureSource = CaptureSource.LIVE_VPN,
            transport = NetworkTransport.VPN,
            interfaceName = "tun0",
            localIps = localIps,
        )
        assertNull(icmpPkt.ethernet)
        assertEquals("ICMP", icmpPkt.primaryProtocol)
        assertEquals(PacketDirection.LOCAL, icmpPkt.direction)
        assertEquals(setOf(OsiLayer.L3, OsiLayer.L4), icmpPkt.availableLayers)
        val icmp = icmpPkt.transportHeader as IcmpHeader
        assertFalse(icmp.isV6)
        assertEquals(8, icmp.type)
        assertEquals("Echo Request", icmp.typeDescription)
        assertEquals(0x1234, icmp.identifier)
        assertEquals(7, icmp.sequence)

        // Raw IPv6 + UDP + DNS AAAA response
        val dns6 = PacketBuilder.buildDnsResponse(0x2222, "dns.google", listOf("2001:4860:4860::8888"), qtype = 28)
        val udp6 = PacketBuilder.buildUdpDatagram(53, 55555, dns6)
        val rawIpv6 = PacketBuilder.buildIpv6Packet(
            srcIp = "2001:4860:4860::8888",
            dstIp = "2001:db8:42::10",
            nextHeader = PacketBuilder.IP_PROTO_UDP,
            payload = udp6,
            hopLimit = 57,
            trafficClass = 0x28,
            flowLabel = 0x12345,
        )
        val ipv6Pkt = PacketParser.parse(
            id = 8L,
            rawBytes = rawIpv6,
            linkType = PacketParser.LINKTYPE_RAW_IP,
            timestampMillis = 1_700_000_004_100L,
            captureSource = CaptureSource.LIVE_VPN,
            transport = NetworkTransport.VPN,
            interfaceName = "tun0",
            localIps = localIps,
        )
        assertNull(ipv6Pkt.ethernet)
        assertEquals("DNS", ipv6Pkt.primaryProtocol)
        assertEquals(PacketDirection.INBOUND, ipv6Pkt.direction)
        assertEquals(setOf(OsiLayer.L3, OsiLayer.L4, OsiLayer.L7), ipv6Pkt.availableLayers)
        val ip6 = ipv6Pkt.ip as Ipv6Header
        assertEquals("2001:4860:4860::8888", ip6.sourceIp)
        assertEquals("2001:db8:42::10", ip6.destinationIp)
        assertEquals("[2001:4860:4860::8888]:53", ipv6Pkt.sourceEndpoint)
        assertEquals("[2001:db8:42::10]:55555", ipv6Pkt.destinationEndpoint)
        assertEquals(57, ip6.ttlOrHopLimit)
        assertEquals(0x28, ip6.trafficClass)
        assertEquals(0x12345, ip6.flowLabel)
        val dnsHdr = ipv6Pkt.appHeader as DnsHeader
        assertTrue(dnsHdr.answers.any { it.contains("2001:4860:4860::8888") })
    }

    @Test
    fun safelyHandlesTruncatedAndMalformedPackets() {
        val samples = listOf(
            ByteArray(0) to PacketParser.LINKTYPE_ETHERNET,
            byteArrayOf(0x01, 0x02, 0x03) to PacketParser.LINKTYPE_ETHERNET,
            // Ethernet + truncated IPv4 (10 bytes)
            PacketBuilder.buildEthernetFrame("FF:FF:FF:FF:FF:FF", "A4:5E:60:D2:8B:19", 0x0800, ByteArray(10) { 0x45 }) to PacketParser.LINKTYPE_ETHERNET,
            // Raw IPv4 with invalid IHL=2
            ByteArray(20).apply { this[0] = 0x42 } to PacketParser.LINKTYPE_RAW_IP,
            // Raw IPv6 truncated to 20 bytes
            ByteArray(20).apply { this[0] = 0x60 } to PacketParser.LINKTYPE_RAW_IP,
            // DNS compression pointer loop (0xC00C at offset 12 pointing to itself)
            PacketBuilder.buildIpv4Packet(
                "192.168.1.42",
                "8.8.8.8",
                PacketBuilder.IP_PROTO_UDP,
                PacketBuilder.buildUdpDatagram(
                    50000,
                    53,
                    byteArrayOf(
                        0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01,
                    ),
                ),
            ) to PacketParser.LINKTYPE_RAW_IP,
            // Truncated TLS ClientHello record
            PacketBuilder.buildIpv4Packet(
                "192.168.1.42",
                "1.1.1.1",
                PacketBuilder.IP_PROTO_TCP,
                PacketBuilder.buildTcpSegment(
                    50001,
                    443,
                    1L,
                    1L,
                    setOf("PSH", "ACK"),
                    byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x50, 0x01, 0x00, 0x00, 0x4C, 0x03, 0x03),
                ),
            ) to PacketParser.LINKTYPE_RAW_IP,
        )

        samples.forEachIndexed { idx, (bytes, linkType) ->
            val pkt = PacketParser.parse(
                id = 100L + idx,
                rawBytes = bytes,
                linkType = linkType,
                timestampMillis = 1_700_000_005_000L,
                captureSource = CaptureSource.PCAP_IMPORT,
                transport = NetworkTransport.OTHER,
                interfaceName = "test",
                localIps = localIps,
            )
            assertEquals(bytes.size, pkt.totalLength)
            // Formatting hex dump must also never crash
            val rows = HexDumpFormatter.format(pkt)
            assertEquals(bytes.size, rows.sumOf { it.cells.size })
        }
    }

    @Test
    fun hexDumpFormatterMapsEveryLayerAccurately() {
        val http = PacketBuilder.buildHttpRequest("GET", "/ping", "example.com")
        val tcp = PacketBuilder.buildTcpSegment(50000, 80, 1L, 1L, setOf("PSH", "ACK"), http)
        val ip = PacketBuilder.buildIpv4Packet("192.168.1.42", "93.184.216.34", PacketBuilder.IP_PROTO_TCP, tcp)
        val eth = PacketBuilder.buildEthernetFrame("F0:9F:C2:11:4A:7C", "A4:5E:60:D2:8B:19", PacketBuilder.ETHER_TYPE_IPV4, ip)

        val pkt = PacketParser.parse(
            id = 20L,
            rawBytes = eth,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = 1_700_000_006_000L,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = "wlan0",
            localIps = localIps,
        )

        val rows = HexDumpFormatter.format(pkt, bytesPerRow = 16)
        assertEquals("0000", rows.first().offsetHex)
        val allCells = rows.flatMap { it.cells }
        assertEquals(eth.size, allCells.size)

        // L2: 0..13, L3: 14..33, L4: 34..53, L7: 54..end
        for (i in 0 until 14) assertEquals(OsiLayer.L2, allCells[i].layer)
        for (i in 14 until 34) assertEquals(OsiLayer.L3, allCells[i].layer)
        for (i in 34 until 54) assertEquals(OsiLayer.L4, allCells[i].layer)
        for (i in 54 until eth.size) assertEquals(OsiLayer.L7, allCells[i].layer)

        // Verify ASCII for "GET" at offset 54..56
        assertEquals('G', allCells[54].asciiChar)
        assertEquals('E', allCells[55].asciiChar)
        assertEquals('T', allCells[56].asciiChar)
    }

    @Test
    fun pcapCodecRoundTripMixedEthernetAndRawIp() {
        // 1. Ethernet + IPv4 + TLS
        val tlsRaw = PacketBuilder.buildEthernetFrame(
            "F0:9F:C2:11:4A:7C",
            "A4:5E:60:D2:8B:19",
            PacketBuilder.ETHER_TYPE_IPV4,
            PacketBuilder.buildIpv4Packet(
                "192.168.1.42",
                "140.82.121.6",
                PacketBuilder.IP_PROTO_TCP,
                PacketBuilder.buildTcpSegment(
                    54000,
                    443,
                    100L,
                    200L,
                    setOf("PSH", "ACK"),
                    PacketBuilder.buildTlsClientHello("api.github.com"),
                ),
            ),
        )
        val ethPkt = PacketParser.parse(
            id = 1L,
            rawBytes = tlsRaw,
            linkType = PacketParser.LINKTYPE_ETHERNET,
            timestampMillis = 1_700_000_010_250L,
            captureSource = CaptureSource.SIMULATION,
            transport = NetworkTransport.WIFI,
            interfaceName = "wlan0",
            localIps = localIps,
        )

        // 2. Raw IPv4 + ICMP
        val rawV4 = PacketBuilder.buildIpv4Packet(
            "10.148.23.91",
            "8.8.8.8",
            PacketBuilder.IP_PROTO_ICMP,
            PacketBuilder.buildIcmpEcho(isV6 = false, isReply = false, sequence = 3),
        )
        val rawV4Pkt = PacketParser.parse(
            id = 2L,
            rawBytes = rawV4,
            linkType = PacketParser.LINKTYPE_RAW_IP,
            timestampMillis = 1_700_000_010_500L,
            captureSource = CaptureSource.LIVE_VPN,
            transport = NetworkTransport.VPN,
            interfaceName = "tun0",
            localIps = localIps,
        )

        // 3. Raw IPv6 + UDP + DNS
        val rawV6 = PacketBuilder.buildIpv6Packet(
            "2001:db8:42::10",
            "2001:4860:4860::8888",
            PacketBuilder.IP_PROTO_UDP,
            PacketBuilder.buildUdpDatagram(55000, 53, PacketBuilder.buildDnsQuery(0x7777, "play.googleapis.com", 28)),
        )
        val rawV6Pkt = PacketParser.parse(
            id = 3L,
            rawBytes = rawV6,
            linkType = PacketParser.LINKTYPE_RAW_IP,
            timestampMillis = 1_700_000_010_750L,
            captureSource = CaptureSource.LIVE_VPN,
            transport = NetworkTransport.VPN,
            interfaceName = "tun0",
            localIps = localIps,
        )

        // Mixed list -> written as LINKTYPE_ETHERNET with synthetic 14-byte headers for raw IP packets
        val mixedOut = ByteArrayOutputStream()
        PcapCodec.writePcap(listOf(ethPkt, rawV4Pkt, rawV6Pkt), mixedOut)
        val importedMixed = PcapCodec.readPcap(ByteArrayInputStream(mixedOut.toByteArray()), startingId = 10L, localIps = localIps)

        assertEquals(3, importedMixed.size)
        assertEquals(10L, importedMixed[0].id)
        assertEquals(1_700_000_010_250L, importedMixed[0].timestampMillis)
        assertEquals("api.github.com", (importedMixed[0].appHeader as TlsClientHelloHeader).sniHost)

        assertEquals(PacketParser.LINKTYPE_ETHERNET, importedMixed[1].linkType)
        assertEquals("00:00:00:00:00:00", importedMixed[1].ethernet!!.sourceMac)
        assertEquals(0x0800, importedMixed[1].ethernet!!.etherType)
        assertEquals("ICMP", importedMixed[1].primaryProtocol)
        assertEquals(3, (importedMixed[1].transportHeader as IcmpHeader).sequence)

        assertEquals(PacketParser.LINKTYPE_ETHERNET, importedMixed[2].linkType)
        assertEquals(0x86DD, importedMixed[2].ethernet!!.etherType)
        assertEquals("DNS", importedMixed[2].primaryProtocol)
        assertEquals(listOf("play.googleapis.com (AAAA)"), (importedMixed[2].appHeader as DnsHeader).queries)

        // Pure Raw IP list -> preserves LINKTYPE_RAW_IP (101)
        val rawOnlyOut = ByteArrayOutputStream()
        PcapCodec.writePcap(listOf(rawV4Pkt, rawV6Pkt), rawOnlyOut)
        val importedRawOnly = PcapCodec.readPcap(ByteArrayInputStream(rawOnlyOut.toByteArray()), localIps = localIps)
        assertEquals(2, importedRawOnly.size)
        assertEquals(PacketParser.LINKTYPE_RAW_IP, importedRawOnly[0].linkType)
        assertNull(importedRawOnly[0].ethernet)
        assertEquals("ICMP", importedRawOnly[0].primaryProtocol)
        assertEquals("DNS", importedRawOnly[1].primaryProtocol)
    }

    @Test
    fun pcapCodecReadsBigEndianNanosecondAndLinuxSll() {
        val ipv4 = PacketBuilder.buildIpv4Packet(
            "192.168.1.42",
            "8.8.8.8",
            PacketBuilder.IP_PROTO_ICMP,
            PacketBuilder.buildIcmpEcho(isV6 = false, isReply = false, sequence = 9),
        )
        // Build 16-byte Linux SLL header + IPv4 payload
        val sllFrame = ByteBuffer.allocate(16 + ipv4.size).order(ByteOrder.BIG_ENDIAN).apply {
            putShort(4) // sent by us
            putShort(1) // ARPHRD_ETHER
            putShort(6) // addr len
            put(PacketBuilder.parseMac("A4:5E:60:D2:8B:19"))
            putShort(0) // padding
            putShort(0x0800) // IPv4
            put(ipv4)
        }.array()

        // Build big-endian nanosecond PCAP file (magic 0xA1B23C4D in big-endian)
        val pcapBytes = ByteBuffer.allocate(24 + 16 + sllFrame.size).order(ByteOrder.BIG_ENDIAN).apply {
            putInt(0xA1B23C4D.toInt())
            putShort(2)
            putShort(4)
            putInt(0)
            putInt(0)
            putInt(65535)
            putInt(PacketParser.LINKTYPE_LINUX_SLL)
            // record header: 1_700_000_020 sec, 456_000_000 nsec
            putInt(1_700_000_020)
            putInt(456_000_000)
            putInt(sllFrame.size)
            putInt(sllFrame.size)
            put(sllFrame)
        }.array()

        val parsed = PcapCodec.readPcap(ByteArrayInputStream(pcapBytes), localIps = localIps)
        assertEquals(1, parsed.size)
        val pkt = parsed.first()
        assertEquals(1_700_000_020_456L, pkt.timestampMillis)
        assertEquals(PacketParser.LINKTYPE_LINUX_SLL, pkt.linkType)
        assertEquals("A4:5E:60:D2:8B:19", pkt.ethernet!!.sourceMac)
        assertEquals("ICMP", pkt.primaryProtocol)
        assertEquals(9, (pkt.transportHeader as IcmpHeader).sequence)
    }

    @Test
    fun multiNetworkSimulatorProducesFullMultiLayerAndHandoverCycle() {
        val simulator = MultiNetworkPacketSimulator(startTimeMillis = 1_700_000_000_000L)
        val emissions = simulator.generateBatch(20)
        assertEquals(20, emissions.size)

        val packets = emissions.map { it.packet }
        val events = emissions.mapNotNull { it.networkEvent }

        assertTrue(events.size >= 4)
        assertTrue(events.any { it.primaryTransport == NetworkTransport.WIFI })
        assertTrue(events.any { it.primaryTransport == NetworkTransport.CELLULAR })
        assertTrue(events.any { it.activeTransports == setOf(NetworkTransport.WIFI, NetworkTransport.CELLULAR) })

        val protocols = packets.map { it.primaryProtocol }.toSet()
        assertTrue("ARP" in protocols)
        assertTrue("DNS" in protocols)
        assertTrue("TLS" in protocols)
        assertTrue("HTTP" in protocols)
        assertTrue("TCP" in protocols)
        assertTrue("ICMP" in protocols)

        val snis = packets.mapNotNull { (it.appHeader as? TlsClientHelloHeader)?.sniHost }.toSet()
        assertEquals(
            setOf("api.github.com", "play.googleapis.com", "dns.google", "cdn.cloudflare.net"),
            snis,
        )

        val transports = packets.map { it.transport }.toSet()
        assertEquals(setOf(NetworkTransport.WIFI, NetworkTransport.CELLULAR), transports)
        assertTrue(packets.any { it.ip is Ipv6Header })
    }
}
