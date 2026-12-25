package com.netpulse.core

object PacketParser {
    const val LINKTYPE_ETHERNET = 1
    const val LINKTYPE_RAW_IP = 101
    const val LINKTYPE_LINUX_SLL = 113

    private const val ETHER_TYPE_IPV4 = 0x0800
    private const val ETHER_TYPE_ARP = 0x0806
    private const val ETHER_TYPE_VLAN = 0x8100
    private const val ETHER_TYPE_IPV6 = 0x86DD

    private const val IP_PROTO_ICMP = 1
    private const val IP_PROTO_TCP = 6
    private const val IP_PROTO_UDP = 17
    private const val IP_PROTO_ICMPV6 = 58

    private val HTTP_METHODS = listOf(
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ",
    )

    fun parse(
        id: Long,
        rawBytes: ByteArray,
        linkType: Int,
        timestampMillis: Long,
        captureSource: CaptureSource,
        transport: NetworkTransport,
        interfaceName: String,
        localIps: Set<String> = emptySet(),
        note: String? = null,
    ): CapturedPacket {
        val bytes = rawBytes.copyOf()
        val layerRanges = mutableListOf<LayerByteRange>()

        var ethernet: EthernetHeader? = null
        var arp: ArpHeader? = null
        var ip: IpHeader? = null
        var transportHeader: TransportHeader? = null
        var appHeader: AppHeader? = null

        var offset = 0
        var l3EtherType: Int? = null

        when (linkType) {
            LINKTYPE_ETHERNET -> {
                if (bytes.size >= 14) {
                    val dstMac = formatMac(bytes, 0)
                    val srcMac = formatMac(bytes, 6)
                    var etherType = u16(bytes, 12)
                    var vlanId: Int? = null
                    var l2Len = 14

                    if (etherType == ETHER_TYPE_VLAN && bytes.size >= 18) {
                        vlanId = u16(bytes, 14) and 0x0FFF
                        etherType = u16(bytes, 16)
                        l2Len = 18
                    }

                    ethernet = EthernetHeader(
                        destinationMac = dstMac,
                        sourceMac = srcMac,
                        etherType = etherType,
                        etherTypeName = etherTypeName(etherType),
                        vlanId = vlanId,
                    )
                    offset = l2Len
                    l3EtherType = etherType

                    if (etherType == ETHER_TYPE_ARP) {
                        val arpResult = parseArp(bytes, offset)
                        arp = arpResult.header
                        val totalL2Len = minOf(bytes.size, l2Len + arpResult.consumedBytes)
                        layerRanges += LayerByteRange(OsiLayer.L2, 0, totalL2Len)
                        offset = totalL2Len
                    } else {
                        layerRanges += LayerByteRange(OsiLayer.L2, 0, l2Len)
                    }
                } else if (bytes.isNotEmpty()) {
                    layerRanges += LayerByteRange(OsiLayer.L2, 0, bytes.size)
                }
            }

            LINKTYPE_LINUX_SLL -> {
                if (bytes.size >= 16) {
                    val addrLen = u16(bytes, 4)
                    val srcMac = if (addrLen == 6) formatMac(bytes, 6) else "00:00:00:00:00:00"
                    val proto = u16(bytes, 14)
                    ethernet = EthernetHeader(
                        destinationMac = "00:00:00:00:00:00",
                        sourceMac = srcMac,
                        etherType = proto,
                        etherTypeName = etherTypeName(proto),
                        vlanId = null,
                    )
                    offset = 16
                    l3EtherType = proto
                    if (proto == ETHER_TYPE_ARP) {
                        val arpResult = parseArp(bytes, offset)
                        arp = arpResult.header
                        val totalL2Len = minOf(bytes.size, 16 + arpResult.consumedBytes)
                        layerRanges += LayerByteRange(OsiLayer.L2, 0, totalL2Len)
                        offset = totalL2Len
                    } else {
                        layerRanges += LayerByteRange(OsiLayer.L2, 0, 16)
                    }
                } else if (bytes.isNotEmpty()) {
                    layerRanges += LayerByteRange(OsiLayer.L2, 0, bytes.size)
                }
            }

            LINKTYPE_RAW_IP -> {
                if (bytes.isNotEmpty()) {
                    l3EtherType = when ((u8(bytes, 0) ushr 4) and 0x0F) {
                        4 -> ETHER_TYPE_IPV4
                        6 -> ETHER_TYPE_IPV6
                        else -> null
                    }
                }
            }

            else -> {
                if (bytes.isNotEmpty()) {
                    l3EtherType = when ((u8(bytes, 0) ushr 4) and 0x0F) {
                        4 -> ETHER_TYPE_IPV4
                        6 -> ETHER_TYPE_IPV6
                        else -> null
                    }
                }
            }
        }

        // L3 parsing
        var l4Offset = -1
        var ipEnd = bytes.size
        var canParseL4 = false
        var upperProto = -1

        when (l3EtherType) {
            ETHER_TYPE_IPV4 -> {
                val v4 = parseIpv4(bytes, offset)
                if (v4 != null) {
                    ip = v4.header
                    layerRanges += LayerByteRange(OsiLayer.L3, offset, v4.actualHeaderLen)
                    l4Offset = offset + v4.actualHeaderLen
                    ipEnd = v4.packetEnd
                    upperProto = v4.header.protocolNumber
                    canParseL4 = v4.header.fragmentOffset == 0 && l4Offset < ipEnd
                }
            }

            ETHER_TYPE_IPV6 -> {
                val v6 = parseIpv6(bytes, offset)
                if (v6 != null) {
                    ip = v6.header
                    layerRanges += LayerByteRange(OsiLayer.L3, offset, v6.actualHeaderLen)
                    l4Offset = offset + v6.actualHeaderLen
                    ipEnd = v6.packetEnd
                    upperProto = v6.header.protocolNumber
                    canParseL4 = l4Offset < ipEnd
                }
            }
        }

        // L4 parsing
        var payloadOffset = -1
        var payloadEnd = ipEnd

        if (canParseL4 && l4Offset in 0 until ipEnd) {
            when (upperProto) {
                IP_PROTO_TCP -> {
                    val tcp = parseTcp(bytes, l4Offset, ipEnd)
                    if (tcp != null) {
                        transportHeader = tcp.header
                        layerRanges += LayerByteRange(OsiLayer.L4, l4Offset, tcp.actualHeaderLen)
                        payloadOffset = l4Offset + tcp.actualHeaderLen
                        payloadEnd = ipEnd
                    }
                }

                IP_PROTO_UDP -> {
                    val udp = parseUdp(bytes, l4Offset, ipEnd)
                    if (udp != null) {
                        transportHeader = udp.header
                        layerRanges += LayerByteRange(OsiLayer.L4, l4Offset, udp.actualHeaderLen)
                        payloadOffset = l4Offset + udp.actualHeaderLen
                        payloadEnd = udp.effectiveEnd
                    }
                }

                IP_PROTO_ICMP -> {
                    val icmp = parseIcmp(bytes, l4Offset, ipEnd, isV6 = false)
                    if (icmp != null) {
                        transportHeader = icmp
                        layerRanges += LayerByteRange(OsiLayer.L4, l4Offset, ipEnd - l4Offset)
                    }
                }

                IP_PROTO_ICMPV6 -> {
                    val icmp = parseIcmp(bytes, l4Offset, ipEnd, isV6 = true)
                    if (icmp != null) {
                        transportHeader = icmp
                        layerRanges += LayerByteRange(OsiLayer.L4, l4Offset, ipEnd - l4Offset)
                    }
                }
            }
        }

        // L7 parsing
        if (payloadOffset in 0 until payloadEnd) {
            val payloadLen = payloadEnd - payloadOffset
            if (payloadLen > 0) {
                layerRanges += LayerByteRange(OsiLayer.L7, payloadOffset, payloadLen)
                appHeader = parseAppLayer(
                    bytes = bytes,
                    offset = payloadOffset,
                    length = payloadLen,
                    transportHeader = transportHeader,
                )
            }
        }

        val direction = resolveDirection(ip = ip, arp = arp, localIps = localIps)

        return CapturedPacket(
            id = id,
            timestampMillis = timestampMillis,
            captureSource = captureSource,
            transport = transport,
            interfaceName = interfaceName,
            direction = direction,
            totalLength = bytes.size,
            linkType = linkType,
            ethernet = ethernet,
            arp = arp,
            ip = ip,
            transportHeader = transportHeader,
            appHeader = appHeader,
            layerRanges = layerRanges,
            rawBytes = bytes,
            note = note,
        )
    }

    private fun resolveDirection(
        ip: IpHeader?,
        arp: ArpHeader?,
        localIps: Set<String>,
    ): PacketDirection {
        if (localIps.isEmpty()) return PacketDirection.INBOUND
        val srcIp = ip?.sourceIp ?: arp?.senderIp
        val dstIp = ip?.destinationIp ?: arp?.targetIp
        val srcLocal = srcIp != null && srcIp in localIps
        val dstLocal = dstIp != null && dstIp in localIps
        return when {
            srcLocal && dstLocal -> PacketDirection.LOCAL
            dstLocal -> PacketDirection.INBOUND
            srcLocal -> PacketDirection.OUTBOUND
            else -> PacketDirection.INBOUND
        }
    }

    private data class ArpParseResult(val header: ArpHeader?, val consumedBytes: Int)

    private fun parseArp(bytes: ByteArray, offset: Int): ArpParseResult {
        if (offset + 8 > bytes.size) {
            return ArpParseResult(null, maxOf(0, bytes.size - offset))
        }
        val hwType = u16(bytes, offset)
        val protoType = u16(bytes, offset + 2)
        val hwLen = u8(bytes, offset + 4)
        val protoLen = u8(bytes, offset + 5)
        val opcode = u16(bytes, offset + 6)
        val expectedLen = 8 + 2 * (hwLen + protoLen)
        if (hwLen == 0 || protoLen == 0 || offset + expectedLen > bytes.size) {
            return ArpParseResult(null, maxOf(0, bytes.size - offset))
        }

        val senderMacOffset = offset + 8
        val senderIpOffset = senderMacOffset + hwLen
        val targetMacOffset = senderIpOffset + protoLen
        val targetIpOffset = targetMacOffset + hwLen

        val senderMac = if (hwLen == 6) formatMac(bytes, senderMacOffset) else formatHexSlice(bytes, senderMacOffset, hwLen)
        val senderIp = if (protoLen == 4) formatIpv4(bytes, senderIpOffset) else formatHexSlice(bytes, senderIpOffset, protoLen)
        val targetMac = if (hwLen == 6) formatMac(bytes, targetMacOffset) else formatHexSlice(bytes, targetMacOffset, hwLen)
        val targetIp = if (protoLen == 4) formatIpv4(bytes, targetIpOffset) else formatHexSlice(bytes, targetIpOffset, protoLen)

        val header = ArpHeader(
            hardwareType = hwType,
            protocolType = protoType,
            opcode = opcode,
            opcodeName = arpOpcodeName(opcode),
            senderMac = senderMac,
            senderIp = senderIp,
            targetMac = targetMac,
            targetIp = targetIp,
        )
        return ArpParseResult(header, expectedLen)
    }

    private data class Ipv4ParseResult(
        val header: Ipv4Header,
        val actualHeaderLen: Int,
        val packetEnd: Int,
    )

    private fun parseIpv4(bytes: ByteArray, offset: Int): Ipv4ParseResult? {
        if (offset + 20 > bytes.size) return null
        val versionIhl = u8(bytes, offset)
        val version = (versionIhl ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = versionIhl and 0x0F
        if (ihl < 5) return null
        val declaredHeaderLen = ihl * 4
        val actualHeaderLen = minOf(declaredHeaderLen, bytes.size - offset)

        val dscpEcn = u8(bytes, offset + 1)
        val dscp = (dscpEcn ushr 2) and 0x3F
        val ecn = dscpEcn and 0x03
        val totalLength = u16(bytes, offset + 2)
        val identification = u16(bytes, offset + 4)
        val flagsAndFrag = u16(bytes, offset + 6)
        val flags = buildSet {
            if ((flagsAndFrag and 0x8000) != 0) add("RF")
            if ((flagsAndFrag and 0x4000) != 0) add("DF")
            if ((flagsAndFrag and 0x2000) != 0) add("MF")
        }
        val fragmentOffset = flagsAndFrag and 0x1FFF
        val ttl = u8(bytes, offset + 8)
        val protocol = u8(bytes, offset + 9)
        val checksum = u16(bytes, offset + 10)
        val srcIp = formatIpv4(bytes, offset + 12)
        val dstIp = formatIpv4(bytes, offset + 16)

        val packetEnd = if (totalLength >= declaredHeaderLen) {
            minOf(bytes.size, offset + totalLength)
        } else {
            bytes.size
        }

        val header = Ipv4Header(
            version = 4,
            ihl = ihl,
            dscp = dscp,
            ecn = ecn,
            totalLength = totalLength,
            identification = identification,
            flags = flags,
            fragmentOffset = fragmentOffset,
            ttlOrHopLimit = ttl,
            protocolNumber = protocol,
            protocolName = ipProtocolName(protocol),
            checksum = checksum,
            sourceIp = srcIp,
            destinationIp = dstIp,
            headerLength = declaredHeaderLen,
        )
        return Ipv4ParseResult(header, actualHeaderLen, packetEnd)
    }

    private data class Ipv6ParseResult(
        val header: Ipv6Header,
        val actualHeaderLen: Int,
        val packetEnd: Int,
    )

    private fun parseIpv6(bytes: ByteArray, offset: Int): Ipv6ParseResult? {
        if (offset + 40 > bytes.size) return null
        val vtf = u32(bytes, offset)
        val version = ((vtf ushr 28) and 0x0FL).toInt()
        if (version != 6) return null

        val trafficClass = ((vtf ushr 20) and 0xFFL).toInt()
        val flowLabel = (vtf and 0xFFFFFL).toInt()
        val payloadLength = u16(bytes, offset + 4)
        val initialNextHeader = u8(bytes, offset + 6)
        val hopLimit = u8(bytes, offset + 7)
        val srcIp = formatIpv6(bytes, offset + 8)
        val dstIp = formatIpv6(bytes, offset + 24)

        val packetEnd = minOf(bytes.size, offset + 40 + payloadLength)

        // Walk standard IPv6 extension headers if present
        var cursor = offset + 40
        var proto = initialNextHeader
        var hops = 0
        while (hops < 8 && cursor < packetEnd) {
            when (proto) {
                0, 43, 60 -> { // Hop-by-Hop, Routing, Destination Options
                    if (cursor + 2 > packetEnd) break
                    val next = u8(bytes, cursor)
                    val extLen = (u8(bytes, cursor + 1) + 1) * 8
                    if (cursor + extLen > packetEnd) break
                    cursor += extLen
                    proto = next
                }

                44 -> { // Fragment header (fixed 8 bytes)
                    if (cursor + 8 > packetEnd) break
                    val next = u8(bytes, cursor)
                    val fragOffset = (u16(bytes, cursor + 2) ushr 3) and 0x1FFF
                    cursor += 8
                    proto = next
                    if (fragOffset != 0) {
                        // Non-initial fragment: stop parsing upper layers
                        break
                    }
                }

                else -> break
            }
            hops++
        }

        val actualHeaderLen = cursor - offset
        val header = Ipv6Header(
            version = 6,
            trafficClass = trafficClass,
            flowLabel = flowLabel,
            payloadLength = payloadLength,
            nextHeader = initialNextHeader,
            ttlOrHopLimit = hopLimit,
            sourceIp = srcIp,
            destinationIp = dstIp,
            protocolNumber = proto,
            protocolName = ipProtocolName(proto),
            headerLength = actualHeaderLen,
            totalLength = 40 + payloadLength,
        )
        return Ipv6ParseResult(header, actualHeaderLen, packetEnd)
    }

    private data class TcpParseResult(val header: TcpHeader, val actualHeaderLen: Int)

    private fun parseTcp(bytes: ByteArray, offset: Int, limit: Int): TcpParseResult? {
        if (offset + 20 > limit) return null
        val srcPort = u16(bytes, offset)
        val dstPort = u16(bytes, offset + 2)
        val seq = u32(bytes, offset + 4)
        val ack = u32(bytes, offset + 8)
        val dataOffsetWords = (u8(bytes, offset + 12) ushr 4) and 0x0F
        val declaredOffsetBytes = maxOf(20, dataOffsetWords * 4)
        val actualHeaderLen = minOf(declaredOffsetBytes, limit - offset)
        val flagsByte = u8(bytes, offset + 13)
        val flags = linkedSetOf<String>().apply {
            if ((flagsByte and 0x02) != 0) add("SYN")
            if ((flagsByte and 0x10) != 0) add("ACK")
            if ((flagsByte and 0x01) != 0) add("FIN")
            if ((flagsByte and 0x04) != 0) add("RST")
            if ((flagsByte and 0x08) != 0) add("PSH")
            if ((flagsByte and 0x20) != 0) add("URG")
            if ((flagsByte and 0x40) != 0) add("ECE")
            if ((flagsByte and 0x80) != 0) add("CWR")
        }
        val windowSize = u16(bytes, offset + 14)
        val checksum = u16(bytes, offset + 16)
        val urgentPointer = u16(bytes, offset + 18)

        val header = TcpHeader(
            sourcePort = srcPort,
            destinationPort = dstPort,
            sequenceNumber = seq,
            acknowledgmentNumber = ack,
            dataOffsetBytes = declaredOffsetBytes,
            flags = flags,
            windowSize = windowSize,
            checksum = checksum,
            urgentPointer = urgentPointer,
        )
        return TcpParseResult(header, actualHeaderLen)
    }

    private data class UdpParseResult(
        val header: UdpHeader,
        val actualHeaderLen: Int,
        val effectiveEnd: Int,
    )

    private fun parseUdp(bytes: ByteArray, offset: Int, limit: Int): UdpParseResult? {
        if (offset + 8 > limit) return null
        val srcPort = u16(bytes, offset)
        val dstPort = u16(bytes, offset + 2)
        val length = u16(bytes, offset + 4)
        val checksum = u16(bytes, offset + 6)
        val effectiveEnd = if (length >= 8) minOf(limit, offset + length) else limit

        val header = UdpHeader(
            sourcePort = srcPort,
            destinationPort = dstPort,
            length = length,
            checksum = checksum,
        )
        return UdpParseResult(header, 8, effectiveEnd)
    }

    private fun parseIcmp(bytes: ByteArray, offset: Int, limit: Int, isV6: Boolean): IcmpHeader? {
        if (offset + 4 > limit) return null
        val type = u8(bytes, offset)
        val code = u8(bytes, offset + 1)
        val checksum = u16(bytes, offset + 2)
        val isEcho = if (isV6) (type == 128 || type == 129) else (type == 8 || type == 0)
        val identifier = if (isEcho && offset + 8 <= limit) u16(bytes, offset + 4) else null
        val sequence = if (isEcho && offset + 8 <= limit) u16(bytes, offset + 6) else null

        return IcmpHeader(
            isV6 = isV6,
            type = type,
            code = code,
            typeDescription = icmpTypeDescription(isV6, type, code),
            checksum = checksum,
            identifier = identifier,
            sequence = sequence,
        )
    }

    private fun parseAppLayer(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        transportHeader: TransportHeader?,
    ): AppHeader {
        val srcPort = transportHeader?.sourcePort
        val dstPort = transportHeader?.destinationPort
        val isTcp = transportHeader is TcpHeader
        val isUdp = transportHeader is UdpHeader

        // 1. DNS (port 53 or mDNS 5353 over UDP/TCP)
        if ((isUdp || isTcp) && (srcPort == 53 || dstPort == 53 || srcPort == 5353 || dstPort == 5353)) {
            val dns = if (isTcp && length >= 14) {
                val tcpDnsLen = u16(bytes, offset)
                val avail = minOf(tcpDnsLen, length - 2)
                if (avail >= 12) parseDns(bytes, offset + 2, avail) else null
            } else {
                parseDns(bytes, offset, length)
            }
            if (dns != null) return dns
        }

        // 2. TLS ClientHello (over TCP)
        if (isTcp) {
            parseTlsClientHello(bytes, offset, length)?.let { return it }
        }

        // 3. HTTP/1.x (over TCP)
        if (isTcp) {
            parseHttp(bytes, offset, length)?.let { return it }
        }

        // 4. Raw fallback
        return RawAppPayload(
            previewText = buildAsciiPreview(bytes, offset, minOf(length, 64)),
            payloadBytes = length,
        )
    }

    private fun parseDns(bytes: ByteArray, dnsStart: Int, length: Int): DnsHeader? {
        if (length < 12 || dnsStart + 12 > bytes.size) return null
        val limit = minOf(bytes.size, dnsStart + length)
        val txId = u16(bytes, dnsStart)
        val flags = u16(bytes, dnsStart + 2)
        val isResponse = (flags and 0x8000) != 0
        val opcode = (flags ushr 11) and 0x0F
        val rcode = flags and 0x0F
        val qdCount = u16(bytes, dnsStart + 4)
        val anCount = u16(bytes, dnsStart + 6)

        val queries = mutableListOf<String>()
        val answers = mutableListOf<String>()

        var cursor = dnsStart + 12
        val maxQuestions = minOf(qdCount, 32)
        for (i in 0 until maxQuestions) {
            if (cursor >= limit) break
            val (qname, nextPos) = readDnsName(bytes, dnsStart, limit, cursor) ?: break
            cursor = nextPos
            if (cursor + 4 > limit) break
            val qtype = u16(bytes, cursor)
            cursor += 4 // qtype + qclass
            val displayName = qname.ifEmpty { "<root>" }
            queries += "$displayName (${dnsRecordTypeName(qtype)})"
        }

        val maxAnswers = minOf(anCount, 32)
        for (i in 0 until maxAnswers) {
            if (cursor >= limit) break
            val (name, nextPos) = readDnsName(bytes, dnsStart, limit, cursor) ?: break
            cursor = nextPos
            if (cursor + 10 > limit) break
            val rtype = u16(bytes, cursor)
            // skip rclass (2) and ttl (4)
            val rdLength = u16(bytes, cursor + 8)
            cursor += 10
            if (cursor + rdLength > limit) break

            val rdataText = when {
                rtype == 1 && rdLength == 4 -> formatIpv4(bytes, cursor)
                rtype == 28 && rdLength == 16 -> formatIpv6(bytes, cursor)
                rtype == 5 || rtype == 2 || rtype == 12 -> {
                    readDnsName(bytes, dnsStart, limit, cursor)?.first ?: "${rdLength}B"
                }

                rtype == 16 && rdLength >= 1 -> {
                    val txtLen = u8(bytes, cursor)
                    val actualTxtLen = minOf(txtLen, rdLength - 1)
                    bytes.decodeToString(cursor + 1, cursor + 1 + actualTxtLen)
                }

                else -> "${rdLength}B"
            }
            val owner = name.ifEmpty { "<root>" }
            answers += "$owner -> $rdataText (${dnsRecordTypeName(rtype)})"
            cursor += rdLength
        }

        return DnsHeader(
            transactionId = txId,
            isResponse = isResponse,
            opcode = opcode,
            responseCode = rcode,
            questionCount = qdCount,
            answerCount = anCount,
            queries = queries,
            answers = answers,
        )
    }

    private fun readDnsName(
        bytes: ByteArray,
        dnsStart: Int,
        limit: Int,
        startPos: Int,
    ): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = startPos
        var endPosAfterName = -1
        var jumped = false
        var hops = 0
        val visited = HashSet<Int>()

        while (pos < limit && hops < 64) {
            if (!visited.add(pos)) return null // prevent pointer loop
            val len = u8(bytes, pos)
            when {
                len == 0 -> {
                    if (!jumped) endPosAfterName = pos + 1
                    return labels.joinToString(".") to endPosAfterName
                }

                (len and 0xC0) == 0xC0 -> {
                    if (pos + 2 > limit) return null
                    if (!jumped) {
                        endPosAfterName = pos + 2
                        jumped = true
                    }
                    val ptrOffset = ((len and 0x3F) shl 8) or u8(bytes, pos + 1)
                    val target = dnsStart + ptrOffset
                    if (target !in dnsStart until limit) return null
                    pos = target
                    hops++
                }

                (len and 0xC0) != 0 -> return null

                else -> {
                    pos++
                    if (pos + len > limit) return null
                    labels += bytes.decodeToString(pos, pos + len)
                    pos += len
                    hops++
                }
            }
        }
        return null
    }

    private fun parseTlsClientHello(bytes: ByteArray, offset: Int, length: Int): TlsClientHelloHeader? {
        if (length < 9 || offset + length > bytes.size) return null

        val contentType = u8(bytes, offset)
        if (contentType != 0x16) return null // Handshake record
        val recMajor = u8(bytes, offset + 1)
        val recMinor = u8(bytes, offset + 2)
        if (recMajor != 0x03 || recMinor !in 0x00..0x04) return null
        val recordVersion = tlsVersionName((recMajor shl 8) or recMinor)
        val recordLength = u16(bytes, offset + 3)
        val limit = minOf(offset + length, offset + 5 + recordLength)
        if (limit < offset + 9) return null

        val handshakeType = u8(bytes, offset + 5)
        if (handshakeType != 0x01) return null // ClientHello

        var cursor = offset + 9
        if (cursor + 2 + 32 + 1 > limit) return null
        val legacyVersionInt = u16(bytes, cursor)
        var handshakeVersion = tlsVersionName(legacyVersionInt)
        cursor += 2 + 32 // client_version + random

        // Session ID
        val sessionIdLen = u8(bytes, cursor)
        cursor += 1
        if (cursor + sessionIdLen + 2 > limit) return null
        cursor += sessionIdLen

        // Cipher suites
        val cipherSuitesLen = u16(bytes, cursor)
        cursor += 2
        if (cipherSuitesLen < 2 || cipherSuitesLen % 2 != 0 || cursor + cipherSuitesLen + 1 > limit) return null
        val cipherSuiteCount = cipherSuitesLen / 2
        cursor += cipherSuitesLen

        // Compression methods
        val compressionLen = u8(bytes, cursor)
        cursor += 1
        if (cursor + compressionLen > limit) return null
        cursor += compressionLen

        var sniHost: String? = null
        val alpnProtocols = mutableListOf<String>()

        // Extensions (optional)
        if (cursor + 2 <= limit) {
            val extTotalLen = u16(bytes, cursor)
            cursor += 2
            val extEnd = minOf(limit, cursor + extTotalLen)

            while (cursor + 4 <= extEnd) {
                val extType = u16(bytes, cursor)
                val extLen = u16(bytes, cursor + 2)
                cursor += 4
                if (cursor + extLen > extEnd) break

                when (extType) {
                    0x0000 -> { // SNI
                        if (extLen >= 5) {
                            val listLen = u16(bytes, cursor)
                            var sniPos = cursor + 2
                            val sniEnd = minOf(cursor + extLen, sniPos + listLen)
                            while (sniPos + 3 <= sniEnd) {
                                val nameType = u8(bytes, sniPos)
                                val nameLen = u16(bytes, sniPos + 1)
                                sniPos += 3
                                if (sniPos + nameLen > sniEnd) break
                                if (nameType == 0x00 && nameLen > 0) {
                                    sniHost = bytes.decodeToString(sniPos, sniPos + nameLen)
                                    break
                                }
                                sniPos += nameLen
                            }
                        }
                    }

                    0x0010 -> { // ALPN
                        if (extLen >= 3) {
                            val listLen = u16(bytes, cursor)
                            var alpnPos = cursor + 2
                            val alpnEnd = minOf(cursor + extLen, alpnPos + listLen)
                            while (alpnPos + 1 <= alpnEnd) {
                                val protoLen = u8(bytes, alpnPos)
                                alpnPos += 1
                                if (protoLen == 0 || alpnPos + protoLen > alpnEnd) break
                                alpnProtocols += bytes.decodeToString(alpnPos, alpnPos + protoLen)
                                alpnPos += protoLen
                            }
                        }
                    }

                    0x002B -> { // supported_versions
                        if (extLen >= 3) {
                            val listLen = u8(bytes, cursor)
                            var verPos = cursor + 1
                            val verEnd = minOf(cursor + extLen, verPos + listLen)
                            var highest = 0
                            while (verPos + 2 <= verEnd) {
                                val ver = u16(bytes, verPos)
                                if (ver in 0x0300..0x0304 && ver > highest) {
                                    highest = ver
                                }
                                verPos += 2
                            }
                            if (highest != 0) {
                                handshakeVersion = tlsVersionName(highest)
                            }
                        }
                    }
                }

                cursor += extLen
            }
        }

        return TlsClientHelloHeader(
            recordVersion = recordVersion,
            handshakeVersion = handshakeVersion,
            sniHost = sniHost,
            cipherSuiteCount = cipherSuiteCount,
            alpnProtocols = alpnProtocols,
        )
    }

    private fun parseHttp(bytes: ByteArray, offset: Int, length: Int): HttpHeader? {
        if (length < 8 || offset + length > bytes.size) return null
        val inspectLen = minOf(length, 4096)
        val prefixLen = minOf(inspectLen, 16)
        val prefix = bytes.decodeToString(offset, offset + prefixLen)

        val isRequest = HTTP_METHODS.any { prefix.startsWith(it) }
        val isResponse = !isRequest && prefix.startsWith("HTTP/1.")
        if (!isRequest && !isResponse) return null

        val rawText = bytes.decodeToString(offset, offset + inspectLen)
        val headerBlock = rawText.substringBefore("\r\n\r\n").substringBefore("\n\n")
        val lines = headerBlock.split("\r\n", "\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null

        val firstLine = lines.first().trim()
        val parts = firstLine.split(' ', limit = 3)
        if (parts.size < 2) return null

        val methodOrStatus: String
        val targetOrReason: String
        val version: String

        if (isRequest) {
            methodOrStatus = parts[0]
            targetOrReason = parts[1]
            version = parts.getOrElse(2) { "HTTP/1.1" }
            if (!version.startsWith("HTTP/")) return null
        } else {
            version = parts[0]
            methodOrStatus = parts[1]
            targetOrReason = parts.getOrElse(2) { "" }
        }

        val headers = LinkedHashMap<String, String>()
        var host: String? = null
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colonIdx = line.indexOf(':')
            if (colonIdx > 0) {
                val key = line.substring(0, colonIdx).trim()
                val value = line.substring(colonIdx + 1).trim()
                headers[key] = value
                if (key.equals("Host", ignoreCase = true)) {
                    host = value
                }
            }
        }

        return HttpHeader(
            isRequest = isRequest,
            methodOrStatus = methodOrStatus,
            targetOrReason = targetOrReason,
            version = version,
            host = host,
            headers = headers,
        )
    }

    private fun buildAsciiPreview(bytes: ByteArray, offset: Int, len: Int): String {
        val sb = StringBuilder(len)
        for (i in 0 until len) {
            val b = bytes[offset + i].toInt() and 0xFF
            sb.append(if (b in 0x20..0x7E) b.toChar() else '.')
        }
        return sb.toString()
    }

    private fun u8(bytes: ByteArray, offset: Int): Int = bytes[offset].toInt() and 0xFF

    private fun u16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)

    private fun u32(bytes: ByteArray, offset: Int): Long =
        ((bytes[offset].toLong() and 0xFFL) shl 24) or
            ((bytes[offset + 1].toLong() and 0xFFL) shl 16) or
            ((bytes[offset + 2].toLong() and 0xFFL) shl 8) or
            (bytes[offset + 3].toLong() and 0xFFL)

    internal fun formatMac(bytes: ByteArray, offset: Int): String = buildString(17) {
        for (i in 0 until 6) {
            if (i > 0) append(':')
            val b = bytes[offset + i].toInt() and 0xFF
            append(HEX_UPPER[b ushr 4])
            append(HEX_UPPER[b and 0x0F])
        }
    }

    private fun formatHexSlice(bytes: ByteArray, offset: Int, len: Int): String = buildString(len * 2) {
        for (i in 0 until len) {
            val b = bytes[offset + i].toInt() and 0xFF
            append(HEX_UPPER[b ushr 4])
            append(HEX_UPPER[b and 0x0F])
        }
    }

    internal fun formatIpv4(bytes: ByteArray, offset: Int): String =
        "${u8(bytes, offset)}.${u8(bytes, offset + 1)}.${u8(bytes, offset + 2)}.${u8(bytes, offset + 3)}"

    internal fun formatIpv6(bytes: ByteArray, offset: Int): String {
        val groups = IntArray(8) { i -> u16(bytes, offset + i * 2) }
        // RFC 5952: find longest run of >= 2 consecutive zero groups
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (groups[i] == 0) {
                if (curStart == -1) curStart = i
                curLen++
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if (bestLen < 2) {
            return groups.joinToString(":") { it.toString(16) }
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
            } else {
                if (i > 0 && i != bestStart + bestLen) {
                    sb.append(':')
                }
                sb.append(groups[i].toString(16))
                i++
            }
        }
        return sb.toString()
    }

    private fun etherTypeName(etherType: Int): String = when (etherType) {
        ETHER_TYPE_IPV4 -> "IPv4"
        ETHER_TYPE_ARP -> "ARP"
        ETHER_TYPE_VLAN -> "802.1Q VLAN"
        ETHER_TYPE_IPV6 -> "IPv6"
        0x88CC -> "LLDP"
        0x888E -> "EAPOL"
        else -> "0x${etherType.toString(16).uppercase().padStart(4, '0')}"
    }

    private fun arpOpcodeName(opcode: Int): String = when (opcode) {
        1 -> "Request"
        2 -> "Reply"
        3 -> "RARP Request"
        4 -> "RARP Reply"
        else -> "Opcode $opcode"
    }

    private fun ipProtocolName(protocol: Int): String = when (protocol) {
        1 -> "ICMP"
        2 -> "IGMP"
        6 -> "TCP"
        17 -> "UDP"
        41 -> "IPv6-in-IPv4"
        47 -> "GRE"
        50 -> "ESP"
        51 -> "AH"
        58 -> "ICMPv6"
        89 -> "OSPF"
        132 -> "SCTP"
        else -> "Proto $protocol"
    }

    private fun icmpTypeDescription(isV6: Boolean, type: Int, code: Int): String = if (isV6) {
        when (type) {
            1 -> "Destination Unreachable"
            2 -> "Packet Too Big"
            3 -> "Time Exceeded"
            4 -> "Parameter Problem"
            128 -> "Echo Request"
            129 -> "Echo Reply"
            133 -> "Router Solicitation"
            134 -> "Router Advertisement"
            135 -> "Neighbor Solicitation"
            136 -> "Neighbor Advertisement"
            else -> "Type $type (code $code)"
        }
    } else {
        when (type) {
            0 -> "Echo Reply"
            3 -> when (code) {
                0 -> "Net Unreachable"
                1 -> "Host Unreachable"
                3 -> "Port Unreachable"
                4 -> "Fragmentation Needed"
                else -> "Destination Unreachable"
            }

            5 -> "Redirect"
            8 -> "Echo Request"
            11 -> "Time Exceeded"
            else -> "Type $type (code $code)"
        }
    }

    private fun dnsRecordTypeName(qtype: Int): String = when (qtype) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        65 -> "HTTPS"
        255 -> "ANY"
        else -> "TYPE$qtype"
    }

    private fun tlsVersionName(version: Int): String = when (version) {
        0x0300 -> "SSL 3.0"
        0x0301 -> "TLS 1.0"
        0x0302 -> "TLS 1.1"
        0x0303 -> "TLS 1.2"
        0x0304 -> "TLS 1.3"
        else -> "0x${version.toString(16).uppercase().padStart(4, '0')}"
    }

    private val HEX_UPPER = charArrayOf(
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
    )
}
