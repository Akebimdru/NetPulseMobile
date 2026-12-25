package com.netpulse.core

enum class OsiLayer(
    val code: String,
    val label: String,
    val shortDesc: String,
) {
    L2("L2", "Data Link", "Ethernet / MAC / ARP"),
    L3("L3", "Network", "IPv4 / IPv6"),
    L4("L4", "Transport", "TCP / UDP / ICMP"),
    L7("L7", "Application", "DNS / HTTP / TLS"),
}

enum class NetworkTransport(val displayName: String) {
    WIFI("Wi-Fi"),
    CELLULAR("Cellular"),
    ETHERNET("Ethernet"),
    VPN("VPN"),
    OTHER("Other"),
}

enum class PacketDirection(val symbol: String, val label: String) {
    INBOUND("↓", "Inbound"),
    OUTBOUND("↑", "Outbound"),
    LOCAL("↔", "Local"),
}

enum class CaptureSource(val label: String) {
    LIVE_VPN("Live VPN (L3+)"),
    SIMULATION("Simulation (L2–L7)"),
    PCAP_IMPORT("PCAP Import"),
}

data class LayerByteRange(
    val layer: OsiLayer,
    val startOffset: Int,
    val length: Int,
) {
    val endOffsetExclusive: Int
        get() = startOffset + length

    operator fun contains(offset: Int): Boolean = offset in startOffset until endOffsetExclusive
}

data class EthernetHeader(
    val destinationMac: String,
    val sourceMac: String,
    val etherType: Int,
    val etherTypeName: String,
    val vlanId: Int? = null,
)

data class ArpHeader(
    val hardwareType: Int,
    val protocolType: Int,
    val opcode: Int,
    val opcodeName: String,
    val senderMac: String,
    val senderIp: String,
    val targetMac: String,
    val targetIp: String,
)

sealed interface IpHeader {
    val version: Int
    val sourceIp: String
    val destinationIp: String
    val protocolNumber: Int
    val protocolName: String
    val headerLength: Int
    val totalLength: Int
    val ttlOrHopLimit: Int
}

data class Ipv4Header(
    override val version: Int = 4,
    val ihl: Int,
    val dscp: Int,
    val ecn: Int,
    override val totalLength: Int,
    val identification: Int,
    val flags: Set<String>,
    val fragmentOffset: Int,
    override val ttlOrHopLimit: Int,
    override val protocolNumber: Int,
    override val protocolName: String,
    val checksum: Int,
    override val sourceIp: String,
    override val destinationIp: String,
    override val headerLength: Int = ihl * 4,
) : IpHeader

data class Ipv6Header(
    override val version: Int = 6,
    val trafficClass: Int,
    val flowLabel: Int,
    val payloadLength: Int,
    val nextHeader: Int,
    override val ttlOrHopLimit: Int,
    override val sourceIp: String,
    override val destinationIp: String,
    override val protocolNumber: Int = nextHeader,
    override val protocolName: String,
    override val headerLength: Int = 40,
    override val totalLength: Int = headerLength + payloadLength,
) : IpHeader

sealed interface TransportHeader {
    val protocolName: String
    val sourcePort: Int?
    val destinationPort: Int?
    val headerLength: Int
}

data class TcpHeader(
    override val sourcePort: Int,
    override val destinationPort: Int,
    val sequenceNumber: Long,
    val acknowledgmentNumber: Long,
    val dataOffsetBytes: Int,
    val flags: Set<String>,
    val windowSize: Int,
    val checksum: Int,
    val urgentPointer: Int,
) : TransportHeader {
    override val protocolName: String get() = "TCP"
    override val headerLength: Int get() = dataOffsetBytes
}

data class UdpHeader(
    override val sourcePort: Int,
    override val destinationPort: Int,
    val length: Int,
    val checksum: Int,
) : TransportHeader {
    override val protocolName: String get() = "UDP"
    override val headerLength: Int get() = 8
}

data class IcmpHeader(
    val isV6: Boolean,
    val type: Int,
    val code: Int,
    val typeDescription: String,
    val checksum: Int,
    val identifier: Int?,
    val sequence: Int?,
) : TransportHeader {
    override val protocolName: String get() = if (isV6) "ICMPv6" else "ICMP"
    override val sourcePort: Int? get() = null
    override val destinationPort: Int? get() = null
    override val headerLength: Int get() = 8
}

sealed interface AppHeader {
    val protocolName: String
    val summary: String
}

data class DnsHeader(
    val transactionId: Int,
    val isResponse: Boolean,
    val opcode: Int,
    val responseCode: Int,
    val questionCount: Int,
    val answerCount: Int,
    val queries: List<String>,
    val answers: List<String>,
) : AppHeader {
    override val protocolName: String get() = "DNS"

    override val summary: String
        get() {
            val kind = if (isResponse) "Response" else "Query"
            val q = queries.firstOrNull().orEmpty()
            return when {
                isResponse && answers.isNotEmpty() -> "$kind $q -> ${answers.joinToString(", ")}"
                q.isNotEmpty() -> "$kind $q"
                else -> "$kind (id=0x${transactionId.toString(16).uppercase().padStart(4, '0')})"
            }
        }
}

data class HttpHeader(
    val isRequest: Boolean,
    val methodOrStatus: String,
    val targetOrReason: String,
    val version: String,
    val host: String?,
    val headers: Map<String, String>,
) : AppHeader {
    override val protocolName: String get() = "HTTP"

    override val summary: String
        get() = if (isRequest) {
            val hostSuffix = host?.let { " ($it)" } ?: ""
            "$methodOrStatus $targetOrReason$hostSuffix"
        } else {
            "$version $methodOrStatus $targetOrReason".trim()
        }
}

data class TlsClientHelloHeader(
    val recordVersion: String,
    val handshakeVersion: String,
    val sniHost: String?,
    val cipherSuiteCount: Int,
    val alpnProtocols: List<String>,
) : AppHeader {
    override val protocolName: String get() = "TLS"

    override val summary: String
        get() = buildString {
            append("ClientHello (").append(handshakeVersion).append(')')
            if (!sniHost.isNullOrBlank()) {
                append(" SNI=").append(sniHost)
            }
            if (alpnProtocols.isNotEmpty()) {
                append(" ALPN=").append(alpnProtocols.joinToString(","))
            }
        }
}

data class RawAppPayload(
    val previewText: String,
    val payloadBytes: Int,
) : AppHeader {
    override val protocolName: String get() = "Payload"

    override val summary: String
        get() = if (previewText.isNotBlank()) {
            "$payloadBytes B: $previewText"
        } else {
            "$payloadBytes B binary payload"
        }
}

data class CapturedPacket(
    val id: Long,
    val timestampMillis: Long,
    val captureSource: CaptureSource,
    val transport: NetworkTransport,
    val interfaceName: String,
    val direction: PacketDirection,
    val totalLength: Int,
    val linkType: Int,
    val ethernet: EthernetHeader?,
    val arp: ArpHeader?,
    val ip: IpHeader?,
    val transportHeader: TransportHeader?,
    val appHeader: AppHeader?,
    val layerRanges: List<LayerByteRange>,
    val rawBytes: ByteArray,
    val note: String? = null,
) {
    val primaryProtocol: String
        get() = when {
            appHeader != null && appHeader !is RawAppPayload -> appHeader.protocolName
            arp != null -> "ARP"
            transportHeader != null -> transportHeader.protocolName
            ip != null -> "IPv${ip.version}"
            ethernet != null -> ethernet.etherTypeName
            else -> "RAW"
        }

    val availableLayers: Set<OsiLayer>
        get() = buildSet {
            if (ethernet != null || arp != null) add(OsiLayer.L2)
            if (ip != null) add(OsiLayer.L3)
            if (transportHeader != null) add(OsiLayer.L4)
            if (appHeader != null) add(OsiLayer.L7)
            layerRanges.forEach { add(it.layer) }
        }

    val sourceEndpoint: String
        get() = when {
            ip != null -> formatEndpoint(ip.sourceIp, transportHeader?.sourcePort)
            arp != null -> "${arp.senderIp} (${arp.senderMac})"
            ethernet != null -> ethernet.sourceMac
            else -> "Unknown"
        }

    val destinationEndpoint: String
        get() = when {
            ip != null -> formatEndpoint(ip.destinationIp, transportHeader?.destinationPort)
            arp != null -> "${arp.targetIp} (${arp.targetMac})"
            ethernet != null -> ethernet.destinationMac
            else -> "Unknown"
        }

    fun summaryForLayers(selectedLayers: Set<OsiLayer>): Map<OsiLayer, List<Pair<String, String>>> {
        val result = LinkedHashMap<OsiLayer, List<Pair<String, String>>>()

        if (OsiLayer.L2 in selectedLayers) {
            val fields = mutableListOf<Pair<String, String>>()
            ethernet?.let { eth ->
                fields += "Source MAC" to eth.sourceMac
                fields += "Destination MAC" to eth.destinationMac
                fields += "EtherType" to "${eth.etherTypeName} (0x${hex4(eth.etherType)})"
                eth.vlanId?.let { vlan ->
                    fields += "802.1Q VLAN ID" to vlan.toString()
                }
            }
            arp?.let { a ->
                fields += "ARP Operation" to "${a.opcodeName} (${a.opcode})"
                fields += "Sender" to "${a.senderIp} (${a.senderMac})"
                fields += "Target" to "${a.targetIp} (${a.targetMac})"
            }
            if (fields.isNotEmpty()) {
                result[OsiLayer.L2] = fields
            }
        }

        if (OsiLayer.L3 in selectedLayers) {
            val fields = mutableListOf<Pair<String, String>>()
            when (val ipHdr = ip) {
                is Ipv4Header -> {
                    fields += "Version" to "IPv4"
                    fields += "Source IP" to ipHdr.sourceIp
                    fields += "Destination IP" to ipHdr.destinationIp
                    fields += "Header / Total Length" to "${ipHdr.headerLength} B (IHL ${ipHdr.ihl}) / ${ipHdr.totalLength} B"
                    fields += "DSCP / ECN" to "${ipHdr.dscp} / ${ipHdr.ecn}"
                    fields += "Identification" to "0x${hex4(ipHdr.identification)}"
                    fields += "Flags / Frag Offset" to "${if (ipHdr.flags.isEmpty()) "None" else ipHdr.flags.joinToString(", ")} / ${ipHdr.fragmentOffset}"
                    fields += "TTL" to ipHdr.ttlOrHopLimit.toString()
                    fields += "Protocol" to "${ipHdr.protocolName} (${ipHdr.protocolNumber})"
                    fields += "Header Checksum" to "0x${hex4(ipHdr.checksum)}"
                }

                is Ipv6Header -> {
                    fields += "Version" to "IPv6"
                    fields += "Source IP" to ipHdr.sourceIp
                    fields += "Destination IP" to ipHdr.destinationIp
                    fields += "Traffic Class" to "0x${hex2(ipHdr.trafficClass)}"
                    fields += "Flow Label" to "0x${ipHdr.flowLabel.toString(16).uppercase().padStart(5, '0')}"
                    fields += "Payload Length" to "${ipHdr.payloadLength} B"
                    fields += "Next Header" to "${ipHdr.protocolName} (${ipHdr.nextHeader})"
                    fields += "Hop Limit" to ipHdr.ttlOrHopLimit.toString()
                }

                null -> Unit
            }
            if (fields.isNotEmpty()) {
                result[OsiLayer.L3] = fields
            }
        }

        if (OsiLayer.L4 in selectedLayers) {
            val fields = mutableListOf<Pair<String, String>>()
            when (val l4 = transportHeader) {
                is TcpHeader -> {
                    fields += "Protocol" to "TCP"
                    fields += "Ports" to "${l4.sourcePort} → ${l4.destinationPort}"
                    fields += "Flags" to if (l4.flags.isEmpty()) "None" else l4.flags.joinToString(", ")
                    fields += "Sequence" to l4.sequenceNumber.toString()
                    fields += "Acknowledgment" to l4.acknowledgmentNumber.toString()
                    fields += "Header Length" to "${l4.dataOffsetBytes} B"
                    fields += "Window Size" to l4.windowSize.toString()
                    fields += "Checksum" to "0x${hex4(l4.checksum)}"
                    if (l4.urgentPointer != 0) {
                        fields += "Urgent Pointer" to l4.urgentPointer.toString()
                    }
                }

                is UdpHeader -> {
                    fields += "Protocol" to "UDP"
                    fields += "Ports" to "${l4.sourcePort} → ${l4.destinationPort}"
                    fields += "Length" to "${l4.length} B"
                    fields += "Checksum" to "0x${hex4(l4.checksum)}"
                }

                is IcmpHeader -> {
                    fields += "Protocol" to l4.protocolName
                    fields += "Type" to "${l4.typeDescription} (${l4.type})"
                    fields += "Code" to l4.code.toString()
                    fields += "Checksum" to "0x${hex4(l4.checksum)}"
                    l4.identifier?.let { fields += "Identifier" to it.toString() }
                    l4.sequence?.let { fields += "Sequence" to it.toString() }
                }

                null -> Unit
            }
            if (fields.isNotEmpty()) {
                result[OsiLayer.L4] = fields
            }
        }

        if (OsiLayer.L7 in selectedLayers) {
            val fields = mutableListOf<Pair<String, String>>()
            when (val app = appHeader) {
                is DnsHeader -> {
                    fields += "Protocol" to "DNS"
                    fields += "Transaction ID" to "0x${hex4(app.transactionId)}"
                    fields += "Message Type" to if (app.isResponse) "Response" else "Query"
                    fields += "Opcode / RCODE" to "${app.opcode} / ${dnsRcodeName(app.responseCode)}"
                    fields += "Questions / Answers" to "${app.questionCount} / ${app.answerCount}"
                    if (app.queries.isNotEmpty()) {
                        fields += "Queries" to app.queries.joinToString("; ")
                    }
                    if (app.answers.isNotEmpty()) {
                        fields += "Answers" to app.answers.joinToString("; ")
                    }
                }

                is HttpHeader -> {
                    fields += "Protocol" to "HTTP"
                    fields += "Message Type" to if (app.isRequest) "Request" else "Response"
                    if (app.isRequest) {
                        fields += "Method" to app.methodOrStatus
                        fields += "Target" to app.targetOrReason
                    } else {
                        fields += "Status" to "${app.methodOrStatus} ${app.targetOrReason}".trim()
                    }
                    fields += "Version" to app.version
                    app.host?.let { fields += "Host" to it }
                    app.headers.entries.take(6).forEach { (k, v) ->
                        if (!k.equals("Host", ignoreCase = true)) {
                            fields += k to v
                        }
                    }
                }

                is TlsClientHelloHeader -> {
                    fields += "Protocol" to "TLS ClientHello"
                    fields += "Record Version" to app.recordVersion
                    fields += "Handshake Version" to app.handshakeVersion
                    app.sniHost?.let { fields += "SNI Host" to it }
                    fields += "Cipher Suites" to app.cipherSuiteCount.toString()
                    if (app.alpnProtocols.isNotEmpty()) {
                        fields += "ALPN" to app.alpnProtocols.joinToString(", ")
                    }
                }

                is RawAppPayload -> {
                    fields += "Payload Size" to "${app.payloadBytes} B"
                    if (app.previewText.isNotEmpty()) {
                        fields += "Preview" to app.previewText
                    }
                }

                null -> Unit
            }
            if (fields.isNotEmpty()) {
                result[OsiLayer.L7] = fields
            }
        }

        return result
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CapturedPacket) return false

        if (id != other.id) return false
        if (timestampMillis != other.timestampMillis) return false
        if (captureSource != other.captureSource) return false
        if (transport != other.transport) return false
        if (interfaceName != other.interfaceName) return false
        if (direction != other.direction) return false
        if (totalLength != other.totalLength) return false
        if (linkType != other.linkType) return false
        if (ethernet != other.ethernet) return false
        if (arp != other.arp) return false
        if (ip != other.ip) return false
        if (transportHeader != other.transportHeader) return false
        if (appHeader != other.appHeader) return false
        if (layerRanges != other.layerRanges) return false
        if (!rawBytes.contentEquals(other.rawBytes)) return false
        if (note != other.note) return false

        return true
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + timestampMillis.hashCode()
        result = 31 * result + captureSource.hashCode()
        result = 31 * result + transport.hashCode()
        result = 31 * result + interfaceName.hashCode()
        result = 31 * result + direction.hashCode()
        result = 31 * result + totalLength
        result = 31 * result + linkType
        result = 31 * result + (ethernet?.hashCode() ?: 0)
        result = 31 * result + (arp?.hashCode() ?: 0)
        result = 31 * result + (ip?.hashCode() ?: 0)
        result = 31 * result + (transportHeader?.hashCode() ?: 0)
        result = 31 * result + (appHeader?.hashCode() ?: 0)
        result = 31 * result + layerRanges.hashCode()
        result = 31 * result + rawBytes.contentHashCode()
        result = 31 * result + (note?.hashCode() ?: 0)
        return result
    }

    private companion object {
        fun formatEndpoint(ip: String, port: Int?): String = when {
            port == null -> ip
            ':' in ip -> "[$ip]:$port"
            else -> "$ip:$port"
        }

        fun hex2(value: Int): String = (value and 0xFF).toString(16).uppercase().padStart(2, '0')
        fun hex4(value: Int): String = (value and 0xFFFF).toString(16).uppercase().padStart(4, '0')

        fun dnsRcodeName(rcode: Int): String = when (rcode) {
            0 -> "NOERROR (0)"
            1 -> "FORMERR (1)"
            2 -> "SERVFAIL (2)"
            3 -> "NXDOMAIN (3)"
            4 -> "NOTIMP (4)"
            5 -> "REFUSED (5)"
            else -> rcode.toString()
        }
    }
}
