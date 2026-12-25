package com.netpulse.core

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

object PacketBuilder {
    const val ETHER_TYPE_IPV4 = 0x0800
    const val ETHER_TYPE_ARP = 0x0806
    const val ETHER_TYPE_VLAN = 0x8100
    const val ETHER_TYPE_IPV6 = 0x86DD

    const val IP_PROTO_ICMP = 1
    const val IP_PROTO_TCP = 6
    const val IP_PROTO_UDP = 17
    const val IP_PROTO_ICMPV6 = 58

    fun parseMac(mac: String): ByteArray {
        val parts = mac.split(':', '-')
        require(parts.size == 6) { "Invalid MAC address: $mac" }
        return ByteArray(6) { i -> parts[i].toInt(16).toByte() }
    }

    fun parseIpv4(ip: String): ByteArray {
        val parts = ip.split('.')
        require(parts.size == 4) { "Invalid IPv4 address: $ip" }
        return ByteArray(4) { i ->
            val octet = parts[i].toInt()
            require(octet in 0..255) { "Invalid IPv4 octet: $octet" }
            octet.toByte()
        }
    }

    fun parseIpv6(ip: String): ByteArray {
        val halves = ip.split("::")
        require(halves.size <= 2) { "Invalid IPv6 address: $ip" }
        val left = if (halves[0].isEmpty()) emptyList() else halves[0].split(':')
        val right = if (halves.size == 2 && halves[1].isNotEmpty()) halves[1].split(':') else emptyList()
        val missingZeros = if (halves.size == 2) 8 - (left.size + right.size) else 0
        require(missingZeros >= 0 && left.size + missingZeros + right.size == 8) {
            "Invalid IPv6 address: $ip"
        }

        val groups = ArrayList<Int>(8)
        left.forEach { groups += it.toInt(16) }
        repeat(missingZeros) { groups += 0 }
        right.forEach { groups += it.toInt(16) }

        val out = ByteArray(16)
        for (i in 0 until 8) {
            out[i * 2] = ((groups[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (groups[i] and 0xFF).toByte()
        }
        return out
    }

    fun internetChecksum(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    fun buildEthernetFrame(
        dstMac: String,
        srcMac: String,
        etherType: Int,
        payload: ByteArray,
        vlanId: Int? = null,
    ): ByteArray {
        val headerLen = if (vlanId != null) 18 else 14
        val buf = ByteBuffer.allocate(headerLen + payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(parseMac(dstMac))
        buf.put(parseMac(srcMac))
        if (vlanId != null) {
            buf.putShort(ETHER_TYPE_VLAN.toShort())
            buf.putShort((vlanId and 0x0FFF).toShort())
        }
        buf.putShort((etherType and 0xFFFF).toShort())
        buf.put(payload)
        return buf.array()
    }

    fun buildArpPayload(
        opcode: Int,
        senderMac: String,
        senderIp: String,
        targetMac: String,
        targetIp: String,
    ): ByteArray {
        val buf = ByteBuffer.allocate(28).order(ByteOrder.BIG_ENDIAN)
        buf.putShort(1) // Ethernet
        buf.putShort(ETHER_TYPE_IPV4.toShort())
        buf.put(6) // MAC len
        buf.put(4) // IPv4 len
        buf.putShort(opcode.toShort())
        buf.put(parseMac(senderMac))
        buf.put(parseIpv4(senderIp))
        buf.put(parseMac(targetMac))
        buf.put(parseIpv4(targetIp))
        return buf.array()
    }

    fun buildIpv4Packet(
        srcIp: String,
        dstIp: String,
        protocol: Int,
        payload: ByteArray,
        ttl: Int = 64,
        identification: Int = 0x1A2B,
        dontFragment: Boolean = true,
        moreFragments: Boolean = false,
        fragmentOffset: Int = 0,
        dscp: Int = 0,
        ecn: Int = 0,
    ): ByteArray {
        val headerLen = 20
        val totalLength = headerLen + payload.size
        val out = ByteArray(totalLength)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)

        buf.put(0x45.toByte()) // version=4, IHL=5
        buf.put((((dscp and 0x3F) shl 2) or (ecn and 0x03)).toByte())
        buf.putShort(totalLength.toShort())
        buf.putShort(identification.toShort())
        var flagsFrag = fragmentOffset and 0x1FFF
        if (dontFragment) flagsFrag = flagsFrag or 0x4000
        if (moreFragments) flagsFrag = flagsFrag or 0x2000
        buf.putShort(flagsFrag.toShort())
        buf.put(ttl.toByte())
        buf.put(protocol.toByte())
        buf.putShort(0) // checksum placeholder
        buf.put(parseIpv4(srcIp))
        buf.put(parseIpv4(dstIp))
        buf.put(payload)

        val checksum = internetChecksum(out, 0, headerLen)
        out[10] = ((checksum ushr 8) and 0xFF).toByte()
        out[11] = (checksum and 0xFF).toByte()
        return out
    }

    fun buildIpv6Packet(
        srcIp: String,
        dstIp: String,
        nextHeader: Int,
        payload: ByteArray,
        hopLimit: Int = 64,
        trafficClass: Int = 0,
        flowLabel: Int = 0,
    ): ByteArray {
        val buf = ByteBuffer.allocate(40 + payload.size).order(ByteOrder.BIG_ENDIAN)
        val vtf = (6 shl 28) or ((trafficClass and 0xFF) shl 20) or (flowLabel and 0xFFFFF)
        buf.putInt(vtf)
        buf.putShort(payload.size.toShort())
        buf.put(nextHeader.toByte())
        buf.put(hopLimit.toByte())
        buf.put(parseIpv6(srcIp))
        buf.put(parseIpv6(dstIp))
        buf.put(payload)
        return buf.array()
    }

    fun buildTcpSegment(
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Set<String>,
        payload: ByteArray = ByteArray(0),
        windowSize: Int = 65535,
        checksum: Int = 0x4D2A,
        urgentPointer: Int = 0,
    ): ByteArray {
        var flagBits = 0
        if ("FIN" in flags) flagBits = flagBits or 0x01
        if ("SYN" in flags) flagBits = flagBits or 0x02
        if ("RST" in flags) flagBits = flagBits or 0x04
        if ("PSH" in flags) flagBits = flagBits or 0x08
        if ("ACK" in flags) flagBits = flagBits or 0x10
        if ("URG" in flags) flagBits = flagBits or 0x20
        if ("ECE" in flags) flagBits = flagBits or 0x40
        if ("CWR" in flags) flagBits = flagBits or 0x80

        val buf = ByteBuffer.allocate(20 + payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putInt((seq and 0xFFFFFFFFL).toInt())
        buf.putInt((ack and 0xFFFFFFFFL).toInt())
        buf.put(0x50.toByte()) // data offset = 5 words (20 bytes)
        buf.put(flagBits.toByte())
        buf.putShort(windowSize.toShort())
        buf.putShort(checksum.toShort())
        buf.putShort(urgentPointer.toShort())
        buf.put(payload)
        return buf.array()
    }

    fun buildUdpDatagram(
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        checksum: Int = 0x2B1C,
    ): ByteArray {
        val totalLen = 8 + payload.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(totalLen.toShort())
        buf.putShort(checksum.toShort())
        buf.put(payload)
        return buf.array()
    }

    fun buildIcmpEcho(
        isV6: Boolean = false,
        isReply: Boolean = false,
        identifier: Int = 0x0401,
        sequence: Int = 1,
        payload: ByteArray = "NetPulseEcho".encodeToByteArray(),
    ): ByteArray {
        val type = when {
            isV6 && isReply -> 129
            isV6 -> 128
            isReply -> 0
            else -> 8
        }
        val out = ByteArray(8 + payload.size)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)
        buf.put(type.toByte())
        buf.put(0) // code
        buf.putShort(0) // checksum placeholder
        buf.putShort(identifier.toShort())
        buf.putShort(sequence.toShort())
        buf.put(payload)

        val csum = internetChecksum(out, 0, out.size)
        out[2] = ((csum ushr 8) and 0xFF).toByte()
        out[3] = (csum and 0xFF).toByte()
        return out
    }

    fun buildDnsQuery(
        transactionId: Int,
        domain: String,
        qtype: Int = 1,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        writeU16(out, transactionId)
        writeU16(out, 0x0100) // Standard query, recursion desired
        writeU16(out, 1) // QDCOUNT
        writeU16(out, 0) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 0) // ARCOUNT
        writeDnsName(out, domain)
        writeU16(out, qtype)
        writeU16(out, 1) // IN class
        return out.toByteArray()
    }

    fun buildDnsResponse(
        transactionId: Int,
        domain: String,
        answers: List<String>,
        qtype: Int = 1,
        ttl: Int = 300,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        writeU16(out, transactionId)
        writeU16(out, 0x8180) // Standard response, recursion desired & available, NOERROR
        writeU16(out, 1) // QDCOUNT
        writeU16(out, answers.size) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 0) // ARCOUNT

        // Question at offset 12 (0x0C)
        writeDnsName(out, domain)
        writeU16(out, qtype)
        writeU16(out, 1) // IN

        // Answers using DNS compression pointer 0xC00C pointing back to QNAME at offset 12
        for (answer in answers) {
            writeU16(out, 0xC00C)
            writeU16(out, qtype)
            writeU16(out, 1) // IN
            writeU32(out, ttl.toLong())
            when (qtype) {
                1 -> {
                    val ipBytes = parseIpv4(answer)
                    writeU16(out, ipBytes.size)
                    out.write(ipBytes)
                }

                28 -> {
                    val ipBytes = parseIpv6(answer)
                    writeU16(out, ipBytes.size)
                    out.write(ipBytes)
                }

                else -> {
                    val nameBuf = ByteArrayOutputStream()
                    writeDnsName(nameBuf, answer)
                    val rdata = nameBuf.toByteArray()
                    writeU16(out, rdata.size)
                    out.write(rdata)
                }
            }
        }
        return out.toByteArray()
    }

    fun buildHttpRequest(
        method: String,
        target: String,
        host: String,
        headers: Map<String, String> = emptyMap(),
        body: String = "",
    ): ByteArray {
        val sb = StringBuilder()
        sb.append(method).append(' ').append(target).append(" HTTP/1.1\r\n")
        sb.append("Host: ").append(host).append("\r\n")
        for ((k, v) in headers) {
            if (!k.equals("Host", ignoreCase = true)) {
                sb.append(k).append(": ").append(v).append("\r\n")
            }
        }
        if (body.isNotEmpty() && headers.keys.none { it.equals("Content-Length", ignoreCase = true) }) {
            sb.append("Content-Length: ").append(body.encodeToByteArray().size).append("\r\n")
        }
        sb.append("\r\n")
        sb.append(body)
        return sb.toString().encodeToByteArray()
    }

    fun buildHttpResponse(
        statusCode: Int,
        reason: String,
        headers: Map<String, String> = emptyMap(),
        body: String = "",
    ): ByteArray {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(statusCode).append(' ').append(reason).append("\r\n")
        for ((k, v) in headers) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        if (body.isNotEmpty() && headers.keys.none { it.equals("Content-Length", ignoreCase = true) }) {
            sb.append("Content-Length: ").append(body.encodeToByteArray().size).append("\r\n")
        }
        sb.append("\r\n")
        sb.append(body)
        return sb.toString().encodeToByteArray()
    }

    fun buildTlsClientHello(
        sniHost: String?,
        alpnProtocols: List<String> = listOf("h2", "http/1.1"),
        cipherSuites: List<Int> = listOf(0x1301, 0x1302, 0x1303, 0xC02F, 0xC030),
        includeTls13SupportedVersion: Boolean = true,
    ): ByteArray {
        val extensions = ByteArrayOutputStream()

        // SNI extension (0x0000)
        if (!sniHost.isNullOrEmpty()) {
            val hostBytes = sniHost.encodeToByteArray()
            val listLen = 1 + 2 + hostBytes.size
            writeU16(extensions, 0x0000)
            writeU16(extensions, 2 + listLen)
            writeU16(extensions, listLen)
            extensions.write(0x00) // host_name
            writeU16(extensions, hostBytes.size)
            extensions.write(hostBytes)
        }

        // ALPN extension (0x0010)
        if (alpnProtocols.isNotEmpty()) {
            val protoList = ByteArrayOutputStream()
            for (proto in alpnProtocols) {
                val pBytes = proto.encodeToByteArray()
                protoList.write(pBytes.size)
                protoList.write(pBytes)
            }
            val listBytes = protoList.toByteArray()
            writeU16(extensions, 0x0010)
            writeU16(extensions, 2 + listBytes.size)
            writeU16(extensions, listBytes.size)
            extensions.write(listBytes)
        }

        // supported_versions extension (0x002B)
        if (includeTls13SupportedVersion) {
            writeU16(extensions, 0x002B)
            writeU16(extensions, 5)
            extensions.write(4) // 2 versions * 2 bytes
            writeU16(extensions, 0x0304) // TLS 1.3
            writeU16(extensions, 0x0303) // TLS 1.2
        }

        val extBytes = extensions.toByteArray()

        // ClientHello body
        val body = ByteArrayOutputStream()
        writeU16(body, 0x0303) // legacy_version TLS 1.2
        body.write(ByteArray(32) { i -> (0xA0 + i).toByte() }) // 32-byte random
        body.write(0) // session_id_len = 0
        writeU16(body, cipherSuites.size * 2)
        for (suite in cipherSuites) {
            writeU16(body, suite)
        }
        body.write(1) // compression methods len
        body.write(0) // null compression
        if (extBytes.isNotEmpty()) {
            writeU16(body, extBytes.size)
            body.write(extBytes)
        }
        val bodyBytes = body.toByteArray()

        // Handshake message header (4 bytes)
        val handshake = ByteArrayOutputStream()
        handshake.write(0x01) // ClientHello
        handshake.write((bodyBytes.size ushr 16) and 0xFF)
        handshake.write((bodyBytes.size ushr 8) and 0xFF)
        handshake.write(bodyBytes.size and 0xFF)
        handshake.write(bodyBytes)
        val handshakeBytes = handshake.toByteArray()

        // TLS record header (5 bytes)
        val record = ByteArrayOutputStream(5 + handshakeBytes.size)
        record.write(0x16) // Handshake
        writeU16(record, 0x0301) // TLS 1.0 record layer compatibility version
        writeU16(record, handshakeBytes.size)
        record.write(handshakeBytes)
        return record.toByteArray()
    }

    private fun writeDnsName(out: ByteArrayOutputStream, domain: String) {
        val trimmed = domain.trim('.')
        if (trimmed.isNotEmpty()) {
            for (label in trimmed.split('.')) {
                val bytes = label.encodeToByteArray()
                out.write(bytes.size)
                out.write(bytes)
            }
        }
        out.write(0)
    }

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeU32(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFFL).toInt())
        out.write(((value ushr 16) and 0xFFL).toInt())
        out.write(((value ushr 8) and 0xFFL).toInt())
        out.write((value and 0xFFL).toInt())
    }
}
