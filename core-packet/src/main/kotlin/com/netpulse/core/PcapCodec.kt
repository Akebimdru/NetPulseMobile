package com.netpulse.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

object PcapCodec {
    private const val MAGIC_USEC = 0xA1B2C3D4.toInt()
    private const val MAGIC_NSEC = 0xA1B23C4D.toInt()
    private const val MAGIC_USEC_SWAPPED = 0xD4C3B2A1.toInt()
    private const val MAGIC_NSEC_SWAPPED = 0x4D3CB2A1.toInt()

    private const val PCAP_VERSION_MAJOR = 2
    private const val PCAP_VERSION_MINOR = 4
    private const val DEFAULT_SNAPLEN = 65535
    private const val MAX_PACKET_BYTES = 1024 * 1024 // 1 MiB safety cap

    fun writePcap(packets: List<CapturedPacket>, output: OutputStream) {
        val outputLinkType = resolveOutputLinkType(packets)

        // Write 24-byte global header in little-endian (standard libpcap)
        val globalHeader = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(MAGIC_USEC)
            putShort(PCAP_VERSION_MAJOR.toShort())
            putShort(PCAP_VERSION_MINOR.toShort())
            putInt(0) // thiszone
            putInt(0) // sigfigs
            putInt(DEFAULT_SNAPLEN)
            putInt(outputLinkType)
        }
        output.write(globalHeader.array())

        val recordHeader = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        for (packet in packets) {
            val frameBytes = normalizePacketBytes(packet, outputLinkType)
            val tsSec = (packet.timestampMillis / 1000L).toInt()
            val tsUsec = ((packet.timestampMillis % 1000L) * 1000L).toInt()
            val inclLen = minOf(frameBytes.size, DEFAULT_SNAPLEN)
            val origLen = maxOf(inclLen, frameBytes.size)

            recordHeader.clear()
            recordHeader.putInt(tsSec)
            recordHeader.putInt(tsUsec)
            recordHeader.putInt(inclLen)
            recordHeader.putInt(origLen)

            output.write(recordHeader.array())
            output.write(frameBytes, 0, inclLen)
        }
        output.flush()
    }

    fun readPcap(
        input: InputStream,
        startingId: Long = 1L,
        localIps: Set<String> = emptySet(),
    ): List<CapturedPacket> {
        val buffered = if (input is BufferedInputStream) input else BufferedInputStream(input)
        val globalBytes = readExact(buffered, 24) ?: return emptyList()

        // Inspect magic as big-endian to determine byte order and timestamp resolution
        val magicBe = ByteBuffer.wrap(globalBytes, 0, 4).order(ByteOrder.BIG_ENDIAN).int
        val (byteOrder, isNanosecond) = when (magicBe) {
            MAGIC_USEC -> ByteOrder.BIG_ENDIAN to false
            MAGIC_USEC_SWAPPED -> ByteOrder.LITTLE_ENDIAN to false
            MAGIC_NSEC -> ByteOrder.BIG_ENDIAN to true
            MAGIC_NSEC_SWAPPED -> ByteOrder.LITTLE_ENDIAN to true
            else -> return emptyList()
        }

        val globalBuf = ByteBuffer.wrap(globalBytes).order(byteOrder)
        globalBuf.position(20)
        val linkType = globalBuf.int

        val packets = mutableListOf<CapturedPacket>()
        var nextId = startingId

        while (true) {
            val recBytes = readExact(buffered, 16) ?: break
            val recBuf = ByteBuffer.wrap(recBytes).order(byteOrder)
            val tsSec = recBuf.int.toLong() and 0xFFFFFFFFL
            val tsSubsec = recBuf.int.toLong() and 0xFFFFFFFFL
            val inclLen = recBuf.int
            // origLen is at offset 12..15

            if (inclLen < 0 || inclLen > MAX_PACKET_BYTES) break
            val payload = if (inclLen == 0) ByteArray(0) else (readExact(buffered, inclLen) ?: break)

            val subsecMillis = if (isNanosecond) tsSubsec / 1_000_000L else tsSubsec / 1_000L
            val timestampMillis = tsSec * 1000L + subsecMillis

            packets += PacketParser.parse(
                id = nextId++,
                rawBytes = payload,
                linkType = linkType,
                timestampMillis = timestampMillis,
                captureSource = CaptureSource.PCAP_IMPORT,
                transport = NetworkTransport.OTHER,
                interfaceName = "pcap",
                localIps = localIps,
            )
        }

        return packets
    }

    private fun resolveOutputLinkType(packets: List<CapturedPacket>): Int {
        if (packets.isEmpty()) return PacketParser.LINKTYPE_ETHERNET
        val distinct = packets.map { it.linkType }.toSet()
        return when {
            distinct == setOf(PacketParser.LINKTYPE_RAW_IP) -> PacketParser.LINKTYPE_RAW_IP
            distinct == setOf(PacketParser.LINKTYPE_LINUX_SLL) -> PacketParser.LINKTYPE_LINUX_SLL
            PacketParser.LINKTYPE_ETHERNET in distinct -> PacketParser.LINKTYPE_ETHERNET
            else -> PacketParser.LINKTYPE_ETHERNET
        }
    }

    private fun normalizePacketBytes(packet: CapturedPacket, targetLinkType: Int): ByteArray {
        if (packet.linkType == targetLinkType) return packet.rawBytes

        if (targetLinkType == PacketParser.LINKTYPE_ETHERNET) {
            return when (packet.linkType) {
                PacketParser.LINKTYPE_RAW_IP -> wrapRawIpInEthernet(packet.rawBytes)
                PacketParser.LINKTYPE_LINUX_SLL -> convertLinuxSllToEthernet(packet.rawBytes)
                else -> wrapRawIpInEthernet(packet.rawBytes)
            }
        }
        return packet.rawBytes
    }

    private fun wrapRawIpInEthernet(rawIpBytes: ByteArray): ByteArray {
        val etherType = if (rawIpBytes.isNotEmpty() && ((rawIpBytes[0].toInt() ushr 4) and 0x0F) == 6) {
            0x86DD
        } else {
            0x0800
        }
        val out = ByteArrayOutputStream(14 + rawIpBytes.size)
        // 6-byte zero dst MAC + 6-byte zero src MAC
        out.write(ByteArray(12))
        out.write((etherType ushr 8) and 0xFF)
        out.write(etherType and 0xFF)
        out.write(rawIpBytes)
        return out.toByteArray()
    }

    private fun convertLinuxSllToEthernet(sllBytes: ByteArray): ByteArray {
        if (sllBytes.size < 16) return wrapRawIpInEthernet(sllBytes)
        val addrLen = ((sllBytes[4].toInt() and 0xFF) shl 8) or (sllBytes[5].toInt() and 0xFF)
        val out = ByteArrayOutputStream(14 + (sllBytes.size - 16))
        // Destination MAC: zero
        out.write(ByteArray(6))
        // Source MAC: copy if 6-byte Ethernet address, else zero
        if (addrLen == 6) {
            out.write(sllBytes, 6, 6)
        } else {
            out.write(ByteArray(6))
        }
        // EtherType from SLL bytes 14..15
        out.write(sllBytes, 14, 2)
        // Payload
        out.write(sllBytes, 16, sllBytes.size - 16)
        return out.toByteArray()
    }

    private fun readExact(input: InputStream, count: Int): ByteArray? {
        val buf = ByteArray(count)
        var readTotal = 0
        while (readTotal < count) {
            val n = input.read(buf, readTotal, count - readTotal)
            if (n < 0) return null
            readTotal += n
        }
        return buf
    }
}
