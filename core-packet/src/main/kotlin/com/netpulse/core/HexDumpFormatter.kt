package com.netpulse.core

data class HexByteCell(
    val offset: Int,
    val hex: String,
    val asciiChar: Char,
    val layer: OsiLayer?,
)

data class HexDumpRow(
    val offsetHex: String,
    val cells: List<HexByteCell>,
)

object HexDumpFormatter {
    private val HEX_UPPER = charArrayOf(
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
    )

    fun format(packet: CapturedPacket, bytesPerRow: Int = 16): List<HexDumpRow> {
        require(bytesPerRow > 0) { "bytesPerRow must be positive" }
        val raw = packet.rawBytes
        if (raw.isEmpty()) return emptyList()

        val layerByOffset = arrayOfNulls<OsiLayer>(raw.size)
        for (range in packet.layerRanges) {
            val start = maxOf(0, range.startOffset)
            val end = minOf(raw.size, range.endOffsetExclusive)
            for (i in start until end) {
                layerByOffset[i] = range.layer
            }
        }

        val rows = ArrayList<HexDumpRow>((raw.size + bytesPerRow - 1) / bytesPerRow)
        var rowOffset = 0
        while (rowOffset < raw.size) {
            val rowEnd = minOf(raw.size, rowOffset + bytesPerRow)
            val cells = ArrayList<HexByteCell>(rowEnd - rowOffset)
            for (offset in rowOffset until rowEnd) {
                val b = raw[offset].toInt() and 0xFF
                val hex = charArrayOf(HEX_UPPER[b ushr 4], HEX_UPPER[b and 0x0F]).concatToString()
                val ascii = if (b in 0x20..0x7E) b.toChar() else '.'
                cells += HexByteCell(
                    offset = offset,
                    hex = hex,
                    asciiChar = ascii,
                    layer = layerByOffset[offset],
                )
            }
            val offsetHex = rowOffset.toString(16).uppercase().padStart(4, '0')
            rows += HexDumpRow(offsetHex = offsetHex, cells = cells)
            rowOffset = rowEnd
        }

        return rows
    }
}
