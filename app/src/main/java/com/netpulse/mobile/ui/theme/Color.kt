package com.netpulse.mobile.ui.theme

import androidx.compose.ui.graphics.Color
import com.netpulse.core.NetworkTransport
import com.netpulse.core.OsiLayer

val LayerL2Color = Color(0xFFFFBE75)
val LayerL3Color = Color(0xFF65D6FF)
val LayerL4Color = Color(0xFFB7A0FF)
val LayerL7Color = Color(0xFF72E1B3)
val WifiColor = Color(0xFF65D6FF)
val CellularColor = Color(0xFFB7A0FF)
val VpnColor = Color(0xFF72E1B3)
val InboundColor = Color(0xFF72E1B3)
val OutboundColor = Color(0xFFFFBE75)
val Ink = Color(0xFF09111F)
val Panel = Color(0xFF121E30)
val Mist = Color(0xFFDFE8F5)

fun layerColor(layer: OsiLayer): Color = when (layer) {
    OsiLayer.L2 -> LayerL2Color
    OsiLayer.L3 -> LayerL3Color
    OsiLayer.L4 -> LayerL4Color
    OsiLayer.L7 -> LayerL7Color
}

fun transportColor(transport: NetworkTransport): Color = when (transport) {
    NetworkTransport.WIFI -> WifiColor
    NetworkTransport.CELLULAR -> CellularColor
    NetworkTransport.VPN -> VpnColor
    else -> Color(0xFFACBDD2)
}

fun transportLabel(transport: NetworkTransport): String = when (transport) {
    NetworkTransport.WIFI -> "Wi-Fi"
    NetworkTransport.CELLULAR -> "Cellular"
    NetworkTransport.VPN -> "VPN"
    NetworkTransport.ETHERNET -> "Ethernet"
    NetworkTransport.OTHER -> "기타"
}
