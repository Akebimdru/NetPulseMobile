package com.netpulse.mobile.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.netpulse.core.*
import com.netpulse.mobile.ui.theme.*
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun PacketCard(packet: CapturedPacket, selectedLayers: Set<OsiLayer>, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val directionColor = if (packet.direction == PacketDirection.INBOUND) InboundColor else OutboundColor
    Card(onClick = onClick, modifier = modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                BadgeText(packet.direction.symbol, directionColor)
                BadgeText(transportLabel(packet.transport), transportColor(packet.transport))
                BadgeText(packet.primaryProtocol, MaterialTheme.colorScheme.primary)
                Spacer(Modifier.weight(1f))
                Text("${packet.totalLength} B", style = MonoTextStyle)
            }
            Text("${SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault()).format(Date(packet.timestampMillis))} · ${packet.interfaceName}", style = MonoTextStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (OsiLayer.L2 in selectedLayers) {
                packet.ethernet?.let { LayerSummary(OsiLayer.L2, "MAC ${it.sourceMac}\n  → ${it.destinationMac}") }
                packet.arp?.let { LayerSummary(OsiLayer.L2, "ARP ${it.senderIp} (${it.senderMac})\n  → ${it.targetIp} (${it.targetMac})") }
                if (packet.ethernet == null && packet.arp == null) {
                    if (packet.captureSource == CaptureSource.LIVE_VPN) BadgeText("L2: VPN(L3+) 미포함", MaterialTheme.colorScheme.onSurfaceVariant)
                    else Text("L2 헤더 없음", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            if (OsiLayer.L3 in selectedLayers) packet.ip?.let { LayerSummary(OsiLayer.L3, "${it.sourceIp}\n  → ${it.destinationIp}") }
            if (OsiLayer.L4 in selectedLayers) packet.transportHeader?.let { header ->
                LayerSummary(OsiLayer.L4, when (header) {
                    is IcmpHeader -> "${header.protocolName} · ${header.typeDescription} · code ${header.code}"
                    is TcpHeader -> "TCP ${header.sourcePort} → ${header.destinationPort} · ${header.flags.joinToString(" ")}"
                    is UdpHeader -> "UDP ${header.sourcePort} → ${header.destinationPort}"
                })
            }
            if (OsiLayer.L7 in selectedLayers) packet.appHeader?.let { LayerSummary(OsiLayer.L7, it.summary) }
        }
    }
}

@Composable
private fun LayerSummary(layer: OsiLayer, summary: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Box(Modifier.width(3.dp).height(28.dp).background(layerColor(layer), RoundedCornerShape(2.dp)))
        Text(layer.name, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(summary, style = MonoTextStyle, maxLines = 3, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
internal fun BadgeText(label: String, color: Color) {
    // A tinted background and semantic foreground retain contrast in both themes.
    Surface(color = color.copy(alpha = .15f), contentColor = MaterialTheme.colorScheme.onSurface, shape = RoundedCornerShape(6.dp)) {
        Text(label, Modifier.padding(horizontal = 7.dp, vertical = 3.dp), style = MaterialTheme.typography.labelSmall)
    }
}
