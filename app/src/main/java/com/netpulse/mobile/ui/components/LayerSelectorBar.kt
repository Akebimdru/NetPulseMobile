package com.netpulse.mobile.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.unit.dp
import com.netpulse.core.OsiLayer
import com.netpulse.mobile.ui.theme.layerColor

@Composable
fun LayerSelectorBar(selectedLayers: Set<OsiLayer>, onToggle: (OsiLayer) -> Unit, onSelectAll: () -> Unit, modifier: Modifier = Modifier) {
    Column(modifier) {
        Text("표시할 헤더 계층 선택", style = MaterialTheme.typography.labelLarge)
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = selectedLayers.size == OsiLayer.entries.size, onClick = onSelectAll, label = { Text("전체") })
            OsiLayer.entries.forEach { layer ->
                val active = layer in selectedLayers
                FilterChip(selected = active, onClick = { onToggle(layer) },
                    modifier = if (active) Modifier.shadow(6.dp, CircleShape, ambientColor = layerColor(layer), spotColor = layerColor(layer)) else Modifier,
                    leadingIcon = { Box(Modifier.size(7.dp).background(layerColor(layer), CircleShape)) },
                    label = { Text(when (layer) { OsiLayer.L2 -> "L2 MAC/ETH"; OsiLayer.L3 -> "L3 IP"; OsiLayer.L4 -> "L4 TCP/UDP"; OsiLayer.L7 -> "L7 APP" }) })
            }
        }
    }
}
