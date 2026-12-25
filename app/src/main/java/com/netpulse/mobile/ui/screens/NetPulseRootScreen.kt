package com.netpulse.mobile.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.netpulse.mobile.ui.components.PermissionBanner
import com.netpulse.mobile.ui.state.*

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetPulseRootScreen(state: MainUiState, actions: CaptureActions) {
    var menuExpanded by remember { mutableStateOf(false) }
    val snackbars = remember { SnackbarHostState() }
    LaunchedEffect(state.pcapStatusMessage) { state.pcapStatusMessage?.let { snackbars.showSnackbar(it) } }
    Scaffold(
        topBar = {
            Column {
                TopAppBar(title = { Text("NetPulse", style = MaterialTheme.typography.titleLarge) }, actions = {
                    TextButton(onClick = { actions.onSelectTab(AppTab.PERMISSIONS) }) {
                        Text(if (state.missingRequiredPermissionCount > 0) "권한 ${state.missingRequiredPermissionCount}" else "권한 ✓")
                    }
                    Box {
                        IconButton(onClick = { menuExpanded = true }) { Icon(Icons.Outlined.MoreVert, "PCAP 메뉴") }
                        DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                            DropdownMenuItem(text = { Text("PCAP 가져오기") }, onClick = { menuExpanded = false; actions.onImportPcapClick() })
                            DropdownMenuItem(text = { Text("PCAP 내보내기") }, onClick = { menuExpanded = false; actions.onExportPcapClick() })
                        }
                    }
                })
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                    CaptureMode.entries.forEachIndexed { index, mode ->
                        SegmentedButton(selected = state.captureMode == mode, onClick = { actions.onSelectCaptureMode(mode) }, shape = SegmentedButtonDefaults.itemShape(index, CaptureMode.entries.size), label = { Text(if (mode == CaptureMode.LIVE_VPN) "실기기 VPN" else "L2~L7 시뮬레이션", style = MaterialTheme.typography.labelSmall) })
                    }
                }
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(if (state.isCapturing) "● 캡처 중" else "○ 캡처 대기", Modifier.weight(1f), color = if (state.isCapturing) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.labelLarge)
                    Button(onClick = actions::onToggleCapture, colors = if (state.isCapturing) ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer) else ButtonDefaults.buttonColors()) {
                        Icon(if (state.isCapturing) Icons.Outlined.Stop else Icons.Outlined.PlayArrow, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp)); Text(if (state.isCapturing) "캡처 중지" else "캡처 시작")
                    }
                }
            }
        },
        bottomBar = {
            NavigationBar {
                AppTab.entries.forEach { tab ->
                    NavigationBarItem(selected = state.selectedTab == tab, onClick = { actions.onSelectTab(tab) }, label = { Text(tab.label) }, icon = {
                        Icon(when (tab) { AppTab.DASHBOARD -> Icons.Outlined.Wifi; AppTab.PACKETS -> Icons.Outlined.SwapVert; AppTab.PERMISSIONS -> Icons.Outlined.Security }, null)
                    })
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbars) }
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            if (state.missingRequiredPermissionCount > 0 && state.captureMode == CaptureMode.LIVE_VPN) Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                PermissionBanner("실기기 캡처에 필요한 권한 ${state.missingRequiredPermissionCount}개", { actions.onSelectTab(AppTab.PERMISSIONS) }, "권한 센터")
            }
            state.bannerMessage?.let { message -> Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) { PermissionBanner(message, actions::onDismissBanner, "확인", actions::onDismissBanner) } }
            Box(Modifier.weight(1f)) {
                when (state.selectedTab) {
                    AppTab.DASHBOARD -> NetworkDashboardScreen(state, actions)
                    AppTab.PACKETS -> PacketFlowScreen(state, actions)
                    AppTab.PERMISSIONS -> PermissionCenterScreen(state, actions)
                }
            }
        }
    }
    state.selectedPacket?.let { packet ->
        ModalBottomSheet(onDismissRequest = { actions.onSelectPacket(null) }, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
            PacketDetailSheet(packet, state.detailSelectedLayers, actions::onToggleDetailLayer, Modifier.fillMaxHeight(.94f))
        }
    }
}
