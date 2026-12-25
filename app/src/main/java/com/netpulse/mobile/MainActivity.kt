package com.netpulse.mobile

import android.app.Activity
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.netpulse.mobile.ui.MainUiEvent
import com.netpulse.mobile.ui.MainViewModel
import com.netpulse.mobile.ui.screens.NetPulseRootScreen
import com.netpulse.mobile.ui.theme.NetPulseTheme
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    private val runtimePermissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        viewModel.onPermissionsResult(results, this)
    }

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        viewModel.onVpnConsentResult(result.resultCode == Activity.RESULT_OK)
    }

    private val pcapImportLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri ?: return@registerForActivityResult
        val stream = contentResolver.openInputStream(uri) ?: return@registerForActivityResult
        viewModel.importPcap(stream, resolveDisplayName(uri))
    }

    private val pcapExportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/vnd.tcpdump.pcap")
    ) { uri ->
        uri ?: return@registerForActivityResult
        val stream = contentResolver.openOutputStream(uri) ?: return@registerForActivityResult
        viewModel.exportPcap(stream, resolveDisplayName(uri))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.events.collect { event ->
                    handleUiEvent(event)
                }
            }
        }

        setContent {
            NetPulseTheme(darkTheme = true) {
                val state by viewModel.uiState.collectAsStateWithLifecycle()
                NetPulseRootScreen(
                    state = state,
                    actions = viewModel
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.onResumeRefresh(this)
    }

    private fun handleUiEvent(event: MainUiEvent) {
        when (event) {
            is MainUiEvent.RequestRuntimePermissions -> {
                if (event.permissions.isNotEmpty()) {
                    viewModel.permissionManager.markRequested(event.permissions.toList())
                    runtimePermissionsLauncher.launch(event.permissions)
                }
            }

            MainUiEvent.RequestVpnConsent -> {
                val prepareIntent = VpnService.prepare(this)
                if (prepareIntent != null) {
                    vpnConsentLauncher.launch(prepareIntent)
                } else {
                    viewModel.onVpnConsentResult(true)
                }
            }

            MainUiEvent.RequestIgnoreBatteryOptimization -> {
                runCatching {
                    startActivity(viewModel.permissionManager.createBatteryOptimizationIntent())
                }.onFailure {
                    startActivity(viewModel.permissionManager.createAppSettingsIntent())
                }
            }

            MainUiEvent.OpenAppSettings -> {
                startActivity(viewModel.permissionManager.createAppSettingsIntent())
            }

            MainUiEvent.LaunchPcapImportPicker -> {
                pcapImportLauncher.launch(arrayOf("*/*"))
            }

            is MainUiEvent.LaunchPcapExportPicker -> {
                pcapExportLauncher.launch(event.suggestedFileName)
            }
        }
    }

    private fun resolveDisplayName(uri: Uri): String? {
        return runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) cursor.getString(idx) else null
                    } else {
                        null
                    }
                }
        }.getOrNull() ?: uri.lastPathSegment
    }
}
