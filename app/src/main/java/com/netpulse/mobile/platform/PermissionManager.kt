package com.netpulse.mobile.platform

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import com.netpulse.mobile.ui.state.PermissionItem
import com.netpulse.mobile.ui.state.PermissionKey
import com.netpulse.mobile.ui.state.PermissionStatus

class PermissionManager(private val context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun buildPermissionItems(activity: Activity? = null): List<PermissionItem> {
        val requestedSet = getRequestedPermissions()
        return listOf(
            buildVpnConsentItem(),
            buildPostNotificationsItem(activity, requestedSet),
            buildLocationWifiItem(activity, requestedSet),
            buildNearbyWifiItem(activity, requestedSet),
            buildReadPhoneStateItem(activity, requestedSet),
            buildBatteryOptimizationItem()
        )
    }

    fun markRequested(permissions: Collection<String>) {
        if (permissions.isEmpty()) return
        val updated = getRequestedPermissions().toMutableSet().apply { addAll(permissions) }
        prefs.edit().putStringSet(KEY_REQUESTED_PERMISSIONS, updated).apply()
    }

    fun runtimePermissionsFor(item: PermissionItem): Array<String> {
        return when (item.key) {
            PermissionKey.POST_NOTIFICATIONS -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    emptyArray()
                }
            }
            PermissionKey.LOCATION_WIFI -> arrayOf(
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION
            )
            PermissionKey.NEARBY_WIFI_DEVICES -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    arrayOf(Manifest.permission.NEARBY_WIFI_DEVICES)
                } else {
                    emptyArray()
                }
            }
            PermissionKey.READ_PHONE_STATE -> arrayOf(Manifest.permission.READ_PHONE_STATE)
            PermissionKey.VPN_CONSENT,
            PermissionKey.IGNORE_BATTERY_OPT -> emptyArray()
        }
    }

    fun allMissingRuntimePermissions(): Array<String> {
        val missing = linkedSetOf<String>()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            !hasPermission(Manifest.permission.POST_NOTIFICATIONS)
        ) {
            missing.add(Manifest.permission.POST_NOTIFICATIONS)
        }

        if (!isLocationPermissionGranted()) {
            missing.add(Manifest.permission.ACCESS_FINE_LOCATION)
            missing.add(Manifest.permission.ACCESS_COARSE_LOCATION)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            !hasPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
        ) {
            missing.add(Manifest.permission.NEARBY_WIFI_DEVICES)
        }

        if (!hasPermission(Manifest.permission.READ_PHONE_STATE)) {
            missing.add(Manifest.permission.READ_PHONE_STATE)
        }

        return missing.toTypedArray()
    }

    fun isVpnConsentGranted(): Boolean {
        return try {
            VpnService.prepare(context) == null
        } catch (_: Throwable) {
            false
        }
    }

    fun isPostNotificationsGranted(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            hasPermission(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            true
        }
    }

    fun isLocationPermissionGranted(): Boolean {
        return hasPermission(Manifest.permission.ACCESS_FINE_LOCATION) ||
            hasPermission(Manifest.permission.ACCESS_COARSE_LOCATION)
    }

    fun isNearbyWifiGranted(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            hasPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
        } else {
            true
        }
    }

    fun isReadPhoneStateGranted(): Boolean {
        return hasPermission(Manifest.permission.READ_PHONE_STATE)
    }

    fun isIgnoringBatteryOptimizations(): Boolean {
        val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            ?: return false
        return powerManager.isIgnoringBatteryOptimizations(context.packageName)
    }

    fun createAppSettingsIntent(): Intent {
        return Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", context.packageName, null)
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    @SuppressLint("BatteryLife")
    fun createBatteryOptimizationIntent(): Intent {
        return Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}")
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    private fun buildVpnConsentItem(): PermissionItem {
        val status = if (isVpnConsentGranted()) {
            PermissionStatus.GRANTED
        } else {
            PermissionStatus.DENIED
        }
        return PermissionItem(
            key = PermissionKey.VPN_CONSENT,
            title = "로컬 VPN 캡처 승인",
            androidPermissions = listOf("android.net.VpnService"),
            description = "루팅 없이 Android VpnService 가상 인터페이스(TUN)를 생성해 기기 패킷 헤더를 실시간 분석합니다.",
            requiredFor = "실기기 VPN 캡처 (L3~L7)",
            isRequired = true,
            status = status
        )
    }

    private fun buildPostNotificationsItem(
        activity: Activity?,
        requestedSet: Set<String>
    ): PermissionItem {
        val perms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            listOf(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            emptyList()
        }
        val status = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            PermissionStatus.NOT_REQUIRED
        } else {
            evaluateRuntimeStatus(
                permissions = perms,
                isGranted = hasPermission(Manifest.permission.POST_NOTIFICATIONS),
                activity = activity,
                requestedSet = requestedSet
            )
        }
        return PermissionItem(
            key = PermissionKey.POST_NOTIFICATIONS,
            title = "알림 권한 (Android 13+)",
            androidPermissions = perms,
            description = "포그라운드 VPN 패킷 모니터링 상태 표시 및 알림에서 빠른 캡처 중지 버튼을 제공합니다.",
            requiredFor = "실기기 VPN 포그라운드 서비스 알림",
            isRequired = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
            status = status
        )
    }

    private fun buildLocationWifiItem(
        activity: Activity?,
        requestedSet: Set<String>
    ): PermissionItem {
        val perms = listOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION
        )
        val status = evaluateRuntimeStatus(
            permissions = perms,
            isGranted = isLocationPermissionGranted(),
            activity = activity,
            requestedSet = requestedSet
        )
        return PermissionItem(
            key = PermissionKey.LOCATION_WIFI,
            title = "위치 권한 (Wi-Fi SSID / AP MAC)",
            androidPermissions = perms,
            description = "현재 연결된 Wi-Fi의 SSID 이름과 공유기 BSSID(AP MAC 주소)를 대시보드에 표시합니다.",
            requiredFor = "Wi-Fi SSID · BSSID · AP MAC 상세 표시",
            isRequired = false,
            status = status
        )
    }

    private fun buildNearbyWifiItem(
        activity: Activity?,
        requestedSet: Set<String>
    ): PermissionItem {
        val perms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            listOf(Manifest.permission.NEARBY_WIFI_DEVICES)
        } else {
            emptyList()
        }
        val status = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            PermissionStatus.NOT_REQUIRED
        } else {
            evaluateRuntimeStatus(
                permissions = perms,
                isGranted = hasPermission(Manifest.permission.NEARBY_WIFI_DEVICES),
                activity = activity,
                requestedSet = requestedSet
            )
        }
        return PermissionItem(
            key = PermissionKey.NEARBY_WIFI_DEVICES,
            title = "근처 Wi-Fi 기기 (Android 13+)",
            androidPermissions = perms,
            description = "Android 13 이상 기기에서 Wi-Fi 링크 및 주변 액세스 포인트 메타데이터 조회를 보조합니다.",
            requiredFor = "Android 13+ Wi-Fi 링크 세부 정보",
            isRequired = false,
            status = status
        )
    }

    private fun buildReadPhoneStateItem(
        activity: Activity?,
        requestedSet: Set<String>
    ): PermissionItem {
        val perms = listOf(Manifest.permission.READ_PHONE_STATE)
        val status = evaluateRuntimeStatus(
            permissions = perms,
            isGranted = hasPermission(Manifest.permission.READ_PHONE_STATE),
            activity = activity,
            requestedSet = requestedSet
        )
        return PermissionItem(
            key = PermissionKey.READ_PHONE_STATE,
            title = "전화 상태 (5G / LTE 세대 감지)",
            androidPermissions = perms,
            description = "셀룰러 네트워크가 5G NR, LTE, WCDMA 중 어떤 무선 접속 방식인지 실시간으로 판별합니다.",
            requiredFor = "셀룰러 5G NR / LTE 타입 표시",
            isRequired = false,
            status = status
        )
    }

    private fun buildBatteryOptimizationItem(): PermissionItem {
        val status = if (isIgnoringBatteryOptimizations()) {
            PermissionStatus.GRANTED
        } else {
            PermissionStatus.DENIED
        }
        return PermissionItem(
            key = PermissionKey.IGNORE_BATTERY_OPT,
            title = "배터리 최적화 제외",
            androidPermissions = listOf(Manifest.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS),
            description = "화면이 꺼진 상태에서도 Doze 절전 모드로 인해 패킷 모니터링 서비스가 중단되지 않도록 유지합니다.",
            requiredFor = "장시간 백그라운드 캡처 안정성",
            isRequired = false,
            status = status
        )
    }

    private fun evaluateRuntimeStatus(
        permissions: List<String>,
        isGranted: Boolean,
        activity: Activity?,
        requestedSet: Set<String>
    ): PermissionStatus {
        if (isGranted) return PermissionStatus.GRANTED
        val previouslyRequested = permissions.any { it in requestedSet }
        if (previouslyRequested && activity != null) {
            val shouldShowRationale = permissions.any {
                ActivityCompat.shouldShowRequestPermissionRationale(activity, it)
            }
            if (!shouldShowRationale) {
                return PermissionStatus.PERMANENTLY_DENIED
            }
        }
        return PermissionStatus.DENIED
    }

    private fun hasPermission(permission: String): Boolean {
        return ContextCompat.checkSelfPermission(context, permission) ==
            PackageManager.PERMISSION_GRANTED
    }

    private fun getRequestedPermissions(): Set<String> {
        return prefs.getStringSet(KEY_REQUESTED_PERMISSIONS, emptySet()).orEmpty()
    }

    companion object {
        private const val PREFS_NAME = "netpulse_permission_prefs"
        private const val KEY_REQUESTED_PERMISSIONS = "requested_permissions"
    }
}
