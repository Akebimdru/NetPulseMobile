package com.netpulse.mobile.platform

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import com.netpulse.core.NetworkTransport
import com.netpulse.mobile.ui.state.ActiveNetworkInfo
import com.netpulse.mobile.ui.state.InterfaceIpInfo
import com.netpulse.mobile.ui.state.NetworkTransitionEvent
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.NetworkInterface
import java.util.Collections
import java.util.concurrent.atomic.AtomicLong

data class NetworkSnapshot(
    val activeNetworks: List<ActiveNetworkInfo> = emptyList(),
    val interfaces: List<InterfaceIpInfo> = emptyList(),
    val localIps: Set<String> = emptySet(),
    val primaryTransport: NetworkTransport = NetworkTransport.OTHER,
    val primaryInterfaceName: String = "",
    val transitions: List<NetworkTransitionEvent> = emptyList()
)

class NetworkMonitor(private val context: Context) {

    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val wifiManager =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private val telephonyManager =
        context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager

    private val lock = Any()
    private val transitionIdGen = AtomicLong(1L)

    private data class TrackedNetwork(
        var capabilities: NetworkCapabilities? = null,
        var linkProperties: LinkProperties? = null
    )

    private val trackedNetworks = linkedMapOf<Network, TrackedNetwork>()
    private val transitionHistory = ArrayDeque<NetworkTransitionEvent>()
    private var defaultNetwork: Network? = null
    private var lastPrimaryTransport: NetworkTransport? = null
    private var started = false

    private val registeredCallbacks = mutableListOf<ConnectivityManager.NetworkCallback>()

    private val _snapshot = MutableStateFlow(NetworkSnapshot())
    val snapshot: StateFlow<NetworkSnapshot> = _snapshot.asStateFlow()

    fun start() {
        synchronized(lock) {
            if (started) return
            started = true
        }

        seedCurrentActiveNetwork()
        registerCallbacks()
        publishSnapshot()
    }

    fun stop() {
        synchronized(lock) {
            if (!started) return
            started = false
        }

        registeredCallbacks.forEach { callback ->
            try {
                connectivityManager.unregisterNetworkCallback(callback)
            } catch (_: Throwable) {
                // Already unregistered or system unavailable
            }
        }
        registeredCallbacks.clear()
    }

    fun refresh() {
        synchronized(lock) {
            val active = connectivityManager.activeNetwork
            if (active != null) {
                defaultNetwork = active
                val entry = trackedNetworks.getOrPut(active) { TrackedNetwork() }
                entry.capabilities = connectivityManager.getNetworkCapabilities(active) ?: entry.capabilities
                entry.linkProperties = connectivityManager.getLinkProperties(active) ?: entry.linkProperties
            }
        }
        publishSnapshot()
    }

    private fun seedCurrentActiveNetwork() {
        synchronized(lock) {
            val active = connectivityManager.activeNetwork ?: return
            defaultNetwork = active
            val caps = connectivityManager.getNetworkCapabilities(active)
            val props = connectivityManager.getLinkProperties(active)
            trackedNetworks[active] = TrackedNetwork(capabilities = caps, linkProperties = props)
        }
    }

    private fun registerCallbacks() {
        val defaultCallback = createDefaultCallback()
        try {
            connectivityManager.registerDefaultNetworkCallback(defaultCallback)
            registeredCallbacks.add(defaultCallback)
        } catch (_: Throwable) {
            // Ignore on restricted environments
        }

        val transports = listOf(
            NetworkCapabilities.TRANSPORT_WIFI,
            NetworkCapabilities.TRANSPORT_CELLULAR,
            NetworkCapabilities.TRANSPORT_ETHERNET
        )

        for (transportType in transports) {
            val request = NetworkRequest.Builder()
                .addTransportType(transportType)
                .build()
            val callback = createTransportCallback(transportType)
            try {
                connectivityManager.registerNetworkCallback(request, callback)
                registeredCallbacks.add(callback)
            } catch (_: Throwable) {
                // Ignore if transport unsupported
            }
        }
    }

    private fun createDefaultCallback(): ConnectivityManager.NetworkCallback {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = handleDefaultAvailable(network)
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                    handleDefaultCapabilitiesChanged(network, networkCapabilities)
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                    handleDefaultLinkPropertiesChanged(network, linkProperties)
                override fun onLost(network: Network) = handleDefaultLost(network)
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = handleDefaultAvailable(network)
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                    handleDefaultCapabilitiesChanged(network, networkCapabilities)
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                    handleDefaultLinkPropertiesChanged(network, linkProperties)
                override fun onLost(network: Network) = handleDefaultLost(network)
            }
        }
    }

    private fun handleDefaultAvailable(network: Network) {
        var fromTransport: NetworkTransport? = null
        var toTransport: NetworkTransport? = null
        var newIp: String? = null
        var shouldRecord = false

        synchronized(lock) {
            val previousDefault = defaultNetwork
            val prevEntry = previousDefault?.let { trackedNetworks[it] }
            fromTransport = prevEntry?.capabilities?.let(::resolveTransport) ?: lastPrimaryTransport

            defaultNetwork = network
            val entry = trackedNetworks.getOrPut(network) { TrackedNetwork() }
            entry.capabilities = connectivityManager.getNetworkCapabilities(network) ?: entry.capabilities
            entry.linkProperties = connectivityManager.getLinkProperties(network) ?: entry.linkProperties

            toTransport = entry.capabilities?.let(::resolveTransport)
            newIp = extractIpv4(entry.linkProperties)

            if (previousDefault != null && previousDefault != network) {
                shouldRecord = true
            }
        }

        if (shouldRecord) {
            val fromLabel = transportKoreanLabel(fromTransport)
            val toLabel = transportKoreanLabel(toTransport)
            recordTransition(
                title = "기본 경로 전환 ($fromLabel → $toLabel)",
                detail = buildString {
                    append("기본 인터넷 경로가 ")
                    append(toLabel)
                    append(" 네트워크로 전환되었습니다.")
                    if (!newIp.isNullOrBlank()) {
                        append(" 새 로컬 IP: ")
                        append(newIp)
                    }
                },
                fromTransport = fromTransport,
                toTransport = toTransport,
                newLocalIp = newIp
            )
        }

        publishSnapshot()
    }

    private fun handleDefaultCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
        synchronized(lock) {
            defaultNetwork = network
            val entry = trackedNetworks.getOrPut(network) { TrackedNetwork() }
            entry.capabilities = networkCapabilities
        }
        publishSnapshot()
    }

    private fun handleDefaultLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
        var changedIp: String? = null
        var transport: NetworkTransport? = null
        synchronized(lock) {
            defaultNetwork = network
            val entry = trackedNetworks.getOrPut(network) { TrackedNetwork() }
            val prevIp = extractIpv4(entry.linkProperties)
            entry.linkProperties = linkProperties
            val nextIp = extractIpv4(linkProperties)
            if (prevIp != null && nextIp != null && prevIp != nextIp) {
                changedIp = nextIp
                transport = entry.capabilities?.let(::resolveTransport)
            }
        }
        if (changedIp != null) {
            recordTransition(
                title = "로컬 IP 변경 감지",
                detail = "${transportKoreanLabel(transport)} 인터페이스의 로컬 IPv4 주소가 $changedIp 로 변경되었습니다.",
                fromTransport = transport,
                toTransport = transport,
                newLocalIp = changedIp
            )
        }
        publishSnapshot()
    }

    private fun handleDefaultLost(network: Network) {
        var lostTransport: NetworkTransport? = null
        synchronized(lock) {
            if (defaultNetwork == network) {
                lostTransport = trackedNetworks[network]?.capabilities?.let(::resolveTransport)
                defaultNetwork = null
            }
        }
        if (lostTransport != null) {
            recordTransition(
                title = "기본 네트워크 연결 해제",
                detail = "${transportKoreanLabel(lostTransport)} 기본 경로가 끊어졌습니다.",
                fromTransport = lostTransport,
                toTransport = null,
                newLocalIp = null
            )
        }
        publishSnapshot()
    }

    private fun createTransportCallback(expectedTransport: Int): ConnectivityManager.NetworkCallback {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = handleTransportAvailable(network, expectedTransport)
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                    handleTransportCapabilitiesChanged(network, networkCapabilities)
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                    handleTransportLinkPropertiesChanged(network, linkProperties)
                override fun onLost(network: Network) = handleTransportLost(network, expectedTransport)
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = handleTransportAvailable(network, expectedTransport)
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                    handleTransportCapabilitiesChanged(network, networkCapabilities)
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                    handleTransportLinkPropertiesChanged(network, linkProperties)
                override fun onLost(network: Network) = handleTransportLost(network, expectedTransport)
            }
        }
    }

    private fun handleTransportAvailable(network: Network, expectedTransport: Int) {
        val transport: NetworkTransport
        val ip: String?
        var isNewNetwork = false

        synchronized(lock) {
            isNewNetwork = !trackedNetworks.containsKey(network)
            val entry = trackedNetworks.getOrPut(network) { TrackedNetwork() }
            entry.capabilities = connectivityManager.getNetworkCapabilities(network) ?: entry.capabilities
            entry.linkProperties = connectivityManager.getLinkProperties(network) ?: entry.linkProperties
            transport = entry.capabilities?.let(::resolveTransport) ?: mapAndroidTransport(expectedTransport)
            ip = extractIpv4(entry.linkProperties)
        }

        if (isNewNetwork) {
            recordTransition(
                title = "${transportKoreanLabel(transport)} 연결됨",
                detail = buildString {
                    append("${transportKoreanLabel(transport)} 인터페이스가 활성화되었습니다.")
                    if (!ip.isNullOrBlank()) append(" IP: $ip")
                },
                fromTransport = null,
                toTransport = transport,
                newLocalIp = ip
            )
        }
        publishSnapshot()
    }

    private fun handleTransportCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
        synchronized(lock) {
            val entry = trackedNetworks.getOrPut(network) { TrackedNetwork() }
            entry.capabilities = networkCapabilities
        }
        publishSnapshot()
    }

    private fun handleTransportLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
        synchronized(lock) {
            val entry = trackedNetworks.getOrPut(network) { TrackedNetwork() }
            entry.linkProperties = linkProperties
        }
        publishSnapshot()
    }

    private fun handleTransportLost(network: Network, expectedTransport: Int) {
        val lostTransport: NetworkTransport?
        synchronized(lock) {
            val removed = trackedNetworks.remove(network)
            lostTransport = removed?.capabilities?.let(::resolveTransport)
                ?: mapAndroidTransport(expectedTransport)
        }
        if (lostTransport != null) {
            recordTransition(
                title = "${transportKoreanLabel(lostTransport)} 연결 종료",
                detail = "${transportKoreanLabel(lostTransport)} 네트워크 인터페이스가 비활성화되었습니다.",
                fromTransport = lostTransport,
                toTransport = null,
                newLocalIp = null
            )
        }
        publishSnapshot()
    }

    private fun recordTransition(
        title: String,
        detail: String,
        fromTransport: NetworkTransport?,
        toTransport: NetworkTransport?,
        newLocalIp: String?
    ) {
        synchronized(lock) {
            val event = NetworkTransitionEvent(
                id = transitionIdGen.getAndIncrement(),
                timestampMillis = System.currentTimeMillis(),
                title = title,
                detail = detail,
                fromTransport = fromTransport,
                toTransport = toTransport,
                newLocalIp = newLocalIp
            )
            transitionHistory.addFirst(event)
            while (transitionHistory.size > MAX_TRANSITIONS) {
                transitionHistory.removeLast()
            }
        }
    }

    private fun publishSnapshot() {
        val interfaces = enumerateNetworkInterfaces()
        val activeNetworks: List<ActiveNetworkInfo>
        val transitionsCopy: List<NetworkTransitionEvent>

        synchronized(lock) {
            val currentDefault = defaultNetwork
            activeNetworks = trackedNetworks.entries.mapNotNull { (network, state) ->
                val caps = state.capabilities ?: connectivityManager.getNetworkCapabilities(network)
                val props = state.linkProperties ?: connectivityManager.getLinkProperties(network)
                if (caps == null && props == null) return@mapNotNull null

                val transport = caps?.let(::resolveTransport)
                    ?: inferTransportFromName(props?.interfaceName.orEmpty())
                val isDefault = network == currentDefault
                val isValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                val downKbps = caps?.linkDownstreamBandwidthKbps ?: 0
                val upKbps = caps?.linkUpstreamBandwidthKbps ?: 0

                val wifiMeta = if (transport == NetworkTransport.WIFI) {
                    readWifiMetadata(caps)
                } else {
                    null
                }
                val cellularType = if (transport == NetworkTransport.CELLULAR) {
                    readCellularNetworkType()
                } else {
                    null
                }

                ActiveNetworkInfo(
                    transport = transport,
                    interfaceName = props?.interfaceName,
                    isDefault = isDefault,
                    isValidated = isValidated,
                    linkDownKbps = downKbps,
                    linkUpKbps = upKbps,
                    ssid = wifiMeta?.ssid,
                    bssid = wifiMeta?.bssid,
                    signalDbm = wifiMeta?.rssiDbm,
                    frequencyMhz = wifiMeta?.frequencyMhz,
                    cellularNetworkType = cellularType,
                    localIpv4 = extractIpv4(props),
                    localIpv6 = extractIpv6(props)
                )
            }.sortedWith(
                compareByDescending<ActiveNetworkInfo> { it.isDefault }
                    .thenByDescending { it.isValidated }
                    .thenBy { it.transport.ordinal }
            )

            transitionsCopy = transitionHistory.toList()
        }

        val localIps = linkedSetOf<String>()
        interfaces.forEach { iface ->
            localIps.addAll(iface.ipv4Addresses)
            localIps.addAll(iface.ipv6Addresses)
        }
        activeNetworks.forEach { net ->
            net.localIpv4?.let { localIps.add(it) }
            net.localIpv6?.let { localIps.add(it) }
        }

        val primaryNet = activeNetworks.firstOrNull { it.isDefault && it.transport != NetworkTransport.VPN }
            ?: activeNetworks.firstOrNull { it.transport != NetworkTransport.VPN }
            ?: activeNetworks.firstOrNull()

        val primaryTransport = primaryNet?.transport
            ?: interfaces.firstOrNull { it.isUp && it.transport != NetworkTransport.VPN }?.transport
            ?: NetworkTransport.OTHER

        val primaryInterfaceName = primaryNet?.interfaceName
            ?: interfaces.firstOrNull { it.isUp && it.transport == primaryTransport }?.interfaceName
            ?: ""

        synchronized(lock) {
            lastPrimaryTransport = primaryTransport
        }

        val snapshot = NetworkSnapshot(
            activeNetworks = activeNetworks,
            interfaces = interfaces,
            localIps = localIps,
            primaryTransport = primaryTransport,
            primaryInterfaceName = primaryInterfaceName,
            transitions = transitionsCopy
        )

        _snapshot.value = snapshot
    }

    private fun enumerateNetworkInterfaces(): List<InterfaceIpInfo> {
        val result = mutableListOf<InterfaceIpInfo>()
        try {
            val allInterfaces = Collections.list(NetworkInterface.getNetworkInterfaces())
            for (ni in allInterfaces) {
                val isLoopback = try {
                    ni.isLoopback
                } catch (_: Throwable) {
                    false
                }
                if (isLoopback) continue

                val isUp = try {
                    ni.isUp
                } catch (_: Throwable) {
                    false
                }

                val ipv4s = mutableListOf<String>()
                val ipv6s = mutableListOf<String>()

                val addresses = try {
                    Collections.list(ni.inetAddresses)
                } catch (_: Throwable) {
                    emptyList()
                }

                for (addr in addresses) {
                    val host = addr.hostAddress?.substringBefore('%') ?: continue
                    when (addr) {
                        is Inet4Address -> ipv4s.add(host)
                        is Inet6Address -> ipv6s.add(host)
                    }
                }

                if (!isUp && ipv4s.isEmpty() && ipv6s.isEmpty()) continue

                val name = ni.name.orEmpty()
                val transport = inferTransportFromName(name)
                val mtu = try {
                    ni.mtu.takeIf { it > 0 } ?: 1500
                } catch (_: Throwable) {
                    1500
                }

                val (macAddress, macUnavailableReason) = readInterfaceMac(ni, transport)

                result.add(
                    InterfaceIpInfo(
                        interfaceName = name,
                        displayName = interfaceDisplayName(name, transport),
                        transport = transport,
                        ipv4Addresses = ipv4s,
                        ipv6Addresses = ipv6s,
                        macAddress = macAddress,
                        macUnavailableReason = macUnavailableReason,
                        isUp = isUp,
                        mtu = mtu
                    )
                )
            }
        } catch (_: Throwable) {
            // NetworkInterface enumeration unavailable
        }

        return result.sortedWith(
            compareByDescending<InterfaceIpInfo> { it.isUp }
                .thenByDescending { it.ipv4Addresses.isNotEmpty() }
                .thenBy { it.transport.ordinal }
                .thenBy { it.interfaceName }
        )
    }

    private fun readInterfaceMac(
        ni: NetworkInterface,
        transport: NetworkTransport
    ): Pair<String?, String?> {
        if (transport == NetworkTransport.VPN || transport == NetworkTransport.CELLULAR) {
            return null to "L3 터널/셀룰러 인터페이스는 L2 MAC 헤더가 존재하지 않음"
        }

        return try {
            val bytes = ni.hardwareAddress
            if (bytes != null && bytes.size == 6) {
                val formatted = bytes.joinToString(":") { b -> "%02X".format(b.toInt() and 0xFF) }
                if (formatted == "00:00:00:00:00:00" || formatted == "02:00:00:00:00:00") {
                    null to defaultMacRestrictionReason()
                } else {
                    formatted to null
                }
            } else {
                null to defaultMacRestrictionReason()
            }
        } catch (_: Throwable) {
            null to defaultMacRestrictionReason()
        }
    }

    private fun defaultMacRestrictionReason(): String {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            "Android 11+ 개인정보 정책으로 비루팅 기기 MAC 직접 조회 제한"
        } else {
            "시스템 보안 정책으로 인터페이스 하드웨어 MAC 조회 제한"
        }
    }

    private data class WifiMetadata(
        val ssid: String?,
        val bssid: String?,
        val rssiDbm: Int?,
        val frequencyMhz: Int?
    )

    @Suppress("DEPRECATION")
    private fun readWifiMetadata(caps: NetworkCapabilities?): WifiMetadata? {
        val transportWifiInfo: WifiInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            caps?.transportInfo as? WifiInfo
        } else {
            null
        }

        val fallbackWifiInfo: WifiInfo? = try {
            wifiManager?.connectionInfo
        } catch (_: SecurityException) {
            null
        } catch (_: Throwable) {
            null
        }

        val info = transportWifiInfo ?: fallbackWifiInfo ?: return null

        val rawSsid = try {
            info.ssid
        } catch (_: Throwable) {
            null
        }
        val cleanedSsid = rawSsid
            ?.trim()
            ?.removePrefix("\"")
            ?.removeSuffix("\"")
            ?.takeIf {
                it.isNotBlank() &&
                    !it.equals("<unknown ssid>", ignoreCase = true) &&
                    !it.equals("0x", ignoreCase = true)
            }

        val rawBssid = try {
            info.bssid
        } catch (_: Throwable) {
            null
        }
        val cleanedBssid = rawBssid
            ?.uppercase()
            ?.takeIf { it.isNotBlank() && it != "02:00:00:00:00:00" && it != "00:00:00:00:00:00" }

        val rssi = try {
            info.rssi.takeIf { it in -126..-1 }
        } catch (_: Throwable) {
            null
        }

        val freq = try {
            info.frequency.takeIf { it > 0 }
        } catch (_: Throwable) {
            null
        }

        return WifiMetadata(
            ssid = cleanedSsid,
            bssid = cleanedBssid,
            rssiDbm = rssi,
            frequencyMhz = freq
        )
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun readCellularNetworkType(): String? {
        val granted = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.READ_PHONE_STATE
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) return null

        val tm = telephonyManager ?: return null
        val type = try {
            tm.dataNetworkType
        } catch (_: SecurityException) {
            return null
        } catch (_: Throwable) {
            return null
        }

        return when (type) {
            TelephonyManager.NETWORK_TYPE_NR -> "5G NR"
            TelephonyManager.NETWORK_TYPE_LTE -> "LTE (4G)"
            TelephonyManager.NETWORK_TYPE_HSPAP -> "HSPA+ (3.5G)"
            TelephonyManager.NETWORK_TYPE_HSPA,
            TelephonyManager.NETWORK_TYPE_HSDPA,
            TelephonyManager.NETWORK_TYPE_HSUPA -> "HSPA (3G)"
            TelephonyManager.NETWORK_TYPE_UMTS -> "WCDMA (3G)"
            TelephonyManager.NETWORK_TYPE_EDGE -> "EDGE (2G)"
            TelephonyManager.NETWORK_TYPE_GPRS -> "GPRS (2G)"
            TelephonyManager.NETWORK_TYPE_IWLAN -> "IWLAN"
            TelephonyManager.NETWORK_TYPE_UNKNOWN -> null
            else -> "Cellular ($type)"
        }
    }

    private fun resolveTransport(caps: NetworkCapabilities): NetworkTransport {
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> NetworkTransport.VPN
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkTransport.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkTransport.CELLULAR
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkTransport.ETHERNET
            else -> NetworkTransport.OTHER
        }
    }

    private fun mapAndroidTransport(transportType: Int): NetworkTransport {
        return when (transportType) {
            NetworkCapabilities.TRANSPORT_WIFI -> NetworkTransport.WIFI
            NetworkCapabilities.TRANSPORT_CELLULAR -> NetworkTransport.CELLULAR
            NetworkCapabilities.TRANSPORT_ETHERNET -> NetworkTransport.ETHERNET
            NetworkCapabilities.TRANSPORT_VPN -> NetworkTransport.VPN
            else -> NetworkTransport.OTHER
        }
    }

    private fun inferTransportFromName(name: String): NetworkTransport {
        val lower = name.lowercase()
        return when {
            lower.startsWith("wlan") || lower.startsWith("swlan") ||
                lower.startsWith("ap") || lower.startsWith("p2p") -> NetworkTransport.WIFI
            lower.startsWith("rmnet") || lower.startsWith("ccmni") ||
                lower.startsWith("pdp") || lower.startsWith("wwan") ||
                lower.startsWith("clat") || lower.startsWith("v4-rmnet") -> NetworkTransport.CELLULAR
            lower.startsWith("tun") || lower.startsWith("ppp") ||
                lower.startsWith("wg") || lower.startsWith("ipsec") -> NetworkTransport.VPN
            lower.startsWith("eth") || lower.startsWith("usb") ||
                lower.startsWith("rndis") -> NetworkTransport.ETHERNET
            else -> NetworkTransport.OTHER
        }
    }

    private fun interfaceDisplayName(name: String, transport: NetworkTransport): String {
        return when (transport) {
            NetworkTransport.WIFI -> "Wi-Fi ($name)"
            NetworkTransport.CELLULAR -> "셀룰러 ($name)"
            NetworkTransport.VPN -> "VPN 터널 ($name)"
            NetworkTransport.ETHERNET -> "이더넷 ($name)"
            NetworkTransport.OTHER -> "네트워크 ($name)"
        }
    }

    private fun transportKoreanLabel(transport: NetworkTransport?): String {
        return when (transport) {
            NetworkTransport.WIFI -> "Wi-Fi"
            NetworkTransport.CELLULAR -> "셀룰러"
            NetworkTransport.VPN -> "VPN"
            NetworkTransport.ETHERNET -> "이더넷"
            NetworkTransport.OTHER, null -> "기타"
        }
    }

    private fun extractIpv4(props: LinkProperties?): String? {
        return props?.linkAddresses
            ?.mapNotNull { it.address as? Inet4Address }
            ?.firstOrNull { !it.isLoopbackAddress }
            ?.hostAddress
    }

    private fun extractIpv6(props: LinkProperties?): String? {
        val ipv6List = props?.linkAddresses
            ?.mapNotNull { it.address as? Inet6Address }
            ?.filterNot { it.isLoopbackAddress }
            .orEmpty()
        // Prefer global unicast over link-local
        val chosen = ipv6List.firstOrNull { !it.isLinkLocalAddress } ?: ipv6List.firstOrNull()
        return chosen?.hostAddress?.substringBefore('%')
    }

    companion object {
        private const val MAX_TRANSITIONS = 50
    }
}
