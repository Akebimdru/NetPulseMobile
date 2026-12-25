package com.netpulse.mobile.platform

import com.netpulse.mobile.ui.state.PublicIpState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URL

class PublicIpResolver {

    suspend fun resolve(): PublicIpState = withContext(Dispatchers.IO) {
        coroutineScope {
            val ipv4Deferred = async { resolveIpv4() }
            val ipv6Deferred = async { resolveIpv6() }

            val ipv4 = ipv4Deferred.await()
            val ipv6 = ipv6Deferred.await()
            val now = System.currentTimeMillis()

            if (ipv4 == null && ipv6 == null) {
                PublicIpState(
                    ipv4 = null,
                    ipv6 = null,
                    isLoading = false,
                    lastUpdatedMillis = now,
                    errorMessage = "공인 IP를 조회할 수 없습니다. 인터넷 연결을 확인하세요."
                )
            } else {
                PublicIpState(
                    ipv4 = ipv4,
                    ipv6 = ipv6,
                    isLoading = false,
                    lastUpdatedMillis = now,
                    errorMessage = null
                )
            }
        }
    }

    private fun resolveIpv4(): String? {
        val candidates = listOf(IPV4_PRIMARY_URL, IPV4_FALLBACK_URL)
        for (url in candidates) {
            val result = fetchPlainText(url)?.takeIf { isValidIpv4(it) }
            if (result != null) return result
        }
        return null
    }

    private fun resolveIpv6(): String? {
        return fetchPlainText(IPV6_PRIMARY_URL)?.takeIf { isValidIpv6(it) }
    }

    private fun fetchPlainText(endpoint: String): String? {
        var connection: HttpURLConnection? = null
        return try {
            connection = (URL(endpoint).openConnection() as? HttpURLConnection)?.apply {
                requestMethod = "GET"
                connectTimeout = TIMEOUT_MS
                readTimeout = TIMEOUT_MS
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", USER_AGENT)
                setRequestProperty("Accept", "text/plain")
            } ?: return null

            if (connection.responseCode !in 200..299) {
                return null
            }

            BufferedReader(InputStreamReader(connection.inputStream, Charsets.UTF_8)).use { reader ->
                reader.readLine()?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 }
            }
        } catch (_: Throwable) {
            null
        } finally {
            connection?.disconnect()
        }
    }

    private fun isValidIpv4(value: String): Boolean {
        if (!value.contains('.') || value.contains(':')) return false
        val parts = value.split('.')
        if (parts.size != 4) return false
        if (parts.any { it.toIntOrNull() !in 0..255 }) return false
        return try {
            InetAddress.getByName(value) is Inet4Address
        } catch (_: Throwable) {
            false
        }
    }

    private fun isValidIpv6(value: String): Boolean {
        if (!value.contains(':')) return false
        return try {
            InetAddress.getByName(value) is Inet6Address
        } catch (_: Throwable) {
            false
        }
    }

    companion object {
        private const val IPV4_PRIMARY_URL = "https://api4.ipify.org"
        private const val IPV4_FALLBACK_URL = "https://ifconfig.me/ip"
        private const val IPV6_PRIMARY_URL = "https://api6.ipify.org"
        private const val TIMEOUT_MS = 4_000
        private const val USER_AGENT = "NetPulseMobile/1.0"
    }
}
