package com.netpulse.mobile.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.netpulse.core.CaptureSource
import com.netpulse.core.Ipv4Header
import com.netpulse.core.PacketBuilder
import com.netpulse.core.PacketParser
import com.netpulse.core.UdpHeader
import com.netpulse.mobile.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class PacketCaptureVpnService : VpnService() {

    private val isRunning = AtomicBoolean(false)
    private val ipIdCounter = AtomicInteger(0x2000)
    private val tunWriteLock = Any()
    private val udpForwardSemaphore = Semaphore(MAX_CONCURRENT_UDP_FORWARDS)

    private var serviceScope: CoroutineScope? = null
    private var captureJob: Job? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var tunOutputStream: FileOutputStream? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopCapture()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                startCapture()
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        stopCapture()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }

    private fun startCapture() {
        if (!isRunning.compareAndSet(false, true)) {
            return
        }

        try {
            val notification = buildForegroundNotification()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (t: Throwable) {
            isRunning.set(false)
            CaptureBus.setVpnRunning(false)
            CaptureBus.emitVpnError("포그라운드 서비스 시작 실패: ${t.localizedMessage ?: "권한을 확인하세요"}")
            stopSelf()
            return
        }

        val pfd = try {
            val builder = Builder()
                .setSession("NetPulse Packet Monitor")
                .setMtu(VPN_MTU)
                .addAddress(VPN_ADDRESS, 32)
                .addRoute("0.0.0.0", 0)

            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: PackageManager.NameNotFoundException) {
                // Ignore
            }

            builder.establish()
        } catch (t: Throwable) {
            CaptureBus.emitVpnError("VPN 인터페이스 생성 실패: ${t.localizedMessage ?: "알 수 없는 오류"}")
            null
        }

        if (pfd == null) {
            isRunning.set(false)
            CaptureBus.setVpnRunning(false)
            stopForegroundCompat()
            stopSelf()
            return
        }

        tunInterface = pfd
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        tunOutputStream = outputStream

        CaptureBus.setVpnRunning(true)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        serviceScope = scope
        captureJob = scope.launch {
            runCaptureLoop(scope, inputStream)
        }
    }

    private fun runCaptureLoop(scope: CoroutineScope, inputStream: FileInputStream) {
        val buffer = ByteArray(32767)
        try {
            while (scope.isActive && isRunning.get()) {
                val bytesRead = inputStream.read(buffer)
                if (bytesRead < 0) break
                if (bytesRead == 0) continue

                val rawPacket = buffer.copyOf(bytesRead)
                val now = System.currentTimeMillis()
                val localIps = CaptureBus.localIps + VPN_ADDRESS
                val transport = CaptureBus.activeTransport
                val ifaceName = CaptureBus.activeInterfaceName.ifBlank { "tun0" }

                val parsed = PacketParser.parse(
                    id = CaptureBus.nextPacketId(),
                    rawBytes = rawPacket,
                    linkType = PacketParser.LINKTYPE_RAW_IP,
                    timestampMillis = now,
                    captureSource = CaptureSource.LIVE_VPN,
                    transport = transport,
                    interfaceName = ifaceName,
                    localIps = localIps
                )
                CaptureBus.emitPacket(parsed)

                val ipHeader = parsed.ip
                val udpHeader = parsed.transportHeader
                if (ipHeader is Ipv4Header && udpHeader is UdpHeader) {
                    val payloadOffset = ipHeader.headerLength + 8
                    val packetLimit = minOf(rawPacket.size, ipHeader.totalLength)
                    val udpEnd = minOf(packetLimit, ipHeader.headerLength + udpHeader.length)
                    if (payloadOffset in 0..udpEnd) {
                        val payload = rawPacket.copyOfRange(payloadOffset, udpEnd)
                        scope.launch {
                            forwardIpv4UdpPacket(
                                localIp = ipHeader.sourceIp,
                                localPort = udpHeader.sourcePort,
                                remoteIp = ipHeader.destinationIp,
                                remotePort = udpHeader.destinationPort,
                                payload = payload
                            )
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            // Stream closed or interrupted during normal teardown
        } finally {
            if (isRunning.get()) {
                stopCapture()
                stopSelf()
            }
        }
    }

    private suspend fun forwardIpv4UdpPacket(
        localIp: String,
        localPort: Int,
        remoteIp: String,
        remotePort: Int,
        payload: ByteArray
    ) {
        if (remotePort <= 0 || localPort <= 0) return
        if (!udpForwardSemaphore.tryAcquire()) return

        try {
            DatagramSocket().use { socket ->
                if (!protect(socket)) return
                socket.soTimeout = UDP_SOCKET_TIMEOUT_MS

                val remoteAddress = InetAddress.getByName(remoteIp)
                val outDatagram = DatagramPacket(payload, payload.size, remoteAddress, remotePort)
                socket.send(outDatagram)

                val replyBuf = ByteArray(4096)
                val inDatagram = DatagramPacket(replyBuf, replyBuf.size)
                socket.receive(inDatagram)

                val replyPayload = replyBuf.copyOf(inDatagram.length)
                val responseRawPacket = buildIpv4UdpResponse(
                    srcIp = remoteIp,
                    srcPort = remotePort,
                    dstIp = localIp,
                    dstPort = localPort,
                    payload = replyPayload
                )

                val localIps = CaptureBus.localIps + VPN_ADDRESS
                val inboundPacket = PacketParser.parse(
                    id = CaptureBus.nextPacketId(),
                    rawBytes = responseRawPacket,
                    linkType = PacketParser.LINKTYPE_RAW_IP,
                    timestampMillis = System.currentTimeMillis(),
                    captureSource = CaptureSource.LIVE_VPN,
                    transport = CaptureBus.activeTransport,
                    interfaceName = CaptureBus.activeInterfaceName.ifBlank { "tun0" },
                    localIps = localIps,
                    note = "Forwarded UDP response"
                )
                CaptureBus.emitPacket(inboundPacket)

                writeToTun(responseRawPacket)
            }
        } catch (_: Throwable) {
            // Timeout or unreachable remote UDP peer
        } finally {
            udpForwardSemaphore.release()
        }
    }

    private fun buildIpv4UdpResponse(
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val udpSegment = ByteArray(udpLen)
        val udpBuf = ByteBuffer.wrap(udpSegment).order(ByteOrder.BIG_ENDIAN)
        udpBuf.putShort(srcPort.toShort())
        udpBuf.putShort(dstPort.toShort())
        udpBuf.putShort(udpLen.toShort())
        udpBuf.putShort(0) // checksum placeholder
        udpBuf.put(payload)

        val udpChecksum = computeIpv4UdpChecksum(
            srcIpBytes = PacketBuilder.parseIpv4(srcIp),
            dstIpBytes = PacketBuilder.parseIpv4(dstIp),
            udpSegment = udpSegment
        )
        udpSegment[6] = ((udpChecksum ushr 8) and 0xFF).toByte()
        udpSegment[7] = (udpChecksum and 0xFF).toByte()

        val ipId = ipIdCounter.getAndIncrement() and 0xFFFF
        return PacketBuilder.buildIpv4Packet(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = PacketBuilder.IP_PROTO_UDP,
            payload = udpSegment,
            ttl = 64,
            identification = ipId
        )
    }

    private fun computeIpv4UdpChecksum(
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        udpSegment: ByteArray
    ): Int {
        val pseudoAndUdp = ByteArray(12 + udpSegment.size)
        System.arraycopy(srcIpBytes, 0, pseudoAndUdp, 0, 4)
        System.arraycopy(dstIpBytes, 0, pseudoAndUdp, 4, 4)
        pseudoAndUdp[8] = 0
        pseudoAndUdp[9] = PacketBuilder.IP_PROTO_UDP.toByte()
        pseudoAndUdp[10] = ((udpSegment.size ushr 8) and 0xFF).toByte()
        pseudoAndUdp[11] = (udpSegment.size and 0xFF).toByte()
        System.arraycopy(udpSegment, 0, pseudoAndUdp, 12, udpSegment.size)

        val checksum = PacketBuilder.internetChecksum(pseudoAndUdp, 0, pseudoAndUdp.size)
        return if (checksum == 0) 0xFFFF else checksum
    }

    private fun writeToTun(packetBytes: ByteArray) {
        synchronized(tunWriteLock) {
            val out = tunOutputStream ?: return
            if (!isRunning.get()) return
            try {
                out.write(packetBytes)
            } catch (_: Throwable) {
                // TUN closed during teardown
            }
        }
    }

    private fun stopCapture() {
        val wasRunning = isRunning.getAndSet(false)
        CaptureBus.setVpnRunning(false)

        captureJob?.cancel()
        captureJob = null

        serviceScope?.cancel()
        serviceScope = null

        synchronized(tunWriteLock) {
            tunOutputStream = null
        }

        try {
            tunInterface?.close()
        } catch (_: Throwable) {
            // Ignore close errors
        }
        tunInterface = null

        if (wasRunning) {
            stopForegroundCompat()
        }
    }

    private fun stopForegroundCompat() {
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Throwable) {
            // Ignore if not currently foreground
        }
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.vpn_channel_description)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildForegroundNotification(): Notification {
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val contentPendingIntent = launchIntent?.let {
            PendingIntent.getActivity(
                this,
                0,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        val stopIntent = Intent(this, PacketCaptureVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_netpulse)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(getString(R.string.vpn_notification_text))
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(contentPendingIntent)
            .addAction(
                0,
                getString(R.string.vpn_action_stop),
                stopPendingIntent
            )
            .build()
    }

    companion object {
        const val ACTION_START = "com.netpulse.mobile.action.START_VPN_CAPTURE"
        const val ACTION_STOP = "com.netpulse.mobile.action.STOP_VPN_CAPTURE"
        const val VPN_ADDRESS = "10.215.173.1"
        const val VPN_MTU = 1500
        const val NOTIFICATION_CHANNEL_ID = "netpulse_capture"
        const val NOTIFICATION_ID = 1001

        private const val MAX_CONCURRENT_UDP_FORWARDS = 32
        private const val UDP_SOCKET_TIMEOUT_MS = 3_000

        fun start(context: Context) {
            val intent = Intent(context, PacketCaptureVpnService::class.java).apply {
                action = ACTION_START
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, PacketCaptureVpnService::class.java).apply {
                action = ACTION_STOP
            }
            try {
                context.startService(intent)
            } catch (_: Throwable) {
                CaptureBus.setVpnRunning(false)
            }
        }
    }
}
