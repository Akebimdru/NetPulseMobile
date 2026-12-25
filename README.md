# NetPulse Mobile

Android 네이티브(Kotlin + Jetpack Compose) 기반 멀티 네트워크 패킷 흐름 측정 및 OSI 계층별 헤더 검사 앱입니다.

## UI 미리보기

| 네트워크 & 내 IP 대시보드 · 계층 선택 패킷 흐름 | 패킷 상세 검사/Hex 뷰어 · Android 권한 센터 |
| :---: | :---: |
| ![네트워크 대시보드 및 패킷 흐름](docs/images/netpulse-ui-1-dashboard-packets.png) | ![패킷 상세 검사 및 권한 센터](docs/images/netpulse-ui-2-detail-permissions.png) |

## 주요 기능

1. **현재 내 IP 및 멀티 네트워크 대시보드**
   - 인터페이스별(`wlan0`, `rmnet_data0`, `tun0` 등) 로컬 IPv4/IPv6 및 공인 IPv4/IPv6 실시간 조회·복사
   - Wi-Fi(SSID, BSSID/공유기 AP MAC, RSSI, 주파수) 및 Cellular(5G NR/LTE) 동시 연결 감지
   - 기본 경로 전환 및 IP 변경 타임라인 기록 + 실시간 멀티 네트워크 패킷 흐름 차트(pps / KB/s + 전환 마커)

2. **계층별 헤더 선택 필터 (L2 / L3 / L4 / L7)**
   - 패킷 피드 상단의 고정 계층 선택 바(`L2 MAC/ETH`, `L3 IP`, `L4 TCP/UDP`, `L7 APP`, `전체`)로 원하는 계층의 헤더만 실시간 토글 표시
   - 방향(수신 `↓` / 송신 `↑` / 로컬), 네트워크(Wi-Fi / Cellular / VPN), 프로토콜(TCP / UDP / DNS / HTTP / TLS / ICMP / ARP) 및 IP/MAC/Port/SNI 검색 필터 지원

3. **패킷 상세 검사 & 컬러 Hex/ASCII 뷰어 + PCAP 지원**
   - 선택한 패킷의 L2 Ethernet/ARP, L3 IPv4/IPv6, L4 TCP(Flags 칩 포함)/UDP/ICMP, L7 DNS/HTTP/TLS ClientHello(SNI·ALPN) 구조화 필드 검사
   - L2/L3/L4/L7 바이트 범위를 색상으로 구분한 Raw Hex/ASCII 뷰어
   - Wireshark 호환 `.pcap` 파일 가져오기(LinkType 1 Ethernet / 101 Raw IP / 113 Linux SLL) 및 내보내기(Android SAF)

4. **하이브리드 패킷 수집 & Android 권한 센터**
   - **실기기 VPN 캡처 (`VpnService`)**: 비루팅 Android에서 로컬 TUN 인터페이스로 실시간 L3~L7 패킷 수집 + 보호 소켓(`protect`) 기반 IPv4 UDP/DNS 포워딩
   - **L2~L7 시뮬레이션 모드**: 비루팅 OS에서 제공되지 않는 L2 Ethernet/MAC 헤더 및 Wi-Fi ↔ 5G 핸드오버 흐름을 실제 바이너리 프레임 파싱 파이프라인으로 즉시 테스트
   - **권한 센터 (`PermissionCenterScreen`)**:
     - 필수: VPN 캡처 동의(`VpnService.prepare`), 알림 권한(`POST_NOTIFICATIONS`, Android 13+)
     - 선택: 위치/근거리 Wi-Fi(`ACCESS_FINE_LOCATION`, `NEARBY_WIFI_DEVICES`), 전화 상태(`READ_PHONE_STATE`), 배터리 최적화 제외(`REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`)
     - 영구 거부("다시 묻지 않음") 시 앱 설정 화면으로 바로 안내

## 모듈 구성

- `:core-packet` — 순수 Kotlin JVM 패킷 엔진 (`PacketModels`, `PacketParser`, `PcapCodec`, `HexDumpFormatter`, `PacketBuilder`, `MultiNetworkPacketSimulator`, `PacketEngineTest`)
- `:app` — Android 애플리케이션
  - `platform/`: `PermissionManager`, `NetworkMonitor`, `PublicIpResolver`, `CaptureBus`, `PacketCaptureVpnService`
  - `data/`: `CaptureRepository`
  - `ui/state/`: `MainUiState`, `CaptureActions`
  - `ui/`: `MainViewModel`, `theme/`, `components/`, `screens/`
  - `MainActivity.kt`: 런타임 권한·VPN 동의·SAF PCAP 런처 및 Compose 루트 연결
- `DESIGN.md` — Codex가 설계한 디자인 시스템 명세서

## 빌드 및 실행 방법

1. **Android Studio (Ladybug 이상 / JDK 17+ / Android SDK 35)** 에서 `NetPulseMobile` 폴더를 엽니다.
2. 코어 패킷 엔진 단위 테스트 실행:
   ```powershell
   .\gradlew.bat :core-packet:test
   ```
3. Android APK 빌드 및 실기기/에뮬레이터 설치:
   ```powershell
   .\gradlew.bat :app:assembleDebug
   ```
   - 에뮬레이터나 권한 승인 전에도 **L2~L7 시뮬레이션** 모드로 모든 화면과 L2 MAC~L7 헤더 검사를 바로 체험할 수 있습니다.
   - 실기기에서 **실기기 VPN** 모드를 시작하면 앱이 자동으로 알림 권한(Android 13+) 및 Android 시스템 VPN 동의 창을 요청합니다.
