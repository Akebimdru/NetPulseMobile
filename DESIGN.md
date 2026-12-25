# NetPulse design system

NetPulse is a dark-first Korean packet inspection workspace. Primary information is current IP, connection health, then traffic and individual packet detail. Simulation is always named; VPN capture never implies access to L2 or decrypted TLS.

## Color

| Semantic role | Dark | Light |
| --- | --- | --- |
| Background | `#09111F` | `#F4F7FC` |
| Surface | `#121E30` | `#FFFFFF` |
| Primary text | `#DFE8F5` | `#09111F` |
| Secondary text | `#ADBED4` | `#40536B` |
| Action | `#65D6FF` | `#00658A` |

Layer colors are stable: L2 amber `#FFBE75`, L3 cyan `#65D6FF`, L4 lavender `#B7A0FF`, L7 mint `#72E1B3`. Wi-Fi uses cyan, Cellular lavender, VPN mint; inbound uses mint and outbound amber. Colors are paired with explicit layer names, protocol labels, arrows, and state text. Light mode keeps saturated dark semantic foregrounds over tinted layer backgrounds rather than using pastel body text. Transport charts carry textual legends and accessible summaries.

## Typography and rhythm

Material 3 platform sans: headline 30/38, section headline 24/32, title 21/29, card title 16/24, body 14/22, supporting 12/19, label 11/16 sp. Monospace 12/19 renders addresses, ports, checksums and Hex; the IP hero uses 24/32. IPs and IPv6 wrap without dropping address content. Header field values and Hex support text selection. Icon actions have descriptive accessibility labels and Material touch targets.

The spacing unit is 4 dp: 16 dp page and card padding, 16 dp between sections, 12 dp within cards, 8 dp between chips. Rounded Material surfaces use restrained elevation. Single scrolling screen columns avoid competing gestures; horizontally scrolling chips prevent truncation on small screens. The Hex pane has its own bounded viewport for large packets and a horizontal ASCII reveal.

## Interaction

- The persistent capture controls identify the source and expose Start/Stop in every tab. PCAP import and export appear in the app menu and packet workspace.
- The sticky layer selector is a multi-select display control, independent of packet query filters. `전체` selects every layer; individual layers can all be disabled to show metadata only. Packet rows reveal MAC only for L2, IP only for L3, ports/flags only for L4 and application summaries only for L7. List and detail selections are independently controlled by the state contract.
- L2 absence in live VPN is explained only when L2 is selected. Missing headers in imported captures are reported honestly. The detail sheet shows structured fields, active TCP flags, complete HTTP headers and byte-level layer tinting.
- The dashboard makes primary local IPv4 prominent, keeps IPv6 and public addresses separately labeled, and offers independent copy actions and one refresh. Public IP loading, absence and failure are visible. Simultaneously active networks distinguish the default route from validated internet access. Link estimates are labeled as estimates, not throughput.
- Traffic uses three timestamp-positioned lines, a common pps scale, KB/s readout, event rules, a legend and event timestamps. No capture produces an explanatory empty state. Transition history is newest first with actual route and IP changes.
- Permission requests are user initiated. Essential consent/notification items precede optional Wi-Fi, phone and battery details; each states the feature unlocked and current status. Permanent denial directs the user to settings. VPN consent remains an Android system flow. A compact banner links capture blockers to the center without blocking simulation or PCAP inspection.

`NetPulseTheme(darkTheme = false)` enables the explicit light scheme. Dynamic wallpaper colors are intentionally avoided so protocol and network semantics stay stable.

## Implementation inventory and verification

Created under `app/src/main/java/com/netpulse/mobile/ui/`:

- `theme/Color.kt`, `theme/Type.kt`, `theme/Theme.kt`
- `components/LayerSelectorBar.kt`, `components/TrafficFlowChart.kt`, `components/PacketCard.kt`, `components/HexDumpView.kt`, `components/PermissionBanner.kt`
- `screens/NetPulseRootScreen.kt`, `screens/NetworkDashboardScreen.kt`, `screens/PacketFlowScreen.kt`, `screens/PacketDetailSheet.kt`, `screens/PermissionCenterScreen.kt`, `screens/UiPrimitives.kt`

On 2026-12-24, all presentation files were compiled with the actual `MainUiState.kt`, `CaptureActions.kt`, `PacketModels.kt`, and `HexDumpFormatter.kt` using Kotlin 2.1.0, the Compose compiler plugin 2.1.0, Compose Android 1.7.6, and Material 3 Android 1.3.1 (the configured BOM versions). Compilation exited 0 with no diagnostics and produced `C:/Users/jhrhee/AppData/Local/Temp/netpulse-ui-verify/ui.jar`. This checks actual Compose API and shared-model references; it is a standalone JVM compilation against Android API stubs, not a full Android APK build or device rendering test. The workspace did not contain a Gradle runner or Android SDK at verification time. No state, core, platform, data, manifest, activity or Gradle source was changed by this presentation implementation.
