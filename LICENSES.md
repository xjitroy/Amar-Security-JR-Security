# Open-Source Dependency & License Inventory

Status: Started in Batch 0 (Rust + Android direct dependencies pinned).

## Rust Direct Dependencies (Cargo.toml)
| Crate | Version | License | Purpose |
|---|---|---|---|
| `serde` | 1.0.215 | MIT OR Apache-2.0 | Serialization |
| `serde_json` | 1.0.133 | MIT OR Apache-2.0 | JSON DTO exchange across JNI & storage |
| `thiserror` | 2.0.9 | MIT OR Apache-2.0 | Typed Rust error enums |
| `jni` | 0.21.1 | MIT OR Apache-2.0 | Safe Rust-to-JVM JNI bindings |
| `rusqlite` | 0.32.1 | MIT | Embedded SQLite (bundled SQLite Public Domain) |
| `sha2` | 0.10.8 | MIT OR Apache-2.0 | SHA-256 integrity & snapshot digests |
| `hex` | 0.4.3 | MIT OR Apache-2.0 | Hex digest formatting |
| `tokio` | 1.42.0 | MIT | Async runtime for local VPN forwarding engine |
| `zip` | 2.2.2 | MIT | Static APK archive inspection |
| `x509-parser` | 0.16.0 | MIT OR Apache-2.0 | APK signing certificate parsing |

## Android Direct Dependencies (gradle/libs.versions.toml)
| Dependency | Version | License | Purpose |
|---|---|---|---|
| Android Gradle Plugin | 8.13.2 | Apache-2.0 | Android build system |
| Kotlin Android / Compose Plugin | 2.2.21 | Apache-2.0 | Kotlin compiler & Compose compiler |
| AndroidX Compose BOM | 2025.08.01 | Apache-2.0 | Material 3 UI |
| AndroidX Activity Compose | 1.11.0 | Apache-2.0 | Compose Activity host |
| AndroidX Lifecycle | 2.9.4 | Apache-2.0 | Lifecycle & ViewModel |
| AndroidX Navigation Compose | 2.9.5 | Apache-2.0 | Navigation |
| KotlinX Coroutines Android | 1.10.2 | Apache-2.0 | Async coroutine dispatchers |
| AndroidX DataStore Preferences | 1.2.0 | Apache-2.0 | Preferences persistence |
| AndroidX WorkManager | 2.10.5 | Apache-2.0 | Deferrable background jobs |
| AndroidX Core KTX | 1.17.0 | Apache-2.0 | Android core extensions |
| AndroidX DocumentFile | 1.1.0 | Apache-2.0 | SAF export/import |
| Shizuku API & Provider (`dev.rikka.shizuku`) | 13.1.5 | MIT | Official non-root ADB/Shizuku IPC |
| JUnit 4 | 4.13.2 | EPL-1.0 | JVM unit testing |
| org.json (test) | 20240303 | JSON License | JVM test JSON assertions |

## VPN Tunnel Native Components (v2.1 Unified Security Engine)

Shipped in `app/src/main/jniLibs/arm64-v8a/` (arm64-v8a only in this
batch; other ABIs report the tunnel core unavailable and keep
Network Monitoring working):

| Component | Artifact | License | Purpose / source |
|---|---|---|---|
| OpenVPN3 core (`openvpn3`) | `libamar_ovpn.so` | SPDX: `MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception` | OpenVPN client core via ClientAPI. Sources: `native-spike/openvpn3/` (git clone of OpenVPN/openvpn3). |
| Amar OpenVPN JNI bridge | (in `libamar_ovpn.so`) | Project code | `native-spike/amar_ovpn_bridge.cpp` — TunBuilder callbacks bridged to the netstack. |
| Mbed TLS 3.6.2 | (static in `libamar_ovpn.so`) | Apache-2.0 | TLS/crypto for OpenVPN3. |
| LZ4 1.10.0 | (static in `libamar_ovpn.so`) | BSD-2-Clause | OpenVPN compression support. |
| fmt 11.1.4 | (header-only in `libamar_ovpn.so`) | MIT | OpenVPN3 formatting dependency. |
| Asio 1.30.2 | (header-only in `libamar_ovpn.so`) | Boost-1.0 | OpenVPN3 async I/O dependency. |
| wireguard-go | `libamar_tunnel.so` | MIT | WireGuard device + `tun/netstack` (gVisor-based userspace stack). |
| gVisor netstack | (in `libamar_tunnel.so`) | Apache-2.0 | Userspace TCP/IP stack + SOCKS5 egress for both tunnel kinds. |
| Go runtime | (in `libamar_tunnel.so`) | BSD-3-Clause | `native-spike/tunnelbridge/` (project code, cgo). |
| Amar tunnel JNI shim | `libamar_tunnel_jni.so` | Project code | `native-spike/amar_tunnel_jni.c`. |

**OpenVPN3 license compliance:** the OpenVPN3 core is dual-licensed
MPL-2.0 OR AGPL-3.0-only (with the OpenSSL exception). This batch is
a personal sideload build for Jit's own phone, which triggers no
distribution obligations. **Before any distribution** (Play Store or
otherwise) the distributor must comply with the chosen license:
under AGPL-3.0 that includes offering the corresponding source of
the combined work to recipients; under MPL-2.0, the MPL-covered
files' source must remain available under MPL-2.0. The build sources
and scripts are preserved in `native-spike/` (`build-deps.sh`,
`build-ovpn.sh`, `build-tunnel.sh`) so the corresponding source can
be produced. The in-app Sources & Licenses card states this plainly.

**Server sources (data, not code):**
- VPN Gate (University of Tsukuba) — public server list API used at
  runtime with attribution in-app. Volunteer relays; the project
  logs connection metadata for 3+ months and relay operators log
  packet headers for 2+ weeks (disclosed in-app; not for banking or
  sensitive use).
- Riseup VPN (LEAP EIP) — anonymous enrollment, CA-fingerprint
  pinning; attribution + donation link in-app per Riseup terms.
  Riseup states it does not log IPs; US jurisdiction, no audit
  (disclosed in-app).
