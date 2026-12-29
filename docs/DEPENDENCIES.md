# Verified Dependencies, Maintenance Status & Android Permissions

> **Phase 0 status:** Versions listed as **Verified** were checked against official documentation / release registries on **2026-12-29**. Versions marked **Pin at scaffold** will be checked and lockfile-pinned when that module is created in Phase 1+.

---

## 1. Core Libraries (Verified)

| Module | Library | Version | Status / Maintenance | Caveats & Fallback |
|---|---|---|---|---|
| `android/` | `com.goterl:lazysodium-android` | `5.2.0@aar` | Community-maintained (May 2025 release; libsodium `1.0.20`, **16KB page aligned**). | **Requires `minSdk 24+`**. Wrap behind `CryptoProvider` interface; fallback is direct JNI over official libsodium `1.0.20`. |
| `android/` | `net.java.dev.jna:jna` | `5.17.0@aar` | Actively maintained; pairs with lazysodium `5.2.0` for **16KB page alignment**. | Verify `libjnidispatch.so` & `libsodium.so` alignment via APK Analyzer / `readelf` in Phase 3. |
| `android/` | `com.google.android.gms:play-services-nearby` | `19.3.0` | Google-maintained (pinned to `19.3.0` for Kotlin `2.2.10` / AGP `9.0.1`; `19.5.1` ships Kotlin `2.4.0` metadata). | **Requires Google Play Services.** `P2P_CLUSTER` practically caps at ~3–4 concurrent BT links; abstract behind `MeshTransport`. |
| `android/` | `androidx.security:security-crypto` | **DO NOT USE** | **Officially deprecated** (`EncryptedSharedPreferences` / `EncryptedFile`). | Use direct Android Keystore AES-256-GCM wrapping + Jetpack DataStore (+ SQLCipher on Roadmap). |
| `backend/` | `PyNaCl` | `1.6.2` | Maintained (Jan 2026); bundles libsodium `1.0.20-stable` (fixes `CVE-2025-69277`). | **Requires Python 3.9+**. Verify exact wheel availability on target Docker image. |
| `dashboard/` | `libsodium-wrappers` | `0.8.x` line — **pin exact version & SRI/lockfile at scaffold** | Maintained (`crypto_box_seal` included in standard build; `-sumo` not needed). | Verify exact latest npm version & `npm audit` when scaffolding `dashboard/`. |

## 2. Stack Libraries (Pinned at Phase 1 Android Scaffold)

- **Android (`android/` — Phase 1 pinned in `android/gradle/libs.versions.toml`):**
  - Gradle Wrapper `9.2.0`, AGP `9.0.1` (built-in Kotlin `2.2.10`; do **not** apply `org.jetbrains.kotlin.android`), `compileSdk 36.1` (`buildToolsVersion 36.1.0`), `minSdk 24`, `targetSdk 36`, JDK 17 bytecode.
  - Compose BOM `2026.03.00`, `androidx.core:core-ktx:1.18.0`, `androidx.activity:activity-compose:1.13.1`, `androidx.lifecycle:lifecycle-runtime-compose:2.10.0`, `androidx.lifecycle:lifecycle-viewmodel-compose:2.10.0` (pinned to `compileSdk 36.1` / AGP `9.0.1`; `core-ktx:1.20.0` and `lifecycle:2.11.1` require `compileSdk 37` + AGP `9.1.0`).
  - `org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0`, `com.google.android.gms:play-services-nearby:19.3.0`.
  - Phase 2 persistence: `androidx.room:room-runtime:2.8.4`, `androidx.room:room-ktx:2.8.4`, `ksp(androidx.room:room-compiler:2.8.4)` with KSP plugin `2.3.6` (decoupled KSP release with AGP `9.0.1` built-in Kotlin support; `2.2.10-2.0.2` hit `disallowKotlinSourceSets`), plus explicit `androidx.fragment:fragment:1.8.9` (overrides older transitive Fragment pulled by `play-services-nearby:19.3.0`).
  - Phase 3 crypto: `com.goterl:lazysodium-android:5.2.0@aar` + `net.java.dev.jna:jna:5.17.0@aar` (16KB page aligned); test-only `com.goterl:lazysodium-java:5.2.0` + `com.goterl:resource-loader:2.0.2` for JVM vector verification on Windows.
  - Phase 4 gateway sync: `androidx.work:work-runtime-ktx:2.12.0` (released Sept 2026; requires `minSdk 24+`, matching our `minSdk = 24`); HTTP client uses built-in `HttpURLConnection` (no extra HTTP library).
  - Cross-language vector tooling (`protocol/`): `PyNaCl==1.6.2` (Python `3.12` venv), `libsodium-wrappers@0.8.4` (Node `v24.13.0`).
  - Tests: `junit:junit:4.13.2`, `org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0`.
- **Backend (`backend/` — Phase 4 pinned in `backend/requirements.txt`, Python `3.12.10` venv):**
  - `fastapi==0.170.1`, `uvicorn==0.58.0`, `pydantic==2.14.4`, `sqlalchemy==2.0.59`, `alembic==1.20.1`, `psycopg[binary]==3.3.11`, `argon2-cffi==25.1.0`, `PyNaCl==1.6.2`, `httpx==0.29.0`, `pytest==9.2.0`.
  - Docker Compose target: `postgres:16-alpine` (non-root `resqmesh` user in `backend/Dockerfile`). Redis rate limits deferred to Roadmap R1.
  - *(Coming in Phase 5+: React dashboard with `libsodium-wrappers` Web Worker.)*
- **Dashboard (`dashboard/` — Phase 5 pinned in `dashboard/package.json` + `dashboard/package-lock.json`):**
  - Runtime: `react@19.3.1`, `react-dom@19.3.1`, `leaflet@1.9.4` (direct ref wrapper; configurable `VITE_TILE_URL`, OSM attribution), `libsodium-wrappers@0.8.4` (inside ES module Web Worker; self-typed — deprecated `@types/libsodium-wrappers` removed).
  - Dev/Build/Test: `vite@8.4.6`, `@vitejs/plugin-react@6.4.0`, `typescript@7.1.2`, `vitest@5.1.2`, `@types/leaflet@1.9.23`, `@types/node@26.6.12`, `@types/react@19.3.4`, `@types/react-dom@19.3.0`.
  - `npm audit`: 0 vulnerabilities. *(Offline `.pmtiles` / `protomaps-leaflet` deferred to Roadmap R3.)*
- **Security / Quality:** `gitleaks` (CI secret scan), `k6` (Roadmap load tests), Semgrep / Trivy / CycloneDX SBOM (Roadmap).

## 3. Android Permissions & Platform Matrix (API 24–37)

| Permission / Declaration | API Level | Why | Denied / Edge-Case Behaviour |
|---|---|---|---|
| `BLUETOOTH_SCAN` (`neverForLocation`), `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT` | 31+ | Nearby Connections discovery/connect without requiring GPS. | Mesh relay paused; explain clearly; SOS draft still saved locally with `112` button. |
| `NEARBY_WIFI_DEVICES` (`neverForLocation`) | 33+ | Nearby Wi-Fi/LAN discovery without location tie-in. | Fall back / degrade gracefully; explain clearly. |
| `BLUETOOTH`, `BLUETOOTH_ADMIN`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`, `ACCESS_FINE_LOCATION` (maxSdk 32) | ≤ 30 / ≤ 32 | Legacy Nearby Connections prerequisites. | Prompt with rationale; explain BT scan requirement on older Android. |
| `ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION` | All | Attach GPS coordinates (accuracy + age) to user's **own** SOS only. | **Never block SOS.** Send with no-fix flag if denied or unavailable. |
| `POST_NOTIFICATIONS` | 33+ | Show Emergency Mode notification & verified alerts. | FGS still runs on supported versions; warn user alerts may be missed silently. |
| `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_CONNECTED_DEVICE` | 34+ | Explicit `android:foregroundServiceType="connectedDevice"` for mesh relay. | **Never mix `location` or `dataSync` here.** On Android 15+, `connectedDevice` is **not** blocked from `BOOT_COMPLETED`, but still catch `ForegroundServiceStartNotAllowedException` / `SecurityException` and show tap-to-resume notification. |
| `INTERNET` + `ACCESS_NETWORK_STATE` | All (install-time) | Optional Phase 4 gateway sync (`WorkManager` `NetworkType.CONNECTED`). | Disabled (empty URL) by default; `network_security_config.xml` blocks cleartext HTTP in release builds (HTTPS only; loopback/emulator HTTP allowed in debug only). |
| `ACCESS_LOCAL_NETWORK` | 37+ (Android 17+) | Future targetSdk 37 requirement for raw LAN/mDNS sockets. | Re-check `play-services-nearby` requirements before bumping `targetSdk` to 37. |

## 4. Android 16KB Page Size Verification Plan (Phase 3)

1. Run Android Studio **Build → Analyze APK** (or `llvm-readelf -l` on extracted `lib/arm64-v8a/*.so`).
2. Confirm `libsodium.so` and `libjnidispatch.so` show `LOAD` segment alignment `0x4000` (16384 B).
3. Test on a 16KB emulator system image if available.
