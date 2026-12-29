# Phase 1 Manual Phone Test Steps

> **Goal:** Verify that **two physical Android phones** can discover each other, connect over Google Nearby Connections (`P2P_CLUSTER`), and exchange a test message with **no internet**.
>
> **Important:** Phase 1 messages are **unencrypted test messages only**. Do **not** use for real emergencies. Always call **112** when reachable.

---

## Prerequisites

- **2 physical Android phones** (Android 7.0 / API 24+, **with Google Play Services**). Nearby Connections does not work reliably on emulators or GMS-less phones.
- USB debugging enabled on both phones (or transfer the debug APK manually).
- Fill in your test phone details (model, Android version, Google Play Services yes/no) when reporting results.

---

## 1. Install the Debug APK on Both Phones

From `c:\PROJECTS\ResQmesh\android`:

```powershell
# Build debug APK (or run in Android Studio: Build -> Build APK(s))
.\gradlew.bat assembleDebug

# Confirm both phones are listed
& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" devices

# Install onto each connected phone (replace <SERIAL> with each device ID)
& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" -s <SERIAL_1> install -r app\build\outputs\apk\debug\app-debug.apk
& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" -s <SERIAL_2> install -r app\build\outputs\apk\debug\app-debug.apk
```

---

## 2. Disconnect From Internet (Real Offline Test)

On **both** phones:
1. Turn **Airplane Mode ON**.
2. Turn **Bluetooth ON**.
3. Turn **Wi-Fi ON** (leave disconnected from any router/internet — confirm browser cannot load any page).
4. Keep both phones **unlocked** with ResQMesh visible on screen (background Foreground Service comes in Phase 2).
5. Place phones ~1–2 m apart initially.

*(On Android ≤ 12, confirm Location toggle is also ON — older OS versions gate Bluetooth/Nearby scanning behind it.)*

---

## 3. Run the Exchange

1. Open **ResQMesh** on **both** phones.
2. Verify the yellow **Phase 1 test link** banner and red **CALL 112** button are visible.
3. Tap **Grant Permissions** on both phones and allow Bluetooth/Nearby Wi-Fi prompts.
   - *(Negative check first, optional):* Deny once on Phone A and verify the app shows the denied banner + **Open Settings** button without crashing; then grant.
4. Tap **Start Link** on **both** phones.
5. Wait up to **15–30 seconds**. Confirm:
   - Both phones show a different 16-hex **Local relay ID**.
   - Both phones transition to **`Connected peers: 1`** and display the other phone's `relay_id`.
6. On **Phone A**, type `Test A to B — मदद` (tests ASCII + UTF-8 Indic text) and tap **Send**.
   - Phone A shows `SENT • ... • Sent to 1 peer(s)`.
   - Phone B shows `RECEIVED • ...` with the exact same `id:` prefix, byte count, and text.
7. On **Phone B**, reply `Reply B to A` and tap **Send**.
   - Phone A receives it with matching `id:` prefix and byte count.
8. Tap **Stop Link** on both phones → confirm `Connected peers: 0` and `Status: Stopped`.

---

## 4. What to Report Back (Before Approving Phase 2)

Please send back:
1. Phone models, Android versions, and Play Services status (Phones 1–4 if ready).
2. Time taken from tapping **Start Link** to `Connected peers: 1` (rough seconds).
3. Did **A → B** and **B → A** both arrive cleanly (including Indic UTF-8 text)?
4. Any errors shown on screen, permission quirks, disconnects, or `adb logcat -s NearbyCluster` output if something failed.
5. Optional: tap **CALL 112** once and confirm it opens the dialer with `112` (do **not** place a call).
