# Phase 2 Manual Phone Test Steps

> **Important:** Phase 2 messages are still **unencrypted test packets** (crypto, signatures, and PoW land in Phase 3). Do **not** use for real emergencies. Call **112** when reachable.
>
> **Important:** Install the **debug APK** (`app-debug.apk`) for Tests 1–5 because the peer blocklist and metrics-export panel exist **only** in debug builds (excluded from release builds).

---

## Test Summary (How Many Phones Each Test Needs)

| Test | What It Verifies | Phones Needed |
|---|---|---|
| **T1 — Offline 2-phone Emergency Mode (screen off)** | `connectedDevice` FGS keeps syncing with screen off + transport `RECEIVED_OK` receipt updates `Saved` → `Handed to a nearby phone` | **2 phones** |
| **T2 — 3-hop relay (`A → B → C → D`)** | Store-and-forward across exactly 3 hops using debug peer blocklist; `D` stores at `hop_limit = 0` and stops forwarding | **4 phones** |
| **T3 — Wrong-clock SOS tolerance** | Packet stamped `1970-01-02` is **not** dropped; relayed and badged `[CLOCK SKEW]` | **2–4 phones** |
| **T4 — `relay_id` rotation** | `endpointName` rotates automatically (or via `Rotate ID`) and links re-establish | **2 phones** |
| **T5 — Reboot recovery** | `BOOT_COMPLETED` resumes `connectedDevice` FGS (or shows tap-to-resume notification if OEM/permissions block it) | **1 phone** |
| **T6 — Battery & delivery measurement** | Real delivery rate (%), hop delay (s), and battery drain (%/hr) exported via CSV/JSON | **4 phones** (for 3-hop run) |

---

## Setup (All Tests)

1. Install `android/app/build/outputs/apk/debug/app-debug.apk` on each phone (`adb -s <SERIAL> install -r ...`).
2. On every phone: **Airplane Mode ON**, **Bluetooth ON**, **Wi-Fi ON** (not connected to any router/internet).
3. Open **ResQMesh** → tap **Grant Permissions** (allow Bluetooth, Nearby Wi-Fi, and Notifications). On Android ≤ 12 also keep Location ON.
4. *(Optional clean slate)* In the **DEBUG ONLY** panel, tap **Clear DB** and set **Role** to `A`, `B`, `C`, or `D`.

---

## T1 — Screen-Off Foreground Service & Receipt (2 phones: A, B)

1. On **A** and **B**, tap **Start Emergency Mode**. Confirm the persistent notification `"ResQMesh Emergency Mode active"` appears.
2. Lock **B**'s screen (wait 30 s).
3. On **A**, type `Screen-off test` (`Hop limit: 3`) and tap **Save & Queue**.
4. Wait ~15–30 s, then unlock **B**.
5. **Pass:** **B** shows `RELAY • Screen-off test • hop_limit=2`; **A** updates the message status from `Saved on this phone` to `Handed to a nearby phone`.

---

## T2 — 3 Hops on 4 Phones (`A → B → C → D`) (4 phones)

1. On all 4 phones, toggle **Pause relay_id auto-rotation** **ON** *(only so blocklist prefixes stay fixed during this room test)* and tap **Start Emergency Mode**.
2. Wait ~15 s until each phone lists the other 3 `relay_id`s in **Recently seen relay_ids**. Note the 8-hex prefix of each role (`A`, `B`, `C`, `D`).
3. Tap the peer chips to block so only adjacent links are allowed:
   - **A:** block **C** and **D** *(connects only to B)*
   - **B:** block **D** *(connects to A, C)*
   - **C:** block **A** *(connects to B, D)*
   - **D:** block **A** and **B** *(connects only to C)*
   - *(Tip: toggle Pause Relay → Start Emergency Mode if an unwanted link was already open before you blocked it.)*
4. Lock screens on **B** and **C** (optional: also **D**).
5. On **A**, send 10–20 numbered test messages (`m01`..`m20`) with **`Hop limit: 3`**.
6. Wait 1–2 minutes, then inspect all 4 phones:
   - **B:** `hop_limit=2`, `hopStep:1`
   - **C:** `hop_limit=1`, `hopStep:2`
   - **D:** `Terminal hop (stored, will NOT forward)`, `hopStep:3`

---

## T3 — Wrong-Clock Tolerance (2 phones min, or inside T2 on 4 phones)

1. On **A**, tap **Test 1970 Clock** in the debug panel.
2. **Pass:** **B** (and **C**, **D** in T2) **do not drop** the packet — they store/forward it with the orange `[CLOCK SKEW]` badge.

---

## T4 — `relay_id` Rotation (2 phones)

1. Turn **Pause relay_id auto-rotation** **OFF** on **A** and **B**.
2. Record `A`'s `relay_id`, tap **Rotate ID** (or wait ~12–18 min for automatic jittered rotation).
3. **Pass:** `relay_id` changes to a new 16-hex value, peers reconnect, and a newly queued message still arrives.

---

## T5 — Reboot Recovery (1 phone)

1. With Emergency Mode **ACTIVE** (do not tap Pause Relay), reboot the phone and unlock it.
2. Wait ~30–60 s.
3. **Pass:** Either the `"ResQMesh Emergency Mode active"` notification resumes automatically, **or** (if OEM autostart / revoked perms blocked it) `"Tap to resume ResQMesh Emergency Mode"` appears — no crash.

---

## T6 — Measuring Delivery Rate, Delay & Battery Use (4 phones)

1. Leave all 4 phones running Emergency Mode (screen off) during the **T2** run (keep unplugged, ideally for **≥ 60 minutes** for a meaningful battery %/hour number).
2. At the end, tap **Export CSV** on each phone (share/save the 4 files off the phones).
3. Compute real numbers (record exact phone models, Android versions, Play Services yes/no, distance, and duration):
   - **Delivery rate (%):** `(unique CREATED dedup_hashes on A also appearing as RECEIVED on D) / (total CREATED on A) × 100`.
   - **End-to-end delay (s):** `(D RECEIVED timestamp_ms − A CREATED timestamp_ms) / 1000` *(sync clocks via NTP before going offline, or note approximate clock offset!)*.
   - **Battery use (%/hr):** `(start battery_pct − end battery_pct) / elapsed_hours` from the `BATTERY_SAMPLE` rows.
