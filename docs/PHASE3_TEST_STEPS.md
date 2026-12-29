# Phase 3 Manual Two-Phone Test Steps

> **Goal:** Confirm real encrypted `SOSFrame` sealing, PoW verification, signed `ALERT`/`ACK` verification, rejection of forgeries/bad-PoW/`PRACTICE`-on-`LIVE`, hold-to-send + cancel window, status ladder, and Practice Mode isolation on **two physical Android phones** (no internet).
>
> **Important:** Uses synthetic TEST-ONLY keys (public keys in `PinnedTestPublicKeys`, synthetic test signer in **debug builds only**). Do **not** use for real emergencies. Call **112** when reachable.

---

## Setup (2 physical Android phones: A, B)

1. Install `android/app/build/outputs/apk/debug/app-debug.apk` on **A** and **B**.
2. On both: **Airplane Mode ON**, **Bluetooth ON**, **Wi-Fi ON** (no router/internet).
3. Open **ResQMesh** → grant Bluetooth, Nearby Wi-Fi, and Notification permissions (Location optional — try denying on one phone to prove SOS still works with `"No GPS fix — SOS still works"`).
4. Tap **Start Emergency Mode** on both phones (leave **Practice Mode** OFF). Confirm both connect (`1 peer(s)`).

---

## Checks

1. **Best-effort & `112`:** Confirm yellow best-effort banner and red **CALL 112** button are visible; tapping **CALL 112** opens the dialer pre-filled with `112` (do not call).
2. **Hold-to-send cancel window:** Hold the red circle for 3 s → when `"Sending encrypted SOS in 5s…"` appears, tap **CANCEL** → confirm **no** SOS is created.
3. **Encrypted SOS A → B:** Pick Type/Injury/Headcount + optional note → hold 3 s → let countdown finish:
   - **A** shows `Saved locally (... PoW X ms)` (record real `PoW ms`!) and step `1. Saved` → `2. Handed to a nearby phone`.
   - **B** (Relay tab) shows `Encrypted SOS (unreadable by relays)` — confirm **B cannot see A's text or location!**
   - Confirm status stays at step `2` (does **NOT** jump to `3` without a signed ACK).
4. **Verified Alert Inbox (A → B):** On **A** → **Relay** tab → DEBUG panel → tap **Valid Alert**.
   - **B** → **Alerts** tab shows `[CRITICAL] [LIVE TEST] Cyclone Warning #1 • Verified ✓`.
5. **Signed ACK (local status ladder jump `2 → 3`):** On **A** → **Relay** tab → tap **Valid ACK** → **SOS** tab confirms step `3. Received by control room (signed ACK)` lights up!
6. **Forgery / PoW / Domain-Isolation rejections (on A or B, Relay tab):**
   - Tap **Forged Alert** → confirm `badSig` increments by `1`, and **no** alert appears in **Alerts**.
   - Tap **Practice->Live** → confirm `badDom` increments by `1`, and **no** alert appears in **Alerts**.
   - Tap **Bad PoW SOS** → confirm `badPow` increments by `1`, and relay queue does **not** add it.
   - Tap **1970 Clock SOS** → confirm peers **do not drop** it and show `[CLOCK SKEW]`.
7. **Practice Mode isolation:** Toggle **Practice Mode ON** on **A** (leave **B** on **LIVE**).
   - Confirm the purple `PRACTICE MODE ACTIVE` banner appears and **A** disconnects from **B** (separate Nearby `SERVICE_ID`).
   - Send a Practice SOS on **A** → switch back to **LIVE** → confirm it is **not** in the LIVE SOS list or relay queue!

Report back: real `PoW ms` on your phones, `HW Keystore: true/false`, whether all 7 checks passed, and any errors (`adb logcat -s NearbyCluster`).
