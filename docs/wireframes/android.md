# Android App Wireframes (Low-Fidelity)

Design principles: large touch targets (≥ 48 dp, SOS hold target ≥ 120 dp), clear icons + short words, screen-reader (`contentDescription`) support, honest best-effort wording, persistent `112` button, no blocking login/CAPTCHA. Language picker supports `en`, `hi`, `te`, `ta`, `or` (MVP populates English first; translations flagged `needs-human-review`).

---

## Navigation Flow

```mermaid
flowchart TD
  H["Home / SOS Screen"] --> P["Permissions Rationale"]
  H --> C["Hold-to-Send (Cancel Window)"]
  C --> S["SOS Status Ladder"]
  H --> I["Verified Alert Inbox"]
  H --> SAFE["I Am Safe (Roadmap polish)"]
  H --> SET["Settings / Language / Practice Mode"]
  H --> DBG["Debug Metrics & Peer Blocklist\n(DEBUG BUILDS ONLY)"]
```

---

## 1. Home & Hold-to-Send SOS

```text
+---------------------------------------+
| [CALL 112]            [Alerts (2)] [≡]|
| [!] Best-effort: needs nearby phones  |
|     & internet. Not guaranteed.       |
+---------------------------------------+
| [PRACTICE MODE BANNER — if active!]   |  <-- Hidden in LIVE mode
+---------------------------------------+
|  Emergency Mode: [ON]  Relay: Active  |
|  Battery: 62%  |  Peers seen: 1       |
+---------------------------------------+
|  Type: [Trapped][Medical][Flood][More]|
|  Injury: [None] [Minor] [Severe] [?]  |
|  People:  [ - ]  2  [ + ]             |
|  Location: ±18 m • 12s ago  (or No fix|
|            — SOS still works!)        |
|  Optional note (max 500 chars):       |
|  [_______________________________]    |
|                                       |
|          ((  HOLD 3s  ))              |
|          ((  SEND SOS ))              |
|                                       |
|           [ I AM SAFE ]               |  <-- Roadmap polish
+---------------------------------------+
```

After holding 3 s → **5-second cancel window** overlay:
`Sending in 4s… [ CANCEL ]` (vibrates once; still creates only after countdown finishes).

---

## 2. SOS Status Ladder (Honest Wording)

```text
+---------------------------------------+
| <- My SOS                 [CALL 112]  |
| [!] Do NOT assume help is dispatched  |
|     until a signed control-room ACK   |
|     appears below.                    |
+---------------------------------------+
|  [✓] 1. Saved on this phone           |
|  [✓] 2. Handed to a nearby phone      |
|         (not proof of delivery)       |
|  [ ] 3. Received by control room      |  <-- Requires signed ACK (status=3)
|  [ ] 4. Team assigned     (Roadmap)   |  <-- Requires signed ACK (status=4)
|  [ ] 5. Resolved          (Roadmap)   |  <-- Requires signed ACK (status=5)
+---------------------------------------+
|  [Edit SOS]   [Cancel SOS] (Roadmap)  |  <-- Sends signed update (new msg_id)
+---------------------------------------+
```

---

## 3. Verified Alert Inbox

```text
+---------------------------------------+
| <- Verified Alerts        [CALL 112]  |
| Only signature-verified alerts shown. |
+---------------------------------------+
| [CRITICAL] Cyclone Landfall — 2h      |
| District: Coastal-East • Verified ✓   |
| Move away from low-lying areas...     |
+---------------------------------------+
| [WARNING] Floodwater Rising           |
| District: Coastal-East • Verified ✓   |
| Shelter open at Block B School...     |
+---------------------------------------+
```

Unverified, expired/superseded, revoked-key, or wrong-`domain_tag` alerts are **never** displayed.

---

## 4. Permission Rationale & Denied States

- **Nearby Bluetooth/Wi-Fi screen:** Plain-language reason (*"Lets nearby phones pass encrypted SOS without internet. Does not read your name or contacts."*).
  - If denied: banner *"Relay paused — SOS can still be saved locally and you can call 112."* + `[Open Settings]`.
- **Location screen:** Separate from Nearby (`neverForLocation` on API 31+).
  - If denied: *"SOS will still send without GPS. Add a landmark in the optional note."*
- **Notifications screen (API 33+):** Explains Emergency Mode persistent indicator & critical alerts.
- **Persistent Emergency Mode Notification:** *"ResQMesh Emergency Mode active — relaying encrypted messages. Tap to open."* with `[Pause Relay]` action button.

---

## 5. Debug-Only Measurement & Peer Blocklist Screen (Excluded From Release)

```text
+---------------------------------------+
| [DEBUG ONLY — NOT IN RELEASE BUILD]   |
| Device Role: [A: Sender][B][C][D: GW] |
| Peer Blocklist (force 3 hops in room):|
|   [x] Block C   [x] Block D           |
| Active relay_id: 9f4c2a10e8b31d02     |
| Rotates in: 11m 42s                   |
| Queue: SOS 14 | Ctrl 3 | Own 1        |
| Metrics: Sent 20 | Acked 18 | Del 90% |
|          Avg delay 8.4s | -2.1%/hr    |
| [Export CSV/JSON]   [Inject Test SOS] |
+---------------------------------------+
```
*(Numbers above are illustrative layout placeholders only, not real measurements.)*
