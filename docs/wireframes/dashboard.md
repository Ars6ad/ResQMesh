# Control-Room Dashboard Wireframes (Low-Fidelity)

> **24-hour MVP notice:** Browser decrypts **synthetic test data only** via `libsodium-wrappers` Web Worker. No separate daemon, MFA, hash-chained audit log, or team assignment in the 24-hour MVP (marked **[Roadmap]** below).

---

## 1. Main Triage View (Map + Ranked Queue)

```text
+-----------------------------------------------------------------------------+
| ResQMesh Control Room | [SYNTHETIC TEST DATA — BROWSER KEY] | District: CE  |
| Tabs: [Queue & Map] [Alerts] [Health] [Audit (Roadmap)] [Users] [Logout]    |
+---------------------------------+-------------------------------------------+
| FILTERS: [Severity v] [Clock? ] |  +-------------------------------------+  |
| [New] [Acked] [No-fix] [Search] |  |  LEAFLET MAP (configurable tiles)   |  |
|                                 |  |  © OpenStreetMap contributors       |  |
| #1 CRITICAL (score 95)          |  |                                     |  |
|    TRAPPED • Severe • 4 ppl     |  |    ● #1    ● #2                     |  |
|    Reasons: [SEVERE][TRAPPED]   |  |            ● #3                     |  |
|             [4 PEOPLE]          |  |                                     |  |
|    Clock: ok • 4m ago           |  |  [Roadmap: Protomaps .pmtiles]      |  |
|    [Open] [Override Priority]   |  +-------------------------------------+  |
|---------------------------------|                                           |
| #2 HIGH (score 72)              |  Selected Incident Detail (#1)            |
|    FLOOD_WATER • Minor • 6 ppl  |  ---------------------------------------  |
|    Reasons: [FLOOD][6 PEOPLE]   |  Text (escaped hostile input): "..."      |
|    Clock: [!] SENDER CLOCK SKEW |  GPS: 19.8xxx, 85.8xxx (±18 m, 12s old)   |
|    [Open] [Override Priority]   |  Intake received_at: 01:14 UTC (gateway)  |
|---------------------------------|  Sender claimed: 01:09 UTC (rounded)      |
| Possible duplicate? [#2 <-> #7] |  Dedups seen: 1 (sos_dedup_hash: 4a9e...) |
| (Staff review only — never      |  Actions: [Send Signed RECEIVED ACK]      |
|  auto-dismissed!)               |           [Assign Team — Roadmap]         |
|                                 |           [Mark Resolved — Roadmap]       |
+---------------------------------+-------------------------------------------+
```

Rules reflected in UI:
- Every priority shows **explicit reason chips**; staff can **override**; **nothing is auto-dismissed**.
- Sender text is strictly escaped plain text (never rendered as HTML/markdown).
- Clock-skewed SOS packets display `[!] SENDER CLOCK SKEW` and sort/label using gateway `received_at`.

---

## 2. Alert Compose, Preview & Sign

```text
+-------------------------------------------------------+
| Compose Signed Alert (District: Coastal-East)         |
+-------------------------------------------------------+
| Severity:  (o) CRITICAL  ( ) WARNING  ( ) INFO        |
| Language:  [en v]   Expiry: [6 hours v]               |
| Title (<=120 chars): [______________________________] |
| Body (<=1000 chars): [______________________________] |
|                      [______________________________] |
|                                                       |
| [Preview Alert]  --> Shows exact CBOR summary,        |
|                      key_id in header, alert_seq,     |
|                      and expires_at.                  |
|                                                       |
| [Roadmap: Re-authenticate password + MFA to sign]     |
| [ Sign & Queue for Gateways ]                         |
+-------------------------------------------------------+
```

---

## 3. Health, Audit Log & Users

- **Health view:** Connected/recent gateways, last batch upload time, duplicate vs new `sos_dedup_hash` count, unknown-version drops, invalid-PoW drops, clock-suspect SOS count, SSE status.
- **Audit Log `[Roadmap]`:** Append-only hash-chained events (`who`, `when`, `action`, `object_id`, `prev_hash`, `row_hash`, `checkpoint_status`).
- **Users view:** Admin-only staff list, role (`DISPATCHER` / `DISTRICT_ADMIN`), district scope, no public sign-up, disable/revoke session. (`[Roadmap]` MFA enrollment status.)
