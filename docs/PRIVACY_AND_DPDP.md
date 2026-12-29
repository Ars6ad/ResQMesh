# Privacy, Data Minimization & India DPDP Act / Rules 2025 Review

> **Disclaimer:** This document is engineering guidance, **not legal advice**. Any real-world deployment requires formal review by qualified Indian legal counsel. All development, tests, and demos use **synthetic data only**.

---

## 1. Current Regulatory Context (Verified 2026-12-29)

- **Digital Personal Data Protection (DPDP) Act, 2023** and the **DPDP Rules, 2025 (G.S.R. 846(E))**, notified **November 13–14, 2025**.
- Staggered enforcement timeline:
  - **Nov 13, 2025:** Data Protection Board of India (DPBI) framework & definitions.
  - **Nov 13, 2026:** Consent Manager registration & framework.
  - **May 13, 2027:** Core compliance obligations — itemized privacy notices, consent & withdrawal, reasonable security safeguards, **72-hour data breach notification**, data principal rights, erasure/retention, children's data, cross-border transfers, penalties.
- **Emergency & disaster legitimate uses (DPDP Act §7):**
  - **Section 7(f):** Responding to a medical emergency involving a threat to life or immediate threat to health.
  - **Section 7(h):** Ensuring safety or providing assistance/services during any *disaster* (as defined in Disaster Management Act, 2005 §2(d)) or breakdown of public order.
  - **Important:** Relying on §7(f)/(h) bypasses the *consent* requirement during an active emergency, **not** general duties such as reasonable security safeguards, breach notification, purpose limitation, or retention/erasure.

---

## 2. Data Minimization Inventory

| Data Item | Collected? | Where Visible | Purpose | Default Retention (Policy Draft) |
|---|---|---|---|---|
| Name, phone number, email, Aadhaar | **No** | Never collected | Not needed to rescue a location | N/A |
| GPS lat/lon + accuracy + age | Optional | Inside sealed SOS only | Direct rescuers | Active incident + 30 days post-resolution *(needs legal review)* |
| Injury level, headcount, SOS type, optional text | Yes / Optional | Inside sealed SOS only | Triage & rescue planning | Active incident + 30 days post-resolution *(needs legal review)* |
| `device_pubkey` (Ed25519) | Yes | Inside sealed SOS only | Authenticate edits/cancels | Deleted with incident *(or per key rotation)* |
| `ack_token` (random 128-bit) | Yes | Sealed SOS & signed `ACK` | Unlinkable delivery receipt | Expires with incident/ACK |
| Outer `SOSFrame` (`key_id`, `msg_id`, rounded `created_at`/`expires_at`) | Yes | Relays + Backend Postgres | Dedup, routing, retention | Relays: max 72 h from `local_received_at`. Backend: 30 days post-resolution. |
| Rotating `relay_id` | Ephemeral | Local BLE/Wi-Fi adv | Short-lived session pairing | Not stored persistently; rotates every 15 min ± 3 min |
| Staff account & login logs | Yes | Backend Postgres | Auth, RBAC, accountability | Active tenure + 1 year *(verify against DPDP Rules 1-year log rule)* |

---

## 3. Multilingual Consent & Notice Draft (Short Plain-Language Outline)

Shown in the user's selected language (English, Hindi, Telugu, Tamil, Odia — machine translations flagged `needs-human-review`):

- **What ResQMesh sends:** Only your SOS type, injury status, number of people, optional message, and location (if you allow GPS). It does **not** ask for your name or phone number.
- **Who can read it:** Encrypted so only the control room key can open it. Nearby phones carry it without being able to read it.
- **Best-effort warning:** Delivery depends on nearby phones and someone reaching internet. Always try **112** if you can.
- **Practice Mode:** Clearly separated and never sent to real responders.
- **Your choice:** You can turn off Emergency Mode or delete your local history anytime. *(Note: once an SOS leaves your phone, relays may hold encrypted copies up to 72 hours.)*

---

## 4. Items Requiring Qualified Legal Review Before Real Deployment

1. Applicability of **§7(f)/(h)** vs explicit consent for pre-disaster app installation, background relaying, and non-emergency practice usage.
2. **Children's data** (verifiable parental consent under DPDP Act §9 cannot practically run during a cyclone — confirm emergency exemption scope).
3. **Retention conflict:** Confirm minimum **1-year security log retention** (DPDP Rules) vs rapid erasure of victim SOS metadata & ciphertext.
4. **Data Fiduciary / Processor roles:** Clarify responsibility between state disaster authority (NDMA/SDMA/DDMA), app publisher, and cloud host.
5. **Cross-border transfers** (if any cloud CDN/host processes gateway traffic outside India).
6. **72-hour breach reporting workflow** (drafted in Roadmap Runbook).
7. **Consent withdrawal / erasure** mechanics for immutable encrypted packets already replicated across disconnected phones (inherently best-effort until 72 h local expiry).
8. **Human review of translations** (Hindi, Telugu, Tamil, Odia) for legal accuracy and clarity under stress.
