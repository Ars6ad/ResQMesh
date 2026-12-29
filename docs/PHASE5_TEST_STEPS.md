# Phase 5 Manual Test Steps — Control-Room Dashboard (Synthetic Test Data Only)

> **TEST DATA ONLY:** The Phase 5 dashboard decrypts SOS payloads and signs alerts/ACKs inside a browser Web Worker (`libsodium-wrappers`). Never use real victim data or production keys in the browser. Private keys are held in worker RAM only and are **never committed** to the repo or sent to the backend.

---

## 1. Run automated dashboard checks

```powershell
Set-Location C:\PROJECTS\ResQmesh\dashboard
npm install
npm test
npm run build
```

What this verifies:
- `protocol.test.ts`: strict Canonical CBOR codec, cross-language `protocol/vectors/phase3_vectors.json` decryption + inner Ed25519 signature verification, mutated `hop_limit`/`pow_nonce` dedup hash stability, wrong-clock SOS acceptance, bad PoW / wrong key / forged control / `PRACTICE` frame rejection, and signed `ALERT`/`ACK` round-trip.
- `triage.test.ts`: deterministic rule-based priority scoring & plain-word reasons, never auto-dismissing `SAFE`/`CANCEL`, staff priority override, duplicate suggestions, and hostile XSS text treated as plain data.
- `security.test.ts`: zero `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `localStorage`/`sessionStorage`/`indexedDB`, or hardcoded private test seeds in `dashboard/src/`.

---

## 2. Run the dashboard against the Phase 4 backend

### Terminal 1 — Start backend (SQLite local dev)

```powershell
Set-Location C:\PROJECTS\ResQmesh\backend
$env:DATABASE_URL = "sqlite:///./resqmesh_dev.db"
$env:SECURE_COOKIES = "false"   # plain HTTP localhost dev ONLY
$env:ROOT_ED25519_PUB_HEX = "6834e3f45e1cc68b4475b74e8be3a7f5d5e1036ad6fc50b290b5db6c1a2e2071"
$env:SEED_ADMIN_EMAIL = "admin@resqmesh.local"
$env:SEED_ADMIN_PASSWORD = "ReplaceWithLocalSyntheticPassword!123"

.venv\Scripts\alembic.exe upgrade head
.venv\Scripts\python.exe scripts\seed_synthetic.py
.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

### Terminal 2 — Start Vite dev server (same-origin `/api` proxy)

```powershell
Set-Location C:\PROJECTS\ResQmesh\dashboard
npm run dev
```

Open `http://localhost:5173`. (Vite proxies `/api` to `http://127.0.0.1:8000` so `SameSite=Strict` cookies work same-origin.)

---

## 3. Manual end-to-end checks

1. **Unauthenticated gate:** Confirm the login screen appears immediately and no SOS data is visible.
2. **Sign in:** Use `admin@resqmesh.local` and your `SEED_ADMIN_PASSWORD`.
3. **Upload a synthetic SOS ciphertext** (in a third terminal, using the public test vector):
   ```powershell
   $b64 = [Convert]::ToBase64String([byte[]]((Get-Content C:\PROJECTS\ResQmesh\protocol\vectors\phase3_vectors.json | ConvertFrom-Json).sos.frame_hex -replace '(..)','0x$1,' -replace ',$' -split ','))
   Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/gateway/upload -ContentType 'application/json' -Body (@{ frames_b64 = @($b64) } | ConvertTo-Json)
   ```
4. **Unlock synthetic keys in Web Worker RAM** (values from `protocol/vectors/phase3_vectors.json` / `protocol/generate_vectors.py` — do **not** commit them anywhere inside `dashboard/`):
   - Paste `district_enc_x25519_priv` into **Unlock Decrypt** → SOS decrypts to `"Water rising near school — मदद / సహాయం"`, headcount `4`, `CRITICAL` priority with reasons, and plots on the Leaflet map.
   - Paste the 32-byte synthetic `district_sign_seed` (matching `COASTAL-EAST` in `seed_synthetic.py`) into **Unlock Sign**.
5. **Send Signed ACK:** Select the SOS → click **Sign & Publish ACK (Received)** → confirm backend returns `seq #1`.
6. **Compose & Sign Alert:** Open **Alerts** → fill Title & Body → click **Preview Alert Before Signing** → check the confirmation box → click **Sign & Publish Alert**.
7. **Verify Downlink Queue:**
   ```powershell
   curl.exe "http://127.0.0.1:8000/api/v1/gateway/downlink?cursor=0&limit=10"
   ```
   Confirm both signed `ControlFrame`s (`ALERT` and `ACK`) appear.
8. **Health & Users:** Open **Health** → verify `sos_total`, counters, and district staff account list (`DISTRICT_ADMIN` only).
9. **Lock & Wipe Keys / Sign Out:** Click **Lock & Wipe Keys** → confirm SOS returns to `Encrypted SOS (unlock key to read)` → click **Sign Out**.
