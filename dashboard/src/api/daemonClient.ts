/**
 * Optional client for the local Control-Room Python Daemon (triage/daemon.py on 127.0.0.1:8090).
 * Proxied through Vite `/daemon` in local dev so browser holds ZERO private keys.
 * Daemon token stays in memory ONLY.
 */

import type { AckDraft, AlertDraft, DecryptedSosPayload, KeyStatus } from "../types.ts";

let daemonToken: string | null = null;

export function setDaemonToken(token: string | null): void {
  daemonToken = token?.trim() || null;
}

export function isDaemonConfigured(): boolean {
  return Boolean(daemonToken);
}

async function daemonRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  if (!daemonToken) throw new Error("Daemon token not set");
  const headers = new Headers(init.headers);
  headers.set("X-Daemon-Token", daemonToken);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(`/daemon/v1${path}`, { ...init, headers });
  if (!res.ok) {
    let detail = `Daemon HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      // Keep status only
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export async function daemonUnlock(passphrase: string): Promise<KeyStatus> {
  const res = await daemonRequest<{
    unlocked: boolean;
    enc_key_id_hex: string;
    sign_key_id_hex: string;
  }>("/keys/unlock", {
    method: "POST",
    body: JSON.stringify({ passphrase }),
  });
  return {
    decryptionUnlocked: res.unlocked,
    encKeyIdHex: res.enc_key_id_hex,
    signingUnlocked: res.unlocked,
    signKeyIdHex: res.sign_key_id_hex,
  };
}

export async function daemonLock(): Promise<KeyStatus> {
  await daemonRequest("/keys/lock", { method: "POST" }).catch(() => {});
  return {
    decryptionUnlocked: false,
    encKeyIdHex: null,
    signingUnlocked: false,
    signKeyIdHex: null,
  };
}

interface DaemonDecryptResult {
  ok: boolean;
  error?: string;
  incident_id_hex?: string;
  seq?: number;
  action?: number;
  ack_token_hex?: string;
  sos_type?: number;
  injury?: number;
  headcount?: number;
  text?: string;
  exact_created_at_sec?: number;
  clock_uncertain?: boolean;
  stale_keyset?: boolean;
  device_pubkey_hex?: string;
  location?: { lat: number; lon: number; accuracy_m: number; age_sec: number } | null;
}

export async function daemonDecryptBatch(
  items: Array<{ id: string; frameB64: string }>,
  minPowBits: number,
): Promise<Array<{ id: string; ok: true; payload: DecryptedSosPayload } | { id: string; ok: false; error: string }>> {
  const res = await daemonRequest<{ results: DaemonDecryptResult[] }>("/decrypt", {
    method: "POST",
    body: JSON.stringify({
      frames_b64: items.map((i) => i.frameB64),
      min_pow_bits: minPowBits,
    }),
  });
  return items.map((item, idx) => {
    const r = res.results[idx];
    if (!r || !r.ok) {
      return { id: item.id, ok: false, error: r?.error ?? "Daemon decrypt failed" };
    }
    return {
      id: item.id,
      ok: true,
      payload: {
        incidentIdHex: r.incident_id_hex ?? "",
        seq: r.seq ?? 1,
        action: r.action ?? 1,
        ackTokenHex: r.ack_token_hex ?? "",
        sosTypeCode: r.sos_type ?? 99,
        injuryCode: r.injury ?? 3,
        headcount: r.headcount ?? 1,
        text: r.text ?? "",
        location: r.location
          ? {
              latE7: Math.round(r.location.lat * 1e7),
              lonE7: Math.round(r.location.lon * 1e7),
              lat: r.location.lat,
              lon: r.location.lon,
              accuracyM: r.location.accuracy_m,
              ageSec: r.location.age_sec,
            }
          : null,
        exactCreatedAtSec: r.exact_created_at_sec ?? 0,
        clockUncertain: Boolean(r.clock_uncertain),
        staleKeyset: Boolean(r.stale_keyset),
        devicePubkeyHex: r.device_pubkey_hex ?? "",
      },
    };
  });
}

export async function daemonSignAlert(
  draft: AlertDraft,
): Promise<{ frameB64: string; dedupHashHex: string; keyIdHex: string }> {
  const res = await daemonRequest<{ frame_b64: string; dedup_hash: string; key_id_hex: string }>(
    "/sign/alert",
    {
      method: "POST",
      body: JSON.stringify({
        severity: draft.severity,
        district_code: draft.districtCode,
        lang: draft.lang,
        title: draft.title,
        body: draft.body,
        ttl_hours: draft.ttlHours,
        alert_seq: draft.alertSeq,
      }),
    },
  );
  return { frameB64: res.frame_b64, dedupHashHex: res.dedup_hash, keyIdHex: res.key_id_hex };
}

export async function daemonSignAck(
  draft: AckDraft,
): Promise<{ frameB64: string; dedupHashHex: string; keyIdHex: string }> {
  const res = await daemonRequest<{ frame_b64: string; dedup_hash: string; key_id_hex: string }>(
    "/sign/ack",
    {
      method: "POST",
      body: JSON.stringify({
        ack_token_hex: draft.ackTokenHex,
        status: draft.status,
        ack_seq: draft.ackSeq,
        ttl_hours: draft.ttlHours,
        note: draft.note,
      }),
    },
  );
  return { frameB64: res.frame_b64, dedupHashHex: res.dedup_hash, keyIdHex: res.key_id_hex };
}
