/// <reference lib="webworker" />
/**
 * Dedicated Web Worker for browser-side decryption and signing (Phase 5 MVP — TEST DATA ONLY).
 *
 * Security boundaries:
 * - Holds X25519 decryption private key and Ed25519 signing seed ONLY in worker RAM.
 * - Never writes keys to localStorage, sessionStorage, IndexedDB, cookies, or logs.
 * - Never returns private key bytes to the main UI thread.
 * - Lock overwrites Uint8Array buffers with zeros before dropping references.
 * - In Roadmap R1, this moves out of the browser into a local Python daemon / HSM.
 */

import sodium from "libsodium-wrappers";
import {
  DOMAIN_LIVE,
  base64ToBytes,
  buildSignedAckFrame,
  buildSignedAlertFrame,
  bytesToHex,
  deriveKeyId,
  hexToBytes,
  openAndVerifySosInner,
  parseAndVerifySosFrame,
} from "../protocol/frames.ts";
import type { AckDraft, AlertDraft, DecryptedSosPayload, KeyStatus } from "../types.ts";

let encPub: Uint8Array | null = null;
let encPriv: Uint8Array | null = null;
let encKeyIdHex: string | null = null;

let signSeed: Uint8Array | null = null;
let signKeyIdHex: string | null = null;

function wipe(buf: Uint8Array | null): null {
  if (buf) buf.fill(0);
  return null;
}

function currentStatus(): KeyStatus {
  return {
    decryptionUnlocked: Boolean(encPub && encPriv && encKeyIdHex),
    encKeyIdHex,
    signingUnlocked: Boolean(signSeed && signKeyIdHex),
    signKeyIdHex,
  };
}

export type WorkerRequest =
  | { id: number; op: "unlock_decryption"; privHex: string }
  | { id: number; op: "unlock_signing"; seedHex: string }
  | { id: number; op: "lock_all" }
  | { id: number; op: "status" }
  | {
      id: number;
      op: "decrypt_batch";
      items: Array<{ id: string; frameB64: string }>;
      minPowBits: number;
    }
  | { id: number; op: "sign_alert"; draft: AlertDraft }
  | { id: number; op: "sign_ack"; draft: AckDraft };

export type WorkerDecryptOutcome =
  | { id: string; ok: true; payload: DecryptedSosPayload }
  | { id: string; ok: false; locked?: boolean; error: string };

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  try {
    await sodium.ready;
    switch (req.op) {
      case "unlock_decryption": {
        const priv = hexToBytes(req.privHex);
        if (priv.length !== 32) throw new Error("X25519 private key must be 32 bytes (64 hex chars)");
        encPriv = wipe(encPriv);
        encPub = wipe(encPub);
        encPriv = priv;
        encPub = sodium.crypto_scalarmult_base(priv);
        encKeyIdHex = bytesToHex(deriveKeyId(sodium, encPub));
        self.postMessage({ id: req.id, ok: true, result: currentStatus() });
        return;
      }
      case "unlock_signing": {
        const seed = hexToBytes(req.seedHex);
        if (seed.length !== 32) throw new Error("Ed25519 signing seed must be 32 bytes (64 hex chars)");
        const kp = sodium.crypto_sign_seed_keypair(seed);
        kp.privateKey.fill(0);
        signSeed = wipe(signSeed);
        signSeed = seed;
        signKeyIdHex = bytesToHex(deriveKeyId(sodium, kp.publicKey));
        self.postMessage({ id: req.id, ok: true, result: currentStatus() });
        return;
      }
      case "lock_all": {
        encPriv = wipe(encPriv);
        encPub = wipe(encPub);
        signSeed = wipe(signSeed);
        encKeyIdHex = null;
        signKeyIdHex = null;
        self.postMessage({ id: req.id, ok: true, result: currentStatus() });
        return;
      }
      case "status": {
        self.postMessage({ id: req.id, ok: true, result: currentStatus() });
        return;
      }
      case "decrypt_batch": {
        const results: WorkerDecryptOutcome[] = req.items.map((item) => {
          if (!encPub || !encPriv) {
            return { id: item.id, ok: false, locked: true, error: "Decryption key is locked" };
          }
          try {
            const raw = base64ToBytes(item.frameB64);
            const parsed = parseAndVerifySosFrame(sodium, raw, DOMAIN_LIVE, req.minPowBits);
            const payload = openAndVerifySosInner(sodium, parsed, encPub, encPriv);
            return { id: item.id, ok: true, payload };
          } catch (err) {
            return {
              id: item.id,
              ok: false,
              error: err instanceof Error ? err.message : "Decryption failed",
            };
          }
        });
        self.postMessage({ id: req.id, ok: true, result: results });
        return;
      }
      case "sign_alert": {
        if (!signSeed) throw new Error("Signing key is locked");
        const signed = buildSignedAlertFrame(sodium, req.draft, signSeed);
        self.postMessage({
          id: req.id,
          ok: true,
          result: {
            frameB64: signed.frameB64,
            dedupHashHex: signed.dedupHashHex,
            keyIdHex: signed.keyIdHex,
          },
        });
        return;
      }
      case "sign_ack": {
        if (!signSeed) throw new Error("Signing key is locked");
        const signed = buildSignedAckFrame(sodium, req.draft, signSeed);
        self.postMessage({
          id: req.id,
          ok: true,
          result: {
            frameB64: signed.frameB64,
            dedupHashHex: signed.dedupHashHex,
            keyIdHex: signed.keyIdHex,
          },
        });
        return;
      }
    }
  } catch (err) {
    self.postMessage({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : "Crypto worker error",
    });
  }
};
