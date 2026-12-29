/**
 * ResQMesh v1 Wire Frame parser, SOS sealed-box decryption + inner Ed25519 verification,
 * and ControlFrame (ALERT / ACK) signing & verification.
 *
 * Zero Node-only globals (works in browsers, Web Workers, and Vitest).
 */

import type sodium from "libsodium-wrappers";
import type { AckDraft, AlertDraft, DecryptedSosPayload, SosLocation } from "../types.ts";
import { cborDecodeStrict, cborEncode } from "./cbor.ts";

export type SodiumLike = typeof sodium;

export const PROTOCOL_VERSION = 0x01;
export const DOMAIN_LIVE = 0x01;
export const DOMAIN_PRACTICE = 0x02;

export const FRAME_SOS = 0x01;
export const FRAME_ALERT = 0x02;
export const FRAME_ACK = 0x03;
export const FRAME_KEYSET = 0x04;

export const SOS_OVERHEAD = 54;
export const CTRL_OVERHEAD = 78;
export const SEALED_BOX_OVERHEAD = 48;
export const MAX_FRAME_BYTES = 4096;
export const ROUND_BUCKET_SEC = 300;
export const MAX_SOS_TTL_SEC = 7 * 24 * 3600;
export const DEFAULT_CONTROL_HOP_LIMIT = 5;

const enc = new TextEncoder();

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u16be(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, false);
  return b;
}

function i64be(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigInt64(0, n, false);
  return b;
}

function u64be(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, false);
  return b;
}

function readU16be(b: Uint8Array, off: number): number {
  return new DataView(b.buffer, b.byteOffset + off, 2).getUint16(0, false);
}

function readI64be(b: Uint8Array, off: number): bigint {
  return new DataView(b.buffer, b.byteOffset + off, 8).getBigInt64(0, false);
}

function readU64be(b: Uint8Array, off: number): bigint {
  return new DataView(b.buffer, b.byteOffset + off, 8).getBigUint64(0, false);
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function blake2b256(sodium: SodiumLike, data: Uint8Array): Uint8Array {
  return sodium.crypto_generichash(32, data, null);
}

export function deriveKeyId(sodium: SodiumLike, pub32: Uint8Array): Uint8Array {
  if (pub32.length !== 32) throw new Error("Public key must be 32 bytes");
  return blake2b256(sodium, concatBytes(enc.encode("ResQMesh-KeyID-v1"), pub32)).slice(0, 8);
}

export function leadingZeroBits(digest: Uint8Array): number {
  let total = 0;
  for (const byte of digest) {
    if (byte === 0) {
      total += 8;
    } else {
      total += Math.clz32(byte) - 24;
      break;
    }
  }
  return total;
}

export interface ParsedSosFrame {
  version: number;
  domain: number;
  type: number;
  hopLimit: number;
  keyId: Uint8Array;
  msgId: Uint8Array;
  createdAt: bigint;
  expiresAt: bigint;
  sealed: Uint8Array;
  powHash: Uint8Array;
  dedupHash: Uint8Array;
}

export function parseAndVerifySosFrame(
  sodium: SodiumLike,
  frame: Uint8Array,
  expectedDomain = DOMAIN_LIVE,
  minPowBits = 14,
): ParsedSosFrame {
  if (frame.length < SOS_OVERHEAD + SEALED_BOX_OVERHEAD || frame.length > MAX_FRAME_BYTES) {
    throw new Error("Invalid SOSFrame size");
  }
  const version = frame[0];
  const domain = frame[1];
  const type = frame[2];
  if (version !== PROTOCOL_VERSION || domain !== expectedDomain || type !== FRAME_SOS) {
    throw new Error("SOS header mismatch");
  }
  const keyId = frame.slice(4, 12);
  const msgId = frame.slice(12, 28);
  const createdAt = readI64be(frame, 28);
  const expiresAt = readI64be(frame, 36);
  const sealedLen = readU16be(frame, 44);
  if (sealedLen < SEALED_BOX_OVERHEAD || SOS_OVERHEAD + sealedLen !== frame.length) {
    throw new Error("SOS length mismatch");
  }
  const sealed = frame.slice(46, 46 + sealedLen);
  const powNonce = readU64be(frame, 46 + sealedLen);
  const common = concatBytes(
    Uint8Array.of(version, domain, type),
    keyId,
    msgId,
    i64be(createdAt),
    i64be(expiresAt),
    u16be(sealedLen),
    sealed,
  );
  const powHash = blake2b256(sodium, concatBytes(enc.encode("ResQMesh-PoW-v1"), common, u64be(powNonce)));
  if (minPowBits > 0 && leadingZeroBits(powHash) < minPowBits) {
    throw new Error("Insufficient PoW");
  }
  const dedupHash = blake2b256(sodium, concatBytes(enc.encode("ResQMesh-SOS-Dedup-v1"), common));
  return {
    version,
    domain,
    type,
    hopLimit: frame[3],
    keyId,
    msgId,
    createdAt,
    expiresAt,
    sealed,
    powHash,
    dedupHash,
  };
}

function asBytes(val: unknown, exactLen: number, label: string): Uint8Array {
  if (!(val instanceof Uint8Array) || val.length !== exactLen) {
    throw new Error(`Invalid ${label} field`);
  }
  return val;
}

function asInt(val: unknown, label: string): number {
  if (typeof val !== "bigint") throw new Error(`Invalid ${label} integer`);
  return Number(val);
}

export function openAndVerifySosInner(
  sodium: SodiumLike,
  parsed: ParsedSosFrame,
  districtEncPub: Uint8Array,
  districtEncPriv: Uint8Array,
): DecryptedSosPayload {
  const expectedKeyId = deriveKeyId(sodium, districtEncPub);
  if (bytesToHex(parsed.keyId) !== bytesToHex(expectedKeyId)) {
    throw new Error("District encryption key_id mismatch");
  }
  if (parsed.expiresAt <= parsed.createdAt) {
    throw new Error("SOS expires_at <= created_at");
  }
  const ttl = parsed.expiresAt - parsed.createdAt;
  if (ttl % BigInt(ROUND_BUCKET_SEC) !== 0n) {
    throw new Error("SOS TTL not aligned to 300s bucket");
  }
  if (ttl > BigInt(MAX_SOS_TTL_SEC)) {
    throw new Error("SOS TTL exceeds maximum");
  }

  let plaintext: Uint8Array;
  try {
    plaintext = sodium.crypto_box_seal_open(parsed.sealed, districtEncPub, districtEncPriv);
  } catch {
    throw new Error("Sealed box decryption failed");
  }

  const decoded = cborDecodeStrict(plaintext);
  if (!(decoded instanceof Map)) throw new Error("SOSInnerPayload must be a CBOR map");
  for (const key of decoded.keys()) {
    if (key < 1 || key > 15) throw new Error(`Unknown SOSInnerPayload key: ${key}`);
  }

  const sig = asBytes(decoded.get(15), 64, "sig");
  const devPk = asBytes(decoded.get(13), 32, "device_pubkey");
  const noSig = new Map<number, unknown>(decoded);
  noSig.delete(15);
  const sigInput = concatBytes(
    enc.encode("ResQMesh-SOS-Inner-v1"),
    Uint8Array.of(parsed.version, parsed.domain, parsed.type),
    parsed.keyId,
    parsed.msgId,
    i64be(parsed.createdAt),
    i64be(parsed.expiresAt),
    cborEncode(noSig),
  );
  if (!sodium.crypto_sign_verify_detached(sig, sigInput, devPk)) {
    throw new Error("Inner Ed25519 signature invalid");
  }

  let location: SosLocation | null = null;
  if (decoded.has(9)) {
    const locMap = decoded.get(9);
    if (!(locMap instanceof Map)) throw new Error("Invalid location map");
    const latE7 = asInt(locMap.get(1), "lat_e7");
    const lonE7 = asInt(locMap.get(2), "lon_e7");
    const accuracyM = asInt(locMap.get(3), "accuracy_m");
    const ageSec = asInt(locMap.get(4), "age_sec");
    if (latE7 < -900_000_000 || latE7 > 900_000_000 || lonE7 < -1_800_000_000 || lonE7 > 1_800_000_000) {
      throw new Error("Location coordinates out of range");
    }
    location = {
      latE7,
      lonE7,
      lat: latE7 / 1e7,
      lon: lonE7 / 1e7,
      accuracyM: Math.max(0, accuracyM),
      ageSec: Math.max(0, ageSec),
    };
  }

  const rawText = decoded.has(8) ? decoded.get(8) : "";
  if (typeof rawText !== "string") throw new Error("Invalid SOS text field");

  const headcount = asInt(decoded.get(7), "headcount");
  if (headcount < 1 || headcount > 999) throw new Error("Invalid headcount range");

  return {
    incidentIdHex: bytesToHex(asBytes(decoded.get(1), 16, "incident_id")),
    seq: asInt(decoded.get(2), "seq"),
    action: asInt(decoded.get(3), "action"),
    ackTokenHex: bytesToHex(asBytes(decoded.get(4), 16, "ack_token")),
    sosTypeCode: asInt(decoded.get(5), "sos_type"),
    injuryCode: asInt(decoded.get(6), "injury"),
    headcount,
    text: rawText.slice(0, 500),
    location,
    exactCreatedAtSec: asInt(decoded.get(10), "exact_created_at"),
    clockUncertain: decoded.get(11) === true,
    staleKeyset: decoded.get(12) === true,
    devicePubkeyHex: bytesToHex(devPk),
  };
}

export interface SignedControlFrameOutput {
  frameBytes: Uint8Array;
  frameB64: string;
  dedupHashHex: string;
  keyIdHex: string;
}

function buildControlFrame(
  sodium: SodiumLike,
  domainTag: number,
  frameType: number,
  hopLimit: number,
  signerSeed32: Uint8Array,
  bodyMap: Map<number, unknown>,
): SignedControlFrameOutput {
  if (signerSeed32.length !== 32) throw new Error("Ed25519 signing seed must be 32 bytes");
  const { publicKey, privateKey } = sodium.crypto_sign_seed_keypair(signerSeed32);
  const keyId = deriveKeyId(sodium, publicKey);
  const body = cborEncode(bodyMap);
  const common = concatBytes(
    Uint8Array.of(PROTOCOL_VERSION, domainTag, frameType),
    keyId,
    u16be(body.length),
    body,
  );
  const sig = sodium.crypto_sign_detached(concatBytes(enc.encode("ResQMesh-Ctrl-v1"), common), privateKey);
  const frameBytes = concatBytes(
    Uint8Array.of(PROTOCOL_VERSION, domainTag, frameType, hopLimit),
    keyId,
    u16be(body.length),
    body,
    sig,
  );
  if (frameBytes.length > MAX_FRAME_BYTES) throw new Error("ControlFrame exceeds 4096 B");
  const dedupHash = blake2b256(sodium, concatBytes(enc.encode("ResQMesh-Ctrl-Dedup-v1"), common));
  return {
    frameBytes,
    frameB64: bytesToBase64(frameBytes),
    dedupHashHex: bytesToHex(dedupHash),
    keyIdHex: bytesToHex(keyId),
  };
}

export function buildSignedAlertFrame(
  sodium: SodiumLike,
  draft: AlertDraft,
  signerSeed32: Uint8Array,
  options?: { msgId?: Uint8Array; nowSec?: number; domainTag?: number; hopLimit?: number },
): SignedControlFrameOutput {
  const title = draft.title.trim();
  const body = draft.body.trim();
  const districtCode = draft.districtCode.trim();
  if (!title || title.length > 120) throw new Error("Alert title must be 1..120 characters");
  if (!body || body.length > 1000) throw new Error("Alert body must be 1..1000 characters");
  if (!districtCode || districtCode.length > 32) throw new Error("District code must be 1..32 characters");
  if (![1, 2, 3, 4].includes(draft.severity)) throw new Error("Invalid severity");
  if (!Number.isInteger(draft.alertSeq) || draft.alertSeq < 1) throw new Error("alert_seq must be >= 1");

  const nowSec = options?.nowSec ?? Math.floor(Date.now() / 1000);
  const expiresSec = nowSec + Math.max(1, Math.min(168, Math.round(draft.ttlHours))) * 3600;
  const msgId = options?.msgId ?? sodium.randombytes_buf(16);

  const map = new Map<number, unknown>([
    [1, msgId],
    [2, draft.alertSeq],
    [3, draft.severity],
    [4, nowSec],
    [5, expiresSec],
    [6, districtCode],
    [7, draft.lang.trim() || "en"],
    [8, title],
    [9, body],
  ]);

  return buildControlFrame(
    sodium,
    options?.domainTag ?? DOMAIN_LIVE,
    FRAME_ALERT,
    options?.hopLimit ?? DEFAULT_CONTROL_HOP_LIMIT,
    signerSeed32,
    map,
  );
}

export function buildSignedAckFrame(
  sodium: SodiumLike,
  draft: AckDraft,
  signerSeed32: Uint8Array,
  options?: { msgId?: Uint8Array; nowSec?: number; domainTag?: number; hopLimit?: number },
): SignedControlFrameOutput {
  const ackToken = hexToBytes(draft.ackTokenHex);
  if (ackToken.length !== 16) throw new Error("ack_token must be 16 bytes");
  if (![3, 4, 5, 6].includes(draft.status)) throw new Error("Invalid ACK status");
  if (!Number.isInteger(draft.ackSeq) || draft.ackSeq < 1) throw new Error("ack_seq must be >= 1");
  const note = draft.note.trim();
  if (note.length > 160) throw new Error("ACK note must be <= 160 characters");

  const nowSec = options?.nowSec ?? Math.floor(Date.now() / 1000);
  const expiresSec = nowSec + Math.max(1, Math.min(168, Math.round(draft.ttlHours))) * 3600;
  const msgId = options?.msgId ?? sodium.randombytes_buf(16);

  const map = new Map<number, unknown>([
    [1, msgId],
    [2, ackToken],
    [3, draft.status],
    [4, draft.ackSeq],
    [5, nowSec],
    [6, expiresSec],
  ]);
  if (note.length > 0) map.set(7, note);

  return buildControlFrame(
    sodium,
    options?.domainTag ?? DOMAIN_LIVE,
    FRAME_ACK,
    options?.hopLimit ?? DEFAULT_CONTROL_HOP_LIMIT,
    signerSeed32,
    map,
  );
}

export function parseAndVerifyControlFrame(
  sodium: SodiumLike,
  frame: Uint8Array,
  expectedDomain: number,
  trustedKeysByHex: Map<string, Uint8Array>,
) {
  if (frame.length < CTRL_OVERHEAD + 1 || frame.length > MAX_FRAME_BYTES) {
    throw new Error("Invalid ControlFrame size");
  }
  const version = frame[0];
  const domain = frame[1];
  const type = frame[2];
  if (version !== PROTOCOL_VERSION || domain !== expectedDomain) {
    throw new Error("ControlFrame header mismatch");
  }
  if (![FRAME_ALERT, FRAME_ACK, FRAME_KEYSET].includes(type)) {
    throw new Error("Unknown ControlFrame type");
  }
  const keyId = frame.slice(4, 12);
  const bodyLen = readU16be(frame, 12);
  if (bodyLen < 1 || CTRL_OVERHEAD + bodyLen !== frame.length) {
    throw new Error("ControlFrame length mismatch");
  }
  const body = frame.slice(14, 14 + bodyLen);
  const sig = frame.slice(14 + bodyLen, 78 + bodyLen);
  const pub = trustedKeysByHex.get(bytesToHex(keyId));
  if (!pub) throw new Error("Unknown or revoked key_id");

  const common = concatBytes(Uint8Array.of(version, domain, type), keyId, u16be(bodyLen), body);
  if (!sodium.crypto_sign_verify_detached(sig, concatBytes(enc.encode("ResQMesh-Ctrl-v1"), common), pub)) {
    throw new Error("ControlFrame signature invalid");
  }
  const decoded = cborDecodeStrict(body);
  if (!(decoded instanceof Map)) throw new Error("ControlFrame body must be a CBOR map");
  const dedupHash = blake2b256(sodium, concatBytes(enc.encode("ResQMesh-Ctrl-Dedup-v1"), common));
  return { version, domain, type, keyId, decoded, dedupHash };
}
