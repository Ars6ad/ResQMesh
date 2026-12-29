/**
 * Verify ResQMesh Phase 3 cross-language test vectors in TypeScript (Node 24 + libsodium-wrappers).
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sodium from "libsodium-wrappers";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VECTOR_PATH = path.resolve(__dirname, "..", "vectors", "phase3_vectors.json");

const PROTOCOL_VERSION = 0x01;
const DOMAIN_LIVE = 0x01;
const FRAME_SOS = 0x01;
const FRAME_ALERT = 0x02;
const FRAME_ACK = 0x03;
const FRAME_KEYSET = 0x04;
const SOS_OVERHEAD = 54;
const CTRL_OVERHEAD = 78;
const SEALED_BOX_OVERHEAD = 48;
const MAX_FRAME_BYTES = 4096;

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function concat(...parts: Uint8Array[]): Uint8Array {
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

function blake2b256(data: Uint8Array): Uint8Array {
  return sodium.crypto_generichash(32, data);
}

function deriveKeyId(pub32: Uint8Array): Uint8Array {
  return blake2b256(concat(enc.encode("ResQMesh-KeyID-v1"), pub32)).slice(0, 8);
}

function leadingZeroBits(digest: Uint8Array): number {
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

function cborHead(major: number, val: bigint): Uint8Array {
  const prefix = major << 5;
  if (val < 24n) return Uint8Array.of(prefix | Number(val));
  if (val <= 0xffn) return Uint8Array.of(prefix | 24, Number(val));
  if (val <= 0xffffn) return concat(Uint8Array.of(prefix | 25), u16be(Number(val)));
  if (val <= 0xffffffffn) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, Number(val), false);
    return concat(Uint8Array.of(prefix | 26), b);
  }
  return concat(Uint8Array.of(prefix | 27), u64be(val));
}

function cborEncode(val: unknown): Uint8Array {
  if (val === null) return Uint8Array.of(0xf6);
  if (typeof val === "boolean") return Uint8Array.of(val ? 0xf5 : 0xf4);
  if (typeof val === "number") return cborEncode(BigInt(val));
  if (typeof val === "bigint") {
    return val >= 0n ? cborHead(0, val) : cborHead(1, -1n - val);
  }
  if (val instanceof Uint8Array) {
    return concat(cborHead(2, BigInt(val.length)), val);
  }
  if (typeof val === "string") {
    const raw = enc.encode(val);
    return concat(cborHead(3, BigInt(raw.length)), raw);
  }
  if (Array.isArray(val)) {
    return concat(cborHead(4, BigInt(val.length)), ...val.map((i) => cborEncode(i)));
  }
  if (val instanceof Map) {
    const pairs: Array<[Uint8Array, Uint8Array]> = [];
    for (const [k, v] of val.entries()) {
      assert.equal(typeof k, "number");
      pairs.push([cborEncode(k), cborEncode(v)]);
    }
    pairs.sort((a, b) => {
      if (a[0].length !== b[0].length) return a[0].length - b[0].length;
      for (let i = 0; i < a[0].length; i++) {
        if (a[0][i] !== b[0][i]) return a[0][i] - b[0][i];
      }
      return 0;
    });
    return concat(cborHead(5, BigInt(pairs.length)), ...pairs.flatMap(([k, v]) => [k, v]));
  }
  throw new Error(`Unsupported CBOR value: ${typeof val}`);
}

function cborDecodeStrict(data: Uint8Array, maxDepth = 4): unknown {
  let pos = 0;
  const read = (n: number): Uint8Array => {
    if (n < 0 || pos + n > data.length) throw new Error("Truncated CBOR");
    const out = data.slice(pos, pos + n);
    pos += n;
    return out;
  };
  const readArg = (add: number): bigint => {
    if (add < 24) return BigInt(add);
    if (add === 24) {
      const v = read(1)[0];
      if (v < 24) throw new Error("Non-canonical uint8");
      return BigInt(v);
    }
    if (add === 25) {
      const v = readU16be(read(2), 0);
      if (v <= 0xff) throw new Error("Non-canonical uint16");
      return BigInt(v);
    }
    if (add === 26) {
      const b = read(4);
      const v = new DataView(b.buffer, b.byteOffset, 4).getUint32(0, false);
      if (v <= 0xffff) throw new Error("Non-canonical uint32");
      return BigInt(v);
    }
    if (add === 27) {
      const v = readU64be(read(8), 0);
      if (v <= 0xffffffffn) throw new Error("Non-canonical uint64");
      return v;
    }
    throw new Error("Indefinite/reserved CBOR length rejected");
  };
  const compareBytes = (a: Uint8Array, b: Uint8Array): number => {
    if (a.length !== b.length) return a.length - b.length;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return 0;
  };
  const item = (depth: number): unknown => {
    if (depth > maxDepth) throw new Error("CBOR depth exceeded");
    const init = read(1)[0];
    const major = init >> 5;
    const add = init & 0x1f;
    if (major === 0) return readArg(add);
    if (major === 1) return -1n - readArg(add);
    if (major === 2) return read(Number(readArg(add)));
    if (major === 3) return dec.decode(read(Number(readArg(add))));
    if (major === 4) {
      const count = Number(readArg(add));
      return Array.from({ length: count }, () => item(depth + 1));
    }
    if (major === 5) {
      const count = Number(readArg(add));
      const map = new Map<number, unknown>();
      let prev: Uint8Array | null = null;
      for (let i = 0; i < count; i++) {
        const ks = pos;
        const k = item(depth + 1);
        const kb = data.slice(ks, pos);
        if (typeof k !== "bigint") throw new Error("Map key must be integer");
        if (prev !== null) {
          const cmp = compareBytes(kb, prev);
          if (cmp === 0) throw new Error("Duplicate map key");
          if (cmp < 0) throw new Error("Unsorted map keys");
        }
        prev = kb;
        map.set(Number(k), item(depth + 1));
      }
      return map;
    }
    if (major === 7) {
      if (add === 20) return false;
      if (add === 21) return true;
      if (add === 22) return null;
      throw new Error("Floats/reserved rejected");
    }
    throw new Error("Tags rejected");
  };
  const value = item(0);
  if (pos !== data.length) throw new Error("Trailing CBOR bytes");
  return value;
}

function parseSos(frame: Uint8Array, expectedDomain: number, minPow: number) {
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
  const common = concat(
    Uint8Array.of(version, domain, type),
    keyId,
    msgId,
    i64be(createdAt),
    i64be(expiresAt),
    u16be(sealedLen),
    sealed,
  );
  const powHash = blake2b256(concat(enc.encode("ResQMesh-PoW-v1"), common, u64be(powNonce)));
  if (leadingZeroBits(powHash) < minPow) throw new Error("Insufficient PoW");
  const dedupHash = blake2b256(concat(enc.encode("ResQMesh-SOS-Dedup-v1"), common));
  return { version, domain, type, hopLimit: frame[3], keyId, msgId, createdAt, expiresAt, sealed, powHash, dedupHash };
}

function openSosInner(
  parsed: ReturnType<typeof parseSos>,
  pub: Uint8Array,
  priv: Uint8Array,
): Map<number, unknown> {
  assert.equal(sodium.to_hex(parsed.keyId), sodium.to_hex(deriveKeyId(pub)));
  assert.ok(parsed.expiresAt > parsed.createdAt);
  assert.equal((parsed.expiresAt - parsed.createdAt) % 300n, 0n);
  const plaintext = sodium.crypto_box_seal_open(parsed.sealed, pub, priv);
  const decoded = cborDecodeStrict(plaintext);
  assert.ok(decoded instanceof Map);
  const sig = decoded.get(15) as Uint8Array;
  const devPk = decoded.get(13) as Uint8Array;
  const noSig = new Map(decoded);
  noSig.delete(15);
  const sigInput = concat(
    enc.encode("ResQMesh-SOS-Inner-v1"),
    Uint8Array.of(parsed.version, parsed.domain, parsed.type),
    parsed.keyId,
    parsed.msgId,
    i64be(parsed.createdAt),
    i64be(parsed.expiresAt),
    cborEncode(noSig),
  );
  assert.equal(sodium.crypto_sign_verify_detached(sig, sigInput, devPk), true);
  return decoded;
}

function parseControl(frame: Uint8Array, expectedDomain: number, trusted: Map<string, Uint8Array>) {
  if (frame.length < CTRL_OVERHEAD + 1 || frame.length > MAX_FRAME_BYTES) {
    throw new Error("Invalid ControlFrame size");
  }
  const version = frame[0];
  const domain = frame[1];
  const type = frame[2];
  if (version !== PROTOCOL_VERSION || domain !== expectedDomain) throw new Error("Control header mismatch");
  if (![FRAME_ALERT, FRAME_ACK, FRAME_KEYSET].includes(type)) throw new Error("Unknown frame type");
  const keyId = frame.slice(4, 12);
  const bodyLen = readU16be(frame, 12);
  if (bodyLen < 1 || CTRL_OVERHEAD + bodyLen !== frame.length) throw new Error("Control length mismatch");
  const body = frame.slice(14, 14 + bodyLen);
  const sig = frame.slice(14 + bodyLen, 78 + bodyLen);
  const pub = trusted.get(sodium.to_hex(keyId));
  if (!pub) throw new Error("Unknown key_id");
  const common = concat(Uint8Array.of(version, domain, type), keyId, u16be(bodyLen), body);
  if (!sodium.crypto_sign_verify_detached(sig, concat(enc.encode("ResQMesh-Ctrl-v1"), common), pub)) {
    throw new Error("Invalid ControlFrame signature");
  }
  const decoded = cborDecodeStrict(body) as Map<number, unknown>;
  const dedupHash = blake2b256(concat(enc.encode("ResQMesh-Ctrl-Dedup-v1"), common));
  return { keyId, decoded, dedupHash };
}

await sodium.ready;
const bundle = JSON.parse(fs.readFileSync(VECTOR_PATH, "utf-8"));
const k = bundle.keys;
const s = bundle.sos;
const c = bundle.control;
const minPow: number = bundle.min_pow_bits;

assert.equal(sodium.to_hex(deriveKeyId(sodium.from_hex(k.root_ed25519_pub))), k.root_key_id);
assert.equal(sodium.to_hex(deriveKeyId(sodium.from_hex(k.district_enc_x25519_pub))), k.district_enc_key_id);
assert.equal(sodium.to_hex(deriveKeyId(sodium.from_hex(k.district_sign_ed25519_pub))), k.district_sign_key_id);

const sosBytes = sodium.from_hex(s.frame_hex);
const pSos = parseSos(sosBytes, DOMAIN_LIVE, minPow);
assert.equal(sodium.to_hex(pSos.dedupHash), s.dedup_hash_hex);
assert.equal(sodium.to_hex(pSos.powHash), s.pow_hash_hex);
const inner = openSosInner(
  pSos,
  sodium.from_hex(k.district_enc_x25519_pub),
  sodium.from_hex(k.district_enc_x25519_priv),
);
assert.equal(inner.get(8), s.expected_text);
assert.equal(sodium.to_hex(inner.get(4) as Uint8Array), s.expected_ack_token_hex);

// Mutated hop_limit + pow_nonce keeps same dedup_hash
const pMut = parseSos(sodium.from_hex(s.mutated_hop_pow_frame_hex), DOMAIN_LIVE, minPow);
assert.equal(sodium.to_hex(pMut.dedupHash), s.dedup_hash_hex);

// Wrong-clock 1970 accepted
const pWc = parseSos(sodium.from_hex(s.wrong_clock_frame_hex), DOMAIN_LIVE, minPow);
assert.equal(sodium.to_hex(pWc.dedupHash), s.wrong_clock_dedup_hash_hex);

// Tampered rejected
const badPow = sosBytes.slice();
badPow[badPow.length - 1] ^= 1;
assert.throws(() => parseSos(badPow, DOMAIN_LIVE, minPow));

// Control frames
const rootKeys = new Map([[k.root_key_id, sodium.from_hex(k.root_ed25519_pub)]]);
const distKeys = new Map([[k.district_sign_key_id, sodium.from_hex(k.district_sign_ed25519_pub)]]);
assert.equal(sodium.to_hex(parseControl(sodium.from_hex(c.keyset_frame_hex), DOMAIN_LIVE, rootKeys).dedupHash), c.keyset_dedup_hash_hex);
const pAlert = parseControl(sodium.from_hex(c.alert_frame_hex), DOMAIN_LIVE, distKeys);
assert.equal(sodium.to_hex(pAlert.dedupHash), c.alert_dedup_hash_hex);
assert.equal(pAlert.decoded.get(8), c.alert_title);
assert.equal(sodium.to_hex(parseControl(sodium.from_hex(c.ack_frame_hex), DOMAIN_LIVE, distKeys).dedupHash), c.ack_dedup_hash_hex);

// Forgery & PRACTICE rejected
const badAlert = sodium.from_hex(c.alert_frame_hex);
badAlert[20] ^= 1;
assert.throws(() => parseControl(badAlert, DOMAIN_LIVE, distKeys));
assert.throws(() => parseControl(sodium.from_hex(c.practice_alert_frame_hex), DOMAIN_LIVE, distKeys));
assert.throws(() => cborDecodeStrict(Uint8Array.of(0x18, 0x01)));
assert.throws(() => cborDecodeStrict(Uint8Array.of(0xa2, 0x02, 0x01, 0x01, 0x01)));

console.log("PASS: all TypeScript (libsodium-wrappers) Phase 3 vector checks succeeded.");
