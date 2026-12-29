/**
 * Strict RFC 8949 §4.2.1 Core Deterministic CBOR codec.
 * Matches protocol/resqmesh_proto.py and protocol/ts/verify_vectors.ts byte-for-byte.
 *
 * Rejects: floats, tags, indefinite lengths, non-shortest ints, duplicate or unsorted
 * map keys, non-integer map keys, trailing bytes, invalid UTF-8, excessive nesting.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function concatBytes(...parts: Uint8Array[]): Uint8Array {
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

function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

function u64be(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, false);
  return b;
}

function compareCanonicalBytes(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function encodeHead(major: number, val: bigint): Uint8Array {
  if (val < 0n) throw new Error("CBOR head value must be non-negative");
  const prefix = major << 5;
  if (val < 24n) return Uint8Array.of(prefix | Number(val));
  if (val <= 0xffn) return Uint8Array.of(prefix | 24, Number(val));
  if (val <= 0xffffn) return concatBytes(Uint8Array.of(prefix | 25), u16be(Number(val)));
  if (val <= 0xffffffffn) return concatBytes(Uint8Array.of(prefix | 26), u32be(Number(val)));
  if (val <= 0xffffffffffffffffn) return concatBytes(Uint8Array.of(prefix | 27), u64be(val));
  throw new Error("CBOR integer exceeds uint64");
}

export function cborEncode(val: unknown): Uint8Array {
  if (val === null) return Uint8Array.of(0xf6);
  if (typeof val === "boolean") return Uint8Array.of(val ? 0xf5 : 0xf4);
  if (typeof val === "number") {
    if (!Number.isInteger(val) || !Number.isSafeInteger(val)) {
      throw new Error("ResQMesh CBOR forbids floats and unsafe JS integers");
    }
    return cborEncode(BigInt(val));
  }
  if (typeof val === "bigint") {
    return val >= 0n ? encodeHead(0, val) : encodeHead(1, -1n - val);
  }
  if (val instanceof Uint8Array) {
    return concatBytes(encodeHead(2, BigInt(val.length)), val);
  }
  if (typeof val === "string") {
    const raw = textEncoder.encode(val);
    return concatBytes(encodeHead(3, BigInt(raw.length)), raw);
  }
  if (Array.isArray(val)) {
    return concatBytes(encodeHead(4, BigInt(val.length)), ...val.map((item) => cborEncode(item)));
  }
  if (val instanceof Map) {
    const pairs: Array<[Uint8Array, Uint8Array]> = [];
    const seen = new Set<string>();
    for (const [k, v] of val.entries()) {
      if (typeof k !== "number" || !Number.isInteger(k)) {
        throw new Error("ResQMesh CBOR map keys must be integers");
      }
      const kb = cborEncode(k);
      const ks = Array.from(kb).join(",");
      if (seen.has(ks)) throw new Error("Duplicate CBOR map key");
      seen.add(ks);
      pairs.push([kb, cborEncode(v)]);
    }
    pairs.sort((a, b) => compareCanonicalBytes(a[0], b[0]));
    return concatBytes(encodeHead(5, BigInt(pairs.length)), ...pairs.flatMap(([k, v]) => [k, v]));
  }
  throw new Error(`Unsupported CBOR type: ${typeof val}`);
}

export function cborDecodeStrict(data: Uint8Array, maxDepth = 4): unknown {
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
      const b = read(2);
      const v = new DataView(b.buffer, b.byteOffset, 2).getUint16(0, false);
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
      const b = read(8);
      const v = new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, false);
      if (v <= 0xffffffffn) throw new Error("Non-canonical uint64");
      return v;
    }
    throw new Error("Indefinite or reserved CBOR length rejected");
  };

  const item = (depth: number): unknown => {
    if (depth > maxDepth) throw new Error("CBOR depth exceeded");
    const init = read(1)[0];
    const major = init >> 5;
    const add = init & 0x1f;
    if (major === 0) return readArg(add);
    if (major === 1) return -1n - readArg(add);
    if (major === 2) return read(Number(readArg(add)));
    if (major === 3) {
      const raw = read(Number(readArg(add)));
      try {
        return textDecoder.decode(raw);
      } catch {
        throw new Error("Invalid UTF-8 in CBOR text");
      }
    }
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
        if (typeof k !== "bigint") throw new Error("CBOR map key must be integer");
        if (prev !== null) {
          const cmp = compareCanonicalBytes(kb, prev);
          if (cmp === 0) throw new Error("Duplicate CBOR map key");
          if (cmp < 0) throw new Error("Unsorted CBOR map keys");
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
      throw new Error("Floats or reserved CBOR simple values rejected");
    }
    throw new Error("CBOR tags rejected");
  };

  const value = item(0);
  if (pos !== data.length) throw new Error("Trailing CBOR bytes");
  return value;
}
