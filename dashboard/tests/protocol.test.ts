import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sodium from "libsodium-wrappers";
import { beforeAll, describe, expect, it } from "vitest";
import { cborDecodeStrict, cborEncode } from "../src/protocol/cbor.ts";
import {
  DOMAIN_LIVE,
  DOMAIN_PRACTICE,
  FRAME_ACK,
  FRAME_ALERT,
  buildSignedAckFrame,
  buildSignedAlertFrame,
  bytesToHex,
  deriveKeyId,
  hexToBytes,
  openAndVerifySosInner,
  parseAndVerifyControlFrame,
  parseAndVerifySosFrame,
} from "../src/protocol/frames.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VECTOR_PATH = path.resolve(__dirname, "../../protocol/vectors/phase3_vectors.json");

interface VectorBundle {
  min_pow_bits: number;
  keys: {
    root_ed25519_pub: string;
    root_key_id: string;
    district_enc_x25519_pub: string;
    district_enc_x25519_priv: string;
    district_enc_key_id: string;
    district_sign_ed25519_pub: string;
    district_sign_key_id: string;
  };
  sos: {
    frame_hex: string;
    mutated_hop_pow_frame_hex: string;
    dedup_hash_hex: string;
    pow_hash_hex: string;
    expected_text: string;
    expected_ack_token_hex: string;
    expected_headcount: number;
    wrong_clock_frame_hex: string;
    wrong_clock_dedup_hash_hex: string;
  };
  control: {
    keyset_frame_hex: string;
    keyset_dedup_hash_hex: string;
    alert_frame_hex: string;
    alert_dedup_hash_hex: string;
    alert_title: string;
    ack_frame_hex: string;
    ack_dedup_hash_hex: string;
    practice_alert_frame_hex: string;
  };
}

let bundle: VectorBundle;

beforeAll(async () => {
  await sodium.ready;
  bundle = JSON.parse(fs.readFileSync(VECTOR_PATH, "utf-8")) as VectorBundle;
});

describe("Canonical CBOR strict codec", () => {
  it("encodes sorted integer-key maps deterministically and round-trips", () => {
    const m = new Map<number, unknown>([
      [10, "ten"],
      [2, true],
      [1, 42],
    ]);
    const encoded = cborEncode(m);
    const decoded = cborDecodeStrict(encoded) as Map<number, unknown>;
    expect(Array.from(decoded.keys())).toEqual([1, 2, 10]);
    expect(decoded.get(1)).toBe(42n);
    expect(decoded.get(2)).toBe(true);
    expect(decoded.get(10)).toBe("ten");
  });

  it("rejects non-canonical ints, unsorted keys, duplicate keys, floats, and trailing bytes", () => {
    expect(() => cborEncode(1.5)).toThrow();
    expect(() => cborDecodeStrict(Uint8Array.of(0x18, 0x01))).toThrow(/Non-canonical/);
    expect(() => cborDecodeStrict(Uint8Array.of(0xa2, 0x02, 0x01, 0x01, 0x01))).toThrow(/Unsorted/);
    expect(() => cborDecodeStrict(Uint8Array.of(0xa2, 0x01, 0x01, 0x01, 0x02))).toThrow(/Duplicate/);
    expect(() => cborDecodeStrict(Uint8Array.of(0xf9, 0x00, 0x00))).toThrow(/Floats/);
    expect(() => cborDecodeStrict(Uint8Array.of(0x01, 0x02))).toThrow(/Trailing/);
  });
});

describe("Shared Phase 3 cross-language vectors", () => {
  it("derives matching key IDs and decrypts/verifies SOSFrame (including wrong clock)", () => {
    const k = bundle.keys;
    const s = bundle.sos;
    expect(bytesToHex(deriveKeyId(sodium, hexToBytes(k.root_ed25519_pub)))).toBe(k.root_key_id);
    expect(bytesToHex(deriveKeyId(sodium, hexToBytes(k.district_enc_x25519_pub)))).toBe(
      k.district_enc_key_id,
    );
    expect(bytesToHex(deriveKeyId(sodium, hexToBytes(k.district_sign_ed25519_pub)))).toBe(
      k.district_sign_key_id,
    );

    const parsed = parseAndVerifySosFrame(
      sodium,
      hexToBytes(s.frame_hex),
      DOMAIN_LIVE,
      bundle.min_pow_bits,
    );
    expect(bytesToHex(parsed.dedupHash)).toBe(s.dedup_hash_hex);
    expect(bytesToHex(parsed.powHash)).toBe(s.pow_hash_hex);

    const inner = openAndVerifySosInner(
      sodium,
      parsed,
      hexToBytes(k.district_enc_x25519_pub),
      hexToBytes(k.district_enc_x25519_priv),
    );
    expect(inner.text).toBe(s.expected_text);
    expect(inner.ackTokenHex).toBe(s.expected_ack_token_hex);
    expect(inner.headcount).toBe(s.expected_headcount);
    expect(inner.location?.accuracyM).toBe(18);

    // Mutated hop_limit + pow_nonce yields same dedup hash
    const mut = parseAndVerifySosFrame(
      sodium,
      hexToBytes(s.mutated_hop_pow_frame_hex),
      DOMAIN_LIVE,
      bundle.min_pow_bits,
    );
    expect(bytesToHex(mut.dedupHash)).toBe(s.dedup_hash_hex);

    // Wrong-clock SOS is accepted and flags clockUncertain
    const wc = parseAndVerifySosFrame(
      sodium,
      hexToBytes(s.wrong_clock_frame_hex),
      DOMAIN_LIVE,
      bundle.min_pow_bits,
    );
    expect(bytesToHex(wc.dedupHash)).toBe(s.wrong_clock_dedup_hash_hex);
    const wcInner = openAndVerifySosInner(
      sodium,
      wc,
      hexToBytes(k.district_enc_x25519_pub),
      hexToBytes(k.district_enc_x25519_priv),
    );
    expect(wcInner.clockUncertain).toBe(true);
  });

  it("rejects bad PoW, wrong decryption key, forged control frames, and PRACTICE frames", () => {
    const k = bundle.keys;
    const badPow = hexToBytes(bundle.sos.frame_hex).slice();
    badPow[badPow.length - 1] ^= 0x01;
    expect(() =>
      parseAndVerifySosFrame(sodium, badPow, DOMAIN_LIVE, bundle.min_pow_bits),
    ).toThrow(/PoW/);

    const parsed = parseAndVerifySosFrame(
      sodium,
      hexToBytes(bundle.sos.frame_hex),
      DOMAIN_LIVE,
      bundle.min_pow_bits,
    );
    const wrongPriv = sodium.randombytes_buf(32);
    const wrongPub = sodium.crypto_scalarmult_base(wrongPriv);
    expect(() => openAndVerifySosInner(sodium, parsed, wrongPub, wrongPriv)).toThrow(/key_id/);

    const distKeys = new Map([[k.district_sign_key_id, hexToBytes(k.district_sign_ed25519_pub)]]);
    const forgedAlert = hexToBytes(bundle.control.alert_frame_hex).slice();
    forgedAlert[20] ^= 0x01;
    expect(() => parseAndVerifyControlFrame(sodium, forgedAlert, DOMAIN_LIVE, distKeys)).toThrow(
      /signature/,
    );
    expect(() =>
      parseAndVerifyControlFrame(
        sodium,
        hexToBytes(bundle.control.practice_alert_frame_hex),
        DOMAIN_LIVE,
        distKeys,
      ),
    ).toThrow(/header/);
  });

  it("signs ALERT and ACK ControlFrames that verify cleanly under an ephemeral Ed25519 key", () => {
    const seed = sodium.randombytes_buf(32);
    const kp = sodium.crypto_sign_seed_keypair(seed);
    const keyIdHex = bytesToHex(deriveKeyId(sodium, kp.publicKey));
    const trusted = new Map([[keyIdHex, kp.publicKey]]);

    const alert = buildSignedAlertFrame(
      sodium,
      {
        severity: 4,
        districtCode: "COASTAL-EAST",
        lang: "en",
        title: "Synthetic Alert <script>alert(1)</script>",
        body: "Stay on high ground. Call 112.",
        ttlHours: 6,
        alertSeq: 2,
      },
      seed,
      { nowSec: 1_766_970_000 },
    );
    const parsedAlert = parseAndVerifyControlFrame(sodium, alert.frameBytes, DOMAIN_LIVE, trusted);
    expect(parsedAlert.type).toBe(FRAME_ALERT);
    expect(bytesToHex(parsedAlert.dedupHash)).toBe(alert.dedupHashHex);
    expect(parsedAlert.decoded.get(8)).toBe("Synthetic Alert <script>alert(1)</script>");

    const ack = buildSignedAckFrame(
      sodium,
      {
        ackTokenHex: bundle.sos.expected_ack_token_hex,
        status: 3,
        ackSeq: 1,
        ttlHours: 72,
        note: "Received at test desk.",
      },
      seed,
      { nowSec: 1_766_970_000 },
    );
    const parsedAck = parseAndVerifyControlFrame(sodium, ack.frameBytes, DOMAIN_LIVE, trusted);
    expect(parsedAck.type).toBe(FRAME_ACK);
    expect(bytesToHex(parsedAck.dedupHash)).toBe(ack.dedupHashHex);
    expect(bytesToHex(parsedAck.decoded.get(2) as Uint8Array)).toBe(
      bundle.sos.expected_ack_token_hex,
    );

    // Must be rejected if tagged/verified against PRACTICE domain
    expect(() =>
      parseAndVerifyControlFrame(sodium, alert.frameBytes, DOMAIN_PRACTICE, trusted),
    ).toThrow(/header/);
  });
});
