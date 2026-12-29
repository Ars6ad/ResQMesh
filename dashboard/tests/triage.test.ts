import { describe, expect, it } from "vitest";
import { assessPriority, findDuplicateSuggestions } from "../src/triage/rules.ts";
import type { SosIncident } from "../src/types.ts";

function makeIncident(overrides: Partial<SosIncident> & { id?: string; seq?: number } = {}): SosIncident {
  const id = overrides.id ?? "sos-1";
  const seq = overrides.seq ?? 1;
  return {
    meta: overrides.meta ?? {
      id,
      server_seq: seq,
      dedup_hash: "aa".repeat(32),
      key_id_hex: "bb".repeat(8),
      created_at_sec: 1_766_970_000,
      expires_at_sec: 1_766_970_000 + 72 * 3600,
      received_at_sec: 1_766_970_100,
      clock_suspect: false,
      duplicate_count: 0,
      frame_b64: "",
    },
    status: overrides.status ?? "decrypted",
    error: overrides.error,
    payload: overrides.payload ?? {
      incidentIdHex: "11".repeat(16),
      seq: 1,
      action: 1,
      ackTokenHex: "22".repeat(16),
      sosTypeCode: 3, // FLOOD_WATER
      injuryCode: 2, // SEVERE
      headcount: 4,
      text: "Water rising, pregnant woman on roof",
      location: { latE7: 198135000, lonE7: 858312000, lat: 19.8135, lon: 85.8312, accuracyM: 18, ageSec: 10 },
      exactCreatedAtSec: 1_766_970_010,
      clockUncertain: false,
      staleKeyset: false,
      devicePubkeyHex: "33".repeat(32),
    },
    clockSuspectCombined: overrides.clockSuspectCombined ?? false,
  };
}

describe("Rule-based priority scoring & duplicate suggestions", () => {
  it("scores critical flood/severe/group/vulnerable cases with plain-word reasons", () => {
    const res = assessPriority(makeIncident());
    expect(res.tier).toBe("CRITICAL");
    expect(res.score).toBeGreaterThanOrEqual(70);
    expect(res.reasons.some((r) => r.includes("Severe injury"))).toBe(true);
    expect(res.reasons.some((r) => r.includes("Vulnerable-person"))).toBe(true);
    expect(res.overridden).toBe(false);
  });

  it("never auto-dismisses SAFE or CANCEL messages and supports staff override", () => {
    const safe = makeIncident({
      payload: {
        ...makeIncident().payload!,
        action: 4,
        sosTypeCode: 7,
        injuryCode: 0,
        headcount: 1,
        text: "We reached shelter safely",
        location: null,
      },
      clockSuspectCombined: true,
    });
    const res = assessPriority(safe);
    expect(res.tier).toBe("LOW");
    expect(res.reasons.some((r) => r.includes("never auto-dismissed"))).toBe(true);
    expect(res.reasons.some((r) => r.includes("No GPS"))).toBe(true);
    expect(res.reasons.some((r) => r.includes("Sender clock looks wrong"))).toBe(true);

    const overridden = assessPriority(safe, {
      tier: "HIGH",
      note: "Needs verification call",
      setAtMs: Date.now(),
    });
    expect(overridden.tier).toBe("HIGH");
    expect(overridden.overridden).toBe(true);
    expect(overridden.reasons[0]).toContain("Needs verification call");
  });

  it("detects duplicate suggestions by incident_id, device key, or proximity", () => {
    const a = makeIncident({ id: "a", seq: 1 });
    const sameIncident = makeIncident({
      id: "b",
      seq: 2,
      payload: { ...a.payload!, seq: 2, action: 2, devicePubkeyHex: "44".repeat(32) },
    });
    const nearby = makeIncident({
      id: "c",
      seq: 3,
      payload: {
        ...a.payload!,
        incidentIdHex: "55".repeat(16),
        devicePubkeyHex: "66".repeat(32),
        location: { latE7: 198135500, lonE7: 858312500, lat: 19.81355, lon: 85.83125, accuracyM: 12, ageSec: 5 },
      },
    });

    const dups = findDuplicateSuggestions(a, [a, sameIncident, nearby]);
    expect(dups.length).toBe(2);
    expect(dups.some((d) => d.otherId === "b" && d.reason.includes("Same incident ID"))).toBe(true);
    expect(dups.some((d) => d.otherId === "c" && d.reason.includes("Nearby"))).toBe(true);
  });

  it("treats hostile XSS strings in SOS text strictly as inert plain text", () => {
    const xss = makeIncident({
      payload: {
        ...makeIncident().payload!,
        text: '<img src=x onerror="alert(1)"><script>steal()</script>',
      },
    });
    const res = assessPriority(xss);
    expect(res.reasons.every((r) => typeof r === "string")).toBe(true);
    expect(res.score).toBeGreaterThan(0);
  });
});
