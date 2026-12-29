/**
 * Deterministic rule-based priority scoring & duplicate suggestions (Phase 5 MVP).
 *
 * - Every score shows plain-word reasons so staff can audit and override.
 * - Nothing is auto-dismissed.
 * - SOS free text is treated strictly as untrusted data (pattern matching only).
 */

import type {
  DuplicateSuggestion,
  PriorityAssessment,
  PriorityOverride,
  PriorityTier,
  SosIncident,
} from "../types.ts";

export const SOS_TYPE_LABELS: Record<number, string> = {
  1: "Trapped",
  2: "Medical",
  3: "Flood / Water",
  4: "Fire",
  5: "Collapse",
  6: "Supplies",
  7: "I am safe",
  99: "Other",
};

export const INJURY_LABELS: Record<number, string> = {
  0: "None",
  1: "Minor",
  2: "Severe",
  3: "Unknown",
};

export const ACTION_LABELS: Record<number, string> = {
  1: "NEW",
  2: "EDIT",
  3: "CANCEL",
  4: "SAFE",
};

const VULNERABLE_TERMS = [
  "child",
  "children",
  "baby",
  "infant",
  "pregnant",
  "elderly",
  "old woman",
  "old man",
  "disabled",
  "insulin",
  "oxygen",
  "dialysis",
  "बच्च",
  "गर्भवत",
  "बुजुर्ग",
  "పిల్ల",
  "గర్భిణ",
  "குழந்த",
  "கர்ப்பிண",
  "ଶିଶୁ",
];

const HAZARD_TERMS = [
  "rising",
  "roof",
  "bleeding",
  "unconscious",
  "drowning",
  "trapped",
  "collapsed",
  "gas leak",
  "fire",
  "chest pain",
  "डूब",
  "खून",
  "आग",
  "నీరు పెరుగు",
  "నీరు",
  "தீ",
  "ପାଣି",
];

export function scoreToTier(score: number): PriorityTier {
  if (score >= 70) return "CRITICAL";
  if (score >= 45) return "HIGH";
  if (score >= 20) return "MEDIUM";
  return "LOW";
}

export function assessPriority(
  incident: SosIncident,
  override?: PriorityOverride,
): PriorityAssessment {
  const reasons: string[] = [];
  let score = 0;

  if (incident.status !== "decrypted" || !incident.payload) {
    reasons.push(
      incident.status === "locked"
        ? "Ciphertext locked — unlock district decryption key to triage"
        : `Decryption error: ${incident.error ?? "unknown"}`,
    );
    if (incident.clockSuspectCombined) {
      reasons.push("Sender clock looks wrong — verify arrival time");
    }
    return {
      score: override ? tierBaseline(override.tier) : 25,
      tier: override?.tier ?? "MEDIUM",
      reasons: override ? [`Staff override (${override.note})`, ...reasons] : reasons,
      overridden: Boolean(override),
      overrideNote: override?.note,
    };
  }

  const p = incident.payload;
  const typeLabel = SOS_TYPE_LABELS[p.sosTypeCode] ?? "Other";

  if (p.action === 3) {
    reasons.push("Sender requested CANCEL (still kept for staff review)");
  } else if (p.action === 4 || p.sosTypeCode === 7) {
    reasons.push("Marked as 'I am safe' (never auto-dismissed)");
  } else {
    switch (p.sosTypeCode) {
      case 1:
      case 5:
        score += 40;
        reasons.push(`Emergency type: ${typeLabel} (+40)`);
        break;
      case 4:
        score += 38;
        reasons.push(`Emergency type: ${typeLabel} (+38)`);
        break;
      case 2:
        score += 35;
        reasons.push(`Emergency type: ${typeLabel} (+35)`);
        break;
      case 3:
        score += 30;
        reasons.push(`Emergency type: ${typeLabel} (+30)`);
        break;
      case 6:
        score += 15;
        reasons.push(`Request type: ${typeLabel} (+15)`);
        break;
      default:
        score += 10;
        reasons.push(`Type: ${typeLabel} (+10)`);
        break;
    }

    if (p.injuryCode === 2) {
      score += 35;
      reasons.push("Severe injury reported (+35)");
    } else if (p.injuryCode === 3) {
      score += 10;
      reasons.push("Injury status unknown (+10)");
    } else if (p.injuryCode === 1) {
      score += 5;
      reasons.push("Minor injury reported (+5)");
    }

    if (p.headcount >= 10) {
      score += 20;
      reasons.push(`Large group: ${p.headcount} people (+20)`);
    } else if (p.headcount >= 4) {
      score += 12;
      reasons.push(`Group of ${p.headcount} people (+12)`);
    } else if (p.headcount >= 2) {
      score += 5;
      reasons.push(`${p.headcount} people (+5)`);
    }

    const lowered = p.text.toLowerCase();
    const matchedVulnerable = VULNERABLE_TERMS.find((term) => lowered.includes(term));
    if (matchedVulnerable) {
      score += 15;
      reasons.push(`Vulnerable-person keyword ("${matchedVulnerable}") (+15)`);
    }
    const matchedHazard = HAZARD_TERMS.find((term) => lowered.includes(term));
    if (matchedHazard) {
      score += 10;
      reasons.push(`Hazard keyword ("${matchedHazard}") (+10)`);
    }
  }

  if (!p.location) {
    reasons.push("No GPS fix attached — check text or ask nearby teams");
  }
  if (incident.clockSuspectCombined) {
    reasons.push("Sender clock looks wrong — trust server arrival time");
  }
  if (p.staleKeyset) {
    reasons.push("Phone used an older district keyset");
  }
  if (incident.meta.duplicate_count > 0) {
    reasons.push(`Relayed ${incident.meta.duplicate_count} duplicate copy/copies`);
  }

  const baseTier = scoreToTier(score);
  if (override) {
    return {
      score,
      tier: override.tier,
      reasons: [`Staff override to ${override.tier}: ${override.note}`, ...reasons],
      overridden: true,
      overrideNote: override.note,
    };
  }
  return { score, tier: baseTier, reasons, overridden: false };
}

function tierBaseline(tier: PriorityTier): number {
  switch (tier) {
    case "CRITICAL":
      return 85;
    case "HIGH":
      return 55;
    case "MEDIUM":
      return 30;
    case "LOW":
      return 5;
  }
}

export function haversineMeters(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6_371_000;
  const toRad = (d: number) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

export function findDuplicateSuggestions(
  target: SosIncident,
  all: SosIncident[],
): DuplicateSuggestion[] {
  if (target.status !== "decrypted" || !target.payload) return [];
  const tp = target.payload;
  const out: DuplicateSuggestion[] = [];

  for (const other of all) {
    if (other.meta.id === target.meta.id || other.status !== "decrypted" || !other.payload) continue;
    const op = other.payload;
    if (op.incidentIdHex === tp.incidentIdHex) {
      out.push({
        otherId: other.meta.id,
        otherSeq: other.meta.server_seq,
        reason: `Same incident ID (seq ${op.seq} ${ACTION_LABELS[op.action] ?? "update"})`,
      });
      continue;
    }
    const timeDiffSec = Math.abs(target.meta.received_at_sec - other.meta.received_at_sec);
    if (op.devicePubkeyHex === tp.devicePubkeyHex && timeDiffSec <= 3600) {
      out.push({
        otherId: other.meta.id,
        otherSeq: other.meta.server_seq,
        reason: "Same device key within 60 min",
      });
      continue;
    }
    if (tp.location && op.location && tp.sosTypeCode === op.sosTypeCode && timeDiffSec <= 1800) {
      const dist = haversineMeters(tp.location.lat, tp.location.lon, op.location.lat, op.location.lon);
      if (dist <= 150) {
        out.push({
          otherId: other.meta.id,
          otherSeq: other.meta.server_seq,
          reason: `Nearby (~${Math.round(dist)} m), same type, <30 min apart`,
        });
      }
    }
  }
  return out;
}

export const TIER_RANK: Record<PriorityTier, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};
