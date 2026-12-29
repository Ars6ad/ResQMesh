export type PriorityTier = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface StaffUser {
  id: string;
  email: string;
  role: "DISPATCHER" | "DISTRICT_ADMIN" | string;
  district_id: string;
  mfa_enabled?: boolean;
  mfa_enrollment_required?: boolean;
}

export interface RescueTeam {
  id: string;
  name: string;
  status: string;
}

export interface IncidentAssignment {
  id: string;
  sos_id: string;
  team_id: string;
  status: string;
  note: string;
  updated_at_sec: number;
}

export interface AuditEntry {
  seq: number;
  timestamp_sec: number;
  actor_user_id: string | null;
  action: string;
  target_id: string;
  detail_json: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  count: number;
  head_hash: string;
  broken_seq: number | null;
  reason: string | null;
}

export interface ApiSosCiphertextItem {
  id: string;
  server_seq: number;
  dedup_hash: string;
  key_id_hex: string;
  created_at_sec: number;
  expires_at_sec: number;
  received_at_sec: number;
  clock_suspect: boolean;
  duplicate_count: number;
  frame_b64: string;
}

export interface HealthMetrics {
  district_id: string;
  sos_total: number;
  clock_suspect_total: number;
  counters: Record<string, number>;
}

export interface DistrictUserRow {
  id: string;
  email: string;
  role: string;
  is_active: boolean;
}

export interface SosLocation {
  latE7: number;
  lonE7: number;
  lat: number;
  lon: number;
  accuracyM: number;
  ageSec: number;
}

export interface DecryptedSosPayload {
  incidentIdHex: string;
  seq: number;
  action: number; // 1=NEW, 2=EDIT, 3=CANCEL, 4=SAFE
  ackTokenHex: string;
  sosTypeCode: number;
  injuryCode: number;
  headcount: number;
  text: string;
  location: SosLocation | null;
  exactCreatedAtSec: number;
  clockUncertain: boolean;
  staleKeyset: boolean;
  devicePubkeyHex: string;
}

export interface SosIncident {
  meta: ApiSosCiphertextItem;
  status: "decrypted" | "locked" | "error";
  error?: string;
  payload?: DecryptedSosPayload;
  clockSuspectCombined: boolean;
}

export interface PriorityAssessment {
  score: number;
  tier: PriorityTier;
  reasons: string[];
  overridden: boolean;
  overrideNote?: string;
}

export interface DuplicateSuggestion {
  otherId: string;
  otherSeq: number;
  reason: string;
}

export interface PriorityOverride {
  tier: PriorityTier;
  note: string;
  setAtMs: number;
}

export interface KeyStatus {
  decryptionUnlocked: boolean;
  encKeyIdHex: string | null;
  signingUnlocked: boolean;
  signKeyIdHex: string | null;
}

export interface AlertDraft {
  severity: 1 | 2 | 3 | 4;
  districtCode: string;
  lang: string;
  title: string;
  body: string;
  ttlHours: number;
  alertSeq: number;
}

export interface AckDraft {
  ackTokenHex: string;
  status: 3 | 4 | 5 | 6;
  ackSeq: number;
  ttlHours: number;
  note: string;
}
