import { useState, type FormEvent } from "react";
import { ACTION_LABELS, INJURY_LABELS, SOS_TYPE_LABELS } from "../triage/rules.ts";
import type {
  AckDraft,
  DuplicateSuggestion,
  PriorityAssessment,
  PriorityOverride,
  PriorityTier,
  RescueTeam,
  SosIncident,
} from "../types.ts";

interface IncidentDetailProps {
  incident: SosIncident | null;
  priority: PriorityAssessment | null;
  duplicates: DuplicateSuggestion[];
  signingUnlocked: boolean;
  teams: RescueTeam[];
  onAssignTeam: (
    sosId: string,
    teamId: string,
    status: "TEAM_ASSIGNED" | "RESOLVED",
    note: string,
  ) => Promise<string>;
  onOverridePriority: (sosId: string, override: PriorityOverride | null) => void;
  onSelectIncident: (sosId: string) => void;
  onSendSignedAck: (
    draft: AckDraft,
    reauth?: { totp?: string; password?: string },
  ) => Promise<{ dedupHashHex: string; serverSeq: number }>;
}

function formatEpoch(sec: number): string {
  return new Date(sec * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function IncidentDetail({
  incident,
  priority,
  duplicates,
  signingUnlocked,
  teams,
  onAssignTeam,
  onOverridePriority,
  onSelectIncident,
  onSendSignedAck,
}: IncidentDetailProps) {
  const [overrideTier, setOverrideTier] = useState<PriorityTier>("HIGH");
  const [overrideNote, setOverrideNote] = useState("");
  const [ackStatus, setAckStatus] = useState<3 | 4 | 5>(3);
  const [ackNote, setAckNote] = useState("Received by control room (synthetic test).");
  const [reauthTotp, setReauthTotp] = useState("");
  const [ackBusy, setAckBusy] = useState(false);
  const [ackResult, setAckResult] = useState<string | null>(null);
  const [ackError, setAckError] = useState<string | null>(null);
  const [selectedTeamId, setSelectedTeamId] = useState("");
  const [assignStatus, setAssignStatus] = useState<"TEAM_ASSIGNED" | "RESOLVED">("TEAM_ASSIGNED");
  const [assignNote, setAssignNote] = useState("");
  const [assignResult, setAssignResult] = useState<string | null>(null);
  const [assignError, setAssignError] = useState<string | null>(null);

  if (!incident || !priority) {
    return (
      <section className="card detail-panel">
        <h2>Incident Detail</h2>
        <p className="muted">Select an SOS from the queue or map to inspect details and send a signed ACK.</p>
      </section>
    );
  }

  const p = incident.payload;

  function handleOverrideSubmit(e: FormEvent) {
    e.preventDefault();
    if (!incident || !overrideNote.trim()) return;
    onOverridePriority(incident.meta.id, {
      tier: overrideTier,
      note: overrideNote.trim(),
      setAtMs: Date.now(),
    });
    setOverrideNote("");
  }

  async function handleAckSubmit(e: FormEvent) {
    e.preventDefault();
    if (!p) return;
    setAckBusy(true);
    setAckError(null);
    setAckResult(null);
    try {
      const res = await onSendSignedAck(
        {
          ackTokenHex: p.ackTokenHex,
          status: ackStatus,
          ackSeq: ackStatus === 3 ? 1 : ackStatus - 2,
          ttlHours: 72,
          note: ackNote.trim(),
        },
        reauthTotp.trim() ? { totp: reauthTotp.trim() } : undefined,
      );
      setReauthTotp("");
      setAckResult(
        `Signed ACK (status ${ackStatus}) queued on backend (seq #${res.serverSeq}, hash ${res.dedupHashHex.slice(0, 12)}…).`,
      );
    } catch (err) {
      setAckError(err instanceof Error ? err.message : "Failed to publish signed ACK");
    } finally {
      setAckBusy(false);
    }
  }

  async function handleAssignSubmit(e: FormEvent) {
    e.preventDefault();
    if (!incident || !selectedTeamId) return;
    setAssignResult(null);
    setAssignError(null);
    try {
      const msg = await onAssignTeam(incident.meta.id, selectedTeamId, assignStatus, assignNote.trim());
      setAssignResult(msg);
      setAssignNote("");
    } catch (err) {
      setAssignError(err instanceof Error ? err.message : "Assignment failed");
    }
  }

  return (
    <section className="card detail-panel" aria-label="Incident detail">
      <div className="detail-header">
        <h2>Incident #{incident.meta.server_seq}</h2>
        <span className={`badge badge-${priority.tier.toLowerCase()}`}>
          {priority.tier} ({priority.score}){priority.overridden ? " • OVERRIDDEN" : ""}
        </span>
      </div>

      <dl className="kv-grid">
        <dt>Server arrived</dt>
        <dd>{formatEpoch(incident.meta.received_at_sec)}</dd>
        <dt>Dedup hash</dt>
        <dd className="mono tiny">{incident.meta.dedup_hash.slice(0, 20)}…</dd>
        <dt>Duplicate relays</dt>
        <dd>{incident.meta.duplicate_count}</dd>
        <dt>Clock status</dt>
        <dd>
          {incident.clockSuspectCombined
            ? "⚠ Sender clock suspect — rely on server arrival time"
            : "Within ±24h of arrival"}
        </dd>
      </dl>

      {p ? (
        <>
          <dl className="kv-grid">
            <dt>Type / Action</dt>
            <dd>
              <strong>{SOS_TYPE_LABELS[p.sosTypeCode] ?? "Other"}</strong> ({ACTION_LABELS[p.action] ?? p.action}, seq {p.seq})
            </dd>
            <dt>Injury / People</dt>
            <dd>
              {INJURY_LABELS[p.injuryCode] ?? "Unknown"} • {p.headcount}
            </dd>
            <dt>Location</dt>
            <dd>
              {p.location
                ? `${p.location.lat.toFixed(5)}, ${p.location.lon.toFixed(5)} (±${p.location.accuracyM} m, fix ${p.location.ageSec}s old)`
                : "No GPS fix — works without location"}
            </dd>
            <dt>Sender time claim</dt>
            <dd>
              {formatEpoch(p.exactCreatedAtSec)}
              {p.clockUncertain ? " (marked uncertain by phone)" : ""}
            </dd>
            <dt>Message (untrusted)</dt>
            <dd className="hostile-text">{p.text || "(No free text)"}</dd>
          </dl>

          <div className="sub-card">
            <h3>Priority Reasons</h3>
            <ul className="reasons-list">
              {priority.reasons.map((r, idx) => (
                <li key={idx}>{r}</li>
              ))}
            </ul>
            <form onSubmit={handleOverrideSubmit} className="override-form">
              <select
                value={overrideTier}
                onChange={(e) => setOverrideTier(e.target.value as PriorityTier)}
                aria-label="Override priority tier"
              >
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
              <input
                type="text"
                required
                placeholder="Reason for staff override (local session)"
                value={overrideNote}
                onChange={(e) => setOverrideNote(e.target.value)}
                maxLength={120}
              />
              <button type="submit" className="btn btn-secondary">
                Override
              </button>
              {priority.overridden && (
                <button
                  type="button"
                  className="btn btn-link"
                  onClick={() => onOverridePriority(incident.meta.id, null)}
                >
                  Clear
                </button>
              )}
            </form>
          </div>

          {duplicates.length > 0 && (
            <div className="sub-card">
              <h3>Possible Duplicates (review manually)</h3>
              <ul className="dup-list">
                {duplicates.map((d) => (
                  <li key={d.otherId}>
                    <button
                      type="button"
                      className="btn btn-link"
                      onClick={() => onSelectIncident(d.otherId)}
                    >
                      Incident #{d.otherSeq}
                    </button>
                    {" — "}
                    {d.reason}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="sub-card">
            <h3>Assign Rescue Team</h3>
            {teams.length === 0 ? (
              <p className="tiny muted">No teams yet. District admins can create teams in the Health tab.</p>
            ) : (
              <form onSubmit={handleAssignSubmit} className="override-form">
                <select
                  value={selectedTeamId}
                  onChange={(e) => setSelectedTeamId(e.target.value)}
                  required
                  aria-label="Select rescue team"
                >
                  <option value="">Choose team…</option>
                  {teams.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.status})
                    </option>
                  ))}
                </select>
                <select
                  value={assignStatus}
                  onChange={(e) => setAssignStatus(e.target.value as "TEAM_ASSIGNED" | "RESOLVED")}
                  aria-label="Assignment status"
                >
                  <option value="TEAM_ASSIGNED">TEAM_ASSIGNED</option>
                  <option value="RESOLVED">RESOLVED</option>
                </select>
                <input
                  type="text"
                  maxLength={240}
                  placeholder="Optional dispatch note"
                  value={assignNote}
                  onChange={(e) => setAssignNote(e.target.value)}
                />
                <button type="submit" className="btn btn-secondary">
                  Assign
                </button>
              </form>
            )}
            {assignResult && <div className="ok-box">{assignResult}</div>}
            {assignError && <div className="error-box" role="alert">{assignError}</div>}
          </div>

          <div className="sub-card">
            <h3>Send Signed ACK</h3>
            <p className="tiny muted">
              Signed with the district Ed25519 key using the unlinkable <code>ack_token</code>.
            </p>
            <form onSubmit={handleAckSubmit} className="stack">
              <div className="form-grid">
                <label className="field">
                  <span>ACK Status</span>
                  <select
                    value={ackStatus}
                    onChange={(e) => setAckStatus(Number(e.target.value) as 3 | 4 | 5)}
                  >
                    <option value={3}>3 — Received by control room</option>
                    <option value={4}>4 — Team assigned</option>
                    <option value={5}>5 — Resolved</option>
                  </select>
                </label>
                <label className="field">
                  <span>Re-auth TOTP (if MFA enabled)</span>
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="Fresh 6-digit code"
                    value={reauthTotp}
                    onChange={(e) => setReauthTotp(e.target.value)}
                  />
                </label>
              </div>
              <label className="field">
                <span>Short reply note (max 160 chars)</span>
                <input
                  type="text"
                  maxLength={160}
                  value={ackNote}
                  onChange={(e) => setAckNote(e.target.value)}
                />
              </label>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={!signingUnlocked || ackBusy}
              >
                {ackBusy
                  ? "Signing & sending…"
                  : signingUnlocked
                    ? `Sign & Publish ACK (Status ${ackStatus})`
                    : "Unlock signing key to send ACK"}
              </button>
            </form>
            {ackResult && <div className="ok-box">{ackResult}</div>}
            {ackError && (
              <div className="error-box" role="alert">
                {ackError}
              </div>
            )}
          </div>
        </>
      ) : (
        <div className="notice-box">
          {incident.status === "locked"
            ? "This SOS payload is encrypted ciphertext. Unlock the district X25519 private key above to inspect and send an ACK."
            : `Decryption failed: ${incident.error ?? "unknown error"}`}
        </div>
      )}
    </section>
  );
}
