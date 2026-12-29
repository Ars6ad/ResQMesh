import { useState, type FormEvent } from "react";
import { ACTION_LABELS, INJURY_LABELS, SOS_TYPE_LABELS } from "../triage/rules.ts";
import type {
  AckDraft,
  DuplicateSuggestion,
  PriorityAssessment,
  PriorityOverride,
  PriorityTier,
  SosIncident,
} from "../types.ts";

interface IncidentDetailProps {
  incident: SosIncident | null;
  priority: PriorityAssessment | null;
  duplicates: DuplicateSuggestion[];
  signingUnlocked: boolean;
  onOverridePriority: (sosId: string, override: PriorityOverride | null) => void;
  onSelectIncident: (sosId: string) => void;
  onSendSignedAck: (draft: AckDraft) => Promise<{ dedupHashHex: string; serverSeq: number }>;
}

function formatEpoch(sec: number): string {
  return new Date(sec * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function IncidentDetail({
  incident,
  priority,
  duplicates,
  signingUnlocked,
  onOverridePriority,
  onSelectIncident,
  onSendSignedAck,
}: IncidentDetailProps) {
  const [overrideTier, setOverrideTier] = useState<PriorityTier>("HIGH");
  const [overrideNote, setOverrideNote] = useState("");
  const [ackNote, setAckNote] = useState("Received by control room (synthetic test).");
  const [ackBusy, setAckBusy] = useState(false);
  const [ackResult, setAckResult] = useState<string | null>(null);
  const [ackError, setAckError] = useState<string | null>(null);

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
      const res = await onSendSignedAck({
        ackTokenHex: p.ackTokenHex,
        status: 3, // MVP: RECEIVED (TEAM_ASSIGNED/RESOLVED moved to Roadmap R1)
        ackSeq: 1,
        ttlHours: 72,
        note: ackNote.trim(),
      });
      setAckResult(
        `Signed ACK queued on backend (seq #${res.serverSeq}, hash ${res.dedupHashHex.slice(0, 12)}…).`,
      );
    } catch (err) {
      setAckError(err instanceof Error ? err.message : "Failed to publish signed ACK");
    } finally {
      setAckBusy(false);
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
            <h3>Send Signed ACK (Status 3: Received by control room)</h3>
            <p className="tiny muted">
              Signed inside the Web Worker with the district Ed25519 seed using the unlinkable{" "}
              <code>ack_token</code>. Team assignment (status 4/5) is deferred to Roadmap R1.
            </p>
            <form onSubmit={handleAckSubmit} className="stack">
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
                    ? "Sign & Publish ACK (Received)"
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
