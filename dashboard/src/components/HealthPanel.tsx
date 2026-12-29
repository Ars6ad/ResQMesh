import { useState, type FormEvent } from "react";
import type {
  AuditEntry,
  AuditVerifyResult,
  DistrictUserRow,
  HealthMetrics,
  RescueTeam,
  StaffUser,
} from "../types.ts";

interface HealthPanelProps {
  user: StaffUser;
  sseStatus: "connected" | "connecting" | "offline";
  metrics: HealthMetrics | null;
  users: DistrictUserRow[] | null;
  teams: RescueTeam[];
  auditLogs: AuditEntry[] | null;
  auditCheck: AuditVerifyResult | null;
  onCreateTeam: (name: string) => Promise<void>;
  onVerifyAudit: () => Promise<void>;
  onEnrollMfa: () => Promise<{ secret_b32: string; otpauth_uri: string }>;
  onConfirmMfa: (code: string) => Promise<void>;
  onRefresh: () => void;
}

export function HealthPanel({
  user,
  sseStatus,
  metrics,
  users,
  teams,
  auditLogs,
  auditCheck,
  onCreateTeam,
  onVerifyAudit,
  onEnrollMfa,
  onConfirmMfa,
  onRefresh,
}: HealthPanelProps) {
  const [newTeamName, setNewTeamName] = useState("");
  const [teamMsg, setTeamMsg] = useState<string | null>(null);
  const [mfaSecret, setMfaSecret] = useState<string | null>(null);
  const [mfaUri, setMfaUri] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaMsg, setMfaMsg] = useState<string | null>(null);

  async function handleStartMfa() {
    setMfaMsg(null);
    try {
      const res = await onEnrollMfa();
      setMfaSecret(res.secret_b32);
      setMfaUri(res.otpauth_uri);
    } catch (err) {
      setMfaMsg(err instanceof Error ? err.message : "Could not start MFA enrollment");
    }
  }

  async function handleConfirmMfa(e: FormEvent) {
    e.preventDefault();
    setMfaMsg(null);
    try {
      await onConfirmMfa(mfaCode);
      setMfaSecret(null);
      setMfaUri(null);
      setMfaCode("");
      setMfaMsg("TOTP MFA enabled on your account.");
    } catch (err) {
      setMfaMsg(err instanceof Error ? err.message : "Invalid TOTP code");
    }
  }

  async function handleAddTeam(e: FormEvent) {
    e.preventDefault();
    if (!newTeamName.trim()) return;
    setTeamMsg(null);
    try {
      await onCreateTeam(newTeamName.trim());
      setNewTeamName("");
      setTeamMsg("Team created.");
    } catch (err) {
      setTeamMsg(err instanceof Error ? err.message : "Could not create team");
    }
  }

  return (
    <section className="stack">
      <div className="card">
        <div className="detail-header">
          <h2>Gateway &amp; Delivery Health</h2>
          <button type="button" className="btn btn-secondary" onClick={onRefresh}>
            Refresh
          </button>
        </div>
        <div className="health-grid">
          <div className="stat-box">
            <div className="tiny muted">Live Stream (SSE)</div>
            <strong>{sseStatus.toUpperCase()}</strong>
          </div>
          <div className="stat-box">
            <div className="tiny muted">District SOS Stored</div>
            <strong>{metrics?.sos_total ?? "—"}</strong>
          </div>
          <div className="stat-box">
            <div className="tiny muted">Clock-Suspect SOS</div>
            <strong>{metrics?.clock_suspect_total ?? "—"}</strong>
          </div>
        </div>

        {metrics && (
          <>
            <h3>Validation &amp; Drop Counters</h3>
            {Object.keys(metrics.counters).length === 0 ? (
              <p className="muted tiny">No counters recorded yet.</p>
            ) : (
              <dl className="kv-grid">
                {Object.entries(metrics.counters)
                  .sort(([a], [b]) => a.localeCompare(b))
                  .map(([k, v]) => (
                    <div className="kv-pair" key={k}>
                      <dt className="mono tiny">{k}</dt>
                      <dd>{v}</dd>
                    </div>
                  ))}
              </dl>
            )}
          </>
        )}
      </div>

      <div className="card">
        <h2>Two-Factor Authentication (TOTP MFA)</h2>
        <p className="tiny muted">
          Status: <strong>{user.mfa_enabled ? "Enabled" : "Not enabled"}</strong>
        </p>
        {!mfaSecret ? (
          <button type="button" className="btn btn-secondary" onClick={handleStartMfa}>
            {user.mfa_enabled ? "Rotate TOTP Secret" : "Enroll TOTP MFA"}
          </button>
        ) : (
          <form onSubmit={handleConfirmMfa} className="stack">
            <div className="notice-box tiny">
              Add secret <code className="mono">{mfaSecret}</code> (URI: <code className="mono">{mfaUri}</code>)
              to your authenticator app, then enter the 6-digit code to activate.
            </div>
            <div className="inline-form">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                placeholder="6-digit TOTP code"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
              />
              <button type="submit" className="btn btn-primary" disabled={mfaCode.trim().length !== 6}>
                Confirm MFA
              </button>
            </div>
          </form>
        )}
        {mfaMsg && <p className="tiny muted">{mfaMsg}</p>}
      </div>

      <div className="card">
        <h2>Rescue Teams</h2>
        {user.role === "DISTRICT_ADMIN" && (
          <form onSubmit={handleAddTeam} className="inline-form">
            <input
              type="text"
              placeholder="New team name (e.g. NDRF-Alpha)"
              value={newTeamName}
              onChange={(e) => setNewTeamName(e.target.value)}
              maxLength={64}
            />
            <button type="submit" className="btn btn-primary" disabled={!newTeamName.trim()}>
              Add Team
            </button>
          </form>
        )}
        {teamMsg && <p className="tiny muted">{teamMsg}</p>}
        {teams.length === 0 ? (
          <p className="muted tiny">No teams created yet.</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {teams.map((t) => (
                <tr key={t.id}>
                  <td>{t.name}</td>
                  <td>{t.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {user.role === "DISTRICT_ADMIN" && (
        <div className="card">
          <div className="detail-header">
            <h2>Tamper-Evident Audit Chain</h2>
            <button type="button" className="btn btn-secondary" onClick={onVerifyAudit}>
              Verify Hash Chain
            </button>
          </div>
          {auditCheck && (
            <div className={auditCheck.valid ? "ok-box" : "error-box"}>
              {auditCheck.valid
                ? `Chain valid (${auditCheck.count} entries). Head: ${auditCheck.head_hash.slice(0, 16)}…`
                : `TAMPER DETECTED at seq #${auditCheck.broken_seq}: ${auditCheck.reason}`}
            </div>
          )}
          {auditLogs && auditLogs.length > 0 && (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Hash</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.slice(0, 15).map((a) => (
                  <tr key={a.seq}>
                    <td>{a.seq}</td>
                    <td>{a.action}</td>
                    <td className="mono tiny">{a.target_id.slice(0, 16)}</td>
                    <td className="mono tiny">{a.entry_hash.slice(0, 12)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {user.role === "DISTRICT_ADMIN" && (
        <div className="card">
          <h2>District Staff Accounts (Read-Only)</h2>
          <p className="tiny muted">No public sign-up.</p>
          {users === null ? (
            <p className="muted tiny">Click Refresh to load staff accounts.</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>{u.email}</td>
                    <td>{u.role}</td>
                    <td>{u.is_active ? "Active" : "Disabled"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </section>
  );
}
