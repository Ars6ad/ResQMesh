import type { DistrictUserRow, HealthMetrics, StaffUser } from "../types.ts";

interface HealthPanelProps {
  user: StaffUser;
  sseStatus: "connected" | "connecting" | "offline";
  metrics: HealthMetrics | null;
  users: DistrictUserRow[] | null;
  onRefresh: () => void;
}

export function HealthPanel({ user, sseStatus, metrics, users, onRefresh }: HealthPanelProps) {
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

      {user.role === "DISTRICT_ADMIN" && (
        <div className="card">
          <h2>District Staff Accounts (Read-Only in MVP)</h2>
          <p className="tiny muted">
            No public sign-up. User management CRUD &amp; mandatory MFA are in Roadmap R1.
          </p>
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
