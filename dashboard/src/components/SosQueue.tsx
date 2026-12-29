import { ACTION_LABELS, INJURY_LABELS, SOS_TYPE_LABELS } from "../triage/rules.ts";
import type {
  DuplicateSuggestion,
  PriorityAssessment,
  PriorityTier,
  SosIncident,
} from "../types.ts";

export interface RankedQueueRow {
  incident: SosIncident;
  priority: PriorityAssessment;
  duplicates: DuplicateSuggestion[];
}

interface SosQueueProps {
  rows: RankedQueueRow[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  tierFilter: PriorityTier | "ALL";
  onTierFilterChange: (t: PriorityTier | "ALL") => void;
  clockSuspectOnly: boolean;
  onClockSuspectToggle: (checked: boolean) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
}

export function SosQueue({
  rows,
  selectedId,
  onSelect,
  tierFilter,
  onTierFilterChange,
  clockSuspectOnly,
  onClockSuspectToggle,
  searchQuery,
  onSearchChange,
}: SosQueueProps) {
  return (
    <section className="card queue-panel" aria-label="Ranked SOS queue">
      <div className="queue-filters">
        <input
          type="search"
          placeholder="Search decrypted text, ID, or type…"
          value={searchQuery}
          onChange={(e) => onSearchChange(e.target.value)}
          aria-label="Search SOS queue"
        />
        <div className="filter-row">
          <select
            value={tierFilter}
            onChange={(e) => onTierFilterChange(e.target.value as PriorityTier | "ALL")}
            aria-label="Filter by priority tier"
          >
            <option value="ALL">All priorities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <label className="checkbox-inline tiny">
            <input
              type="checkbox"
              checked={clockSuspectOnly}
              onChange={(e) => onClockSuspectToggle(e.target.checked)}
            />
            Clock suspect only
          </label>
        </div>
      </div>

      <div className="queue-count tiny muted">
        Showing {rows.length} SOS message{rows.length === 1 ? "" : "s"} (nothing is auto-dismissed)
      </div>

      {rows.length === 0 ? (
        <p className="muted">No SOS messages match the current filters.</p>
      ) : (
        <ul className="queue-list">
          {rows.map(({ incident, priority, duplicates }) => {
            const p = incident.payload;
            const isSelected = incident.meta.id === selectedId;
            return (
              <li key={incident.meta.id}>
                <button
                  type="button"
                  className={`queue-item ${isSelected ? "selected" : ""}`}
                  onClick={() => onSelect(incident.meta.id)}
                >
                  <div className="queue-item-top">
                    <span className={`badge badge-${priority.tier.toLowerCase()}`}>
                      {priority.tier} ({priority.score}){priority.overridden ? " • OVR" : ""}
                    </span>
                    <span className="tiny mono muted">seq #{incident.meta.server_seq}</span>
                  </div>

                  {p ? (
                    <>
                      <div className="queue-item-title">
                        <strong>{SOS_TYPE_LABELS[p.sosTypeCode] ?? "Other"}</strong>
                        {" • "}
                        {INJURY_LABELS[p.injuryCode] ?? "Unknown"} injury
                        {" • "}
                        {p.headcount} {p.headcount === 1 ? "person" : "people"}
                        {p.action !== 1 && (
                          <span className="pill pill-info">{ACTION_LABELS[p.action] ?? "UPD"}</span>
                        )}
                      </div>
                      {p.text && <div className="queue-item-text">{p.text}</div>}
                    </>
                  ) : (
                    <div className="queue-item-title muted">
                      {incident.status === "locked"
                        ? "Encrypted SOS (unlock key to read)"
                        : `Could not decrypt: ${incident.error ?? "error"}`}
                    </div>
                  )}

                  <div className="queue-flags">
                    {incident.clockSuspectCombined && (
                      <span className="pill pill-warn">Clock suspect</span>
                    )}
                    {!p?.location && p && <span className="pill pill-neutral">No GPS</span>}
                    {duplicates.length > 0 && (
                      <span className="pill pill-info">
                        {duplicates.length} possible duplicate{duplicates.length === 1 ? "" : "s"}
                      </span>
                    )}
                  </div>

                  <div className="tiny muted queue-reasons">
                    Reasons: {priority.reasons.join("; ")}
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
